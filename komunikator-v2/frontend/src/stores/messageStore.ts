import { create } from 'zustand';
import type { Message } from '@/types';
import { api } from '@/services/api';
import { wsClient } from '@/services/websocket';
import { e2eeManager, type EncryptedMessage } from '@/services/crypto';
import { useSettingsStore } from '@/stores/settingsStore';

interface MessageState {
  // Messages grouped by room
  messagesByRoom: Record<string, Message[]>;
  hasMoreByRoom: Record<string, boolean>;
  isLoadingByRoom: Record<string, boolean>;

  // Typing indicators
  typingByRoom: Record<string, Set<string>>;

  // Actions
  fetchMessages: (roomId: string) => Promise<void>;
  loadMoreMessages: (roomId: string) => Promise<void>;
  addMessage: (message: Message) => void;
  updateMessage: (message: Message) => void;
  sendMessage: (roomId: string, content: string, replyTo?: string, attachments?: { file_id: string; filename: string; mime_type: string }[]) => void;

  // Typing
  setTyping: (roomId: string, userId: string, isTyping: boolean) => void;
  startTyping: (roomId: string) => void;
  stopTyping: (roomId: string) => void;

  // Read receipts
  markAsRead: (roomId: string, messageIds: string[]) => void;

  // Reactions
  addReaction: (messageId: string, emoji: string) => void;
  removeReaction: (messageId: string, emoji: string) => void;

  // Getters
  getMessages: (roomId: string) => Message[];
  getTypingUsers: (roomId: string) => string[];
}

export const useMessageStore = create<MessageState>()((set, get) => ({
  messagesByRoom: {},
  hasMoreByRoom: {},
  isLoadingByRoom: {},
  typingByRoom: {},

  fetchMessages: async (roomId) => {
    set((state) => ({
      isLoadingByRoom: { ...state.isLoadingByRoom, [roomId]: true },
    }));

    try {
      const response = await api.getMessages(roomId);
      set((state) => ({
        messagesByRoom: { ...state.messagesByRoom, [roomId]: response.messages },
        hasMoreByRoom: { ...state.hasMoreByRoom, [roomId]: response.has_more },
        isLoadingByRoom: { ...state.isLoadingByRoom, [roomId]: false },
      }));
    } catch (e) {
      console.error('Failed to fetch messages', e);
      set((state) => ({
        isLoadingByRoom: { ...state.isLoadingByRoom, [roomId]: false },
      }));
    }
  },

  loadMoreMessages: async (roomId) => {
    const messages = get().messagesByRoom[roomId] || [];
    if (messages.length === 0 || !get().hasMoreByRoom[roomId]) return;

    set((state) => ({
      isLoadingByRoom: { ...state.isLoadingByRoom, [roomId]: true },
    }));

    try {
      const oldestMessage = messages[0];
      const response = await api.getMessages(roomId, oldestMessage.created_at);
      set((state) => ({
        messagesByRoom: {
          ...state.messagesByRoom,
          [roomId]: [...response.messages, ...(state.messagesByRoom[roomId] || [])],
        },
        hasMoreByRoom: { ...state.hasMoreByRoom, [roomId]: response.has_more },
        isLoadingByRoom: { ...state.isLoadingByRoom, [roomId]: false },
      }));
    } catch (e) {
      console.error('Failed to load more messages', e);
      set((state) => ({
        isLoadingByRoom: { ...state.isLoadingByRoom, [roomId]: false },
      }));
    }
  },

  addMessage: async (message) => {
    // Try to decrypt the message if it appears to be encrypted
    let decryptedMessage = message;
    try {
      const parsed = JSON.parse(message.content);
      if (parsed.encrypted === true && parsed.ciphertext && parsed.iv) {
        const { isRoomE2EEEnabled } = useSettingsStore.getState();
        if (isRoomE2EEEnabled(message.room_id) && e2eeManager.hasRoomKey(message.room_id)) {
          const decryptedContent = await e2eeManager.decryptFromRoom(message.room_id, parsed as EncryptedMessage);
          decryptedMessage = { ...message, content: decryptedContent };
        }
      }
    } catch {
      // Not encrypted JSON, use as-is
    }

    set((state) => {
      const roomMessages = state.messagesByRoom[decryptedMessage.room_id] || [];
      // Avoid duplicates
      if (roomMessages.some((m) => m.id === decryptedMessage.id)) {
        return state;
      }
      return {
        messagesByRoom: {
          ...state.messagesByRoom,
          [decryptedMessage.room_id]: [...roomMessages, decryptedMessage],
        },
      };
    });
  },

  updateMessage: (message) => {
    set((state) => {
      const roomMessages = state.messagesByRoom[message.room_id] || [];
      return {
        messagesByRoom: {
          ...state.messagesByRoom,
          [message.room_id]: roomMessages.map((m) => (m.id === message.id ? message : m)),
        },
      };
    });
  },

  sendMessage: async (roomId, content, replyTo, attachments = []) => {
    const { isRoomE2EEEnabled } = useSettingsStore.getState();

    // Check if E2EE is enabled for this room
    if (isRoomE2EEEnabled(roomId)) {
      try {
        // Ensure we have a room key
        if (!e2eeManager.hasRoomKey(roomId)) {
          // Try to derive the room key - this requires peer keys to be available
          // In production, you'd trigger a key exchange here
          console.warn('Room key not available, sending unencrypted');
          wsClient.sendChatMessage(roomId, content, 'text', replyTo, attachments);
        } else {
          // Encrypt the message
          const encrypted = await e2eeManager.encryptForRoom(roomId, content);
          wsClient.sendChatMessage(roomId, JSON.stringify(encrypted), 'text', replyTo, attachments);
        }
      } catch (error) {
        console.error('Encryption failed, sending unencrypted:', error);
        wsClient.sendChatMessage(roomId, content, 'text', replyTo, attachments);
      }
    } else {
      // Send unencrypted
      wsClient.sendChatMessage(roomId, content, 'text', replyTo, attachments);
    }

    get().stopTyping(roomId);
  },

  setTyping: (roomId, userId, isTyping) => {
    set((state) => {
      const typing = new Set(state.typingByRoom[roomId] || []);
      if (isTyping) {
        typing.add(userId);
      } else {
        typing.delete(userId);
      }
      return {
        typingByRoom: { ...state.typingByRoom, [roomId]: typing },
      };
    });
  },

  startTyping: (roomId) => {
    wsClient.startTyping(roomId);
  },

  stopTyping: (roomId) => {
    wsClient.stopTyping(roomId);
  },

  markAsRead: (roomId, messageIds) => {
    wsClient.markMessagesRead(roomId, messageIds);
  },

  addReaction: (messageId, emoji) => {
    wsClient.addReaction(messageId, emoji);
  },

  removeReaction: (messageId, emoji) => {
    wsClient.removeReaction(messageId, emoji);
  },

  getMessages: (roomId) => {
    return get().messagesByRoom[roomId] || [];
  },

  getTypingUsers: (roomId) => {
    const typing = get().typingByRoom[roomId];
    return typing ? Array.from(typing) : [];
  },
}));
