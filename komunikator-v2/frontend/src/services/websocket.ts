import type { WsEnvelope, WsMessageType, PresenceStatus } from '@/types';
import { generateId } from '@/lib/utils';
import { dispatchConnectionChange } from '@/components/ConnectionStatus';

type MessageHandler = (envelope: WsEnvelope) => void;
type ConnectionState = 'connected' | 'connecting' | 'disconnected';

class WebSocketClient {
  private ws: WebSocket | null = null;
  private reconnectTimeout: ReturnType<typeof setTimeout> | null = null;
  private pingInterval: ReturnType<typeof setInterval> | null = null;
  private handlers: Map<WsMessageType, Set<MessageHandler>> = new Map();
  private token: string | null = null;
  private reconnectAttempts = 0;
  private maxReconnectAttempts = 15;
  private connectionState: ConnectionState = 'disconnected';

  connect(token: string) {
    this.token = token;
    this.doConnect();
  }

  private setConnectionState(state: ConnectionState) {
    if (this.connectionState !== state) {
      this.connectionState = state;
      dispatchConnectionChange(state);
    }
  }

  private doConnect() {
    if (this.ws?.readyState === WebSocket.OPEN) {
      return;
    }

    this.setConnectionState('connecting');

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const url = `${protocol}//${window.location.host}/ws${this.token ? `?token=${this.token}` : ''}`;

    console.log('WebSocket connecting to', url);
    this.ws = new WebSocket(url);

    this.ws.onopen = () => {
      console.log('WebSocket connected');
      this.reconnectAttempts = 0;
      this.setConnectionState('connected');
      this.startPing();
    };

    this.ws.onclose = (event) => {
      console.log('WebSocket closed', event.code, event.reason);
      this.stopPing();
      this.setConnectionState('disconnected');
      this.scheduleReconnect();
    };

    this.ws.onerror = (error) => {
      console.error('WebSocket error', error);
      this.setConnectionState('disconnected');
    };

    this.ws.onmessage = (event) => {
      try {
        const envelope: WsEnvelope = JSON.parse(event.data);
        this.handleMessage(envelope);
      } catch (e) {
        console.error('Failed to parse WebSocket message', e);
      }
    };
  }

  private handleMessage(envelope: WsEnvelope) {
    const handlers = this.handlers.get(envelope.type);
    if (handlers) {
      handlers.forEach((handler) => handler(envelope));
    }
  }

  private scheduleReconnect() {
    if (this.reconnectTimeout) {
      return;
    }

    if (this.reconnectAttempts >= this.maxReconnectAttempts) {
      console.log('Max reconnect attempts reached');
      return;
    }

    const delay = Math.min(1000 * Math.pow(2, this.reconnectAttempts), 30000);
    this.reconnectAttempts++;

    console.log(`Scheduling reconnect in ${delay}ms (attempt ${this.reconnectAttempts})`);
    this.reconnectTimeout = setTimeout(() => {
      this.reconnectTimeout = null;
      this.doConnect();
    }, delay);
  }

  private startPing() {
    this.pingInterval = setInterval(() => {
      this.send('ping', {});
    }, 30000);
  }

  private stopPing() {
    if (this.pingInterval) {
      clearInterval(this.pingInterval);
      this.pingInterval = null;
    }
  }

  disconnect() {
    this.stopPing();
    if (this.reconnectTimeout) {
      clearTimeout(this.reconnectTimeout);
      this.reconnectTimeout = null;
    }
    if (this.ws) {
      this.ws.close();
      this.ws = null;
    }
  }

  on(type: WsMessageType, handler: MessageHandler) {
    if (!this.handlers.has(type)) {
      this.handlers.set(type, new Set());
    }
    this.handlers.get(type)!.add(handler);

    return () => {
      this.handlers.get(type)?.delete(handler);
    };
  }

  off(type: WsMessageType, handler: MessageHandler) {
    this.handlers.get(type)?.delete(handler);
  }

  send(type: WsMessageType, payload: unknown) {
    if (this.ws?.readyState !== WebSocket.OPEN) {
      console.warn('WebSocket not connected, cannot send message');
      return;
    }

    const envelope: WsEnvelope = {
      id: generateId(),
      type,
      ts: new Date().toISOString(),
      payload,
    };

    this.ws.send(JSON.stringify(envelope));
  }

  // Convenience methods
  sendChatMessage(roomId: string, content: string, messageType = 'text', replyTo?: string, attachments: { file_id: string; filename: string; mime_type: string }[] = []) {
    this.send('chat_message', {
      room_id: roomId,
      content,
      message_type: messageType,
      reply_to: replyTo,
      attachments,
    });
  }

  requestChatHistory(roomId: string, before?: string, limit = 50) {
    this.send('chat_history', {
      room_id: roomId,
      before,
      limit,
    });
  }

  startTyping(roomId: string) {
    this.send('typing_start', { room_id: roomId, user_id: '' });
  }

  stopTyping(roomId: string) {
    this.send('typing_stop', { room_id: roomId, user_id: '' });
  }

  markMessagesRead(roomId: string, messageIds: string[]) {
    this.send('message_read', {
      room_id: roomId,
      message_ids: messageIds,
      read_by: '',
      read_at: new Date().toISOString(),
    });
  }

  joinRoom(roomId: string) {
    this.send('room_join', { room_id: roomId });
  }

  leaveRoom(roomId: string) {
    this.send('room_leave', { room_id: roomId });
  }

  createRoom(name: string, roomType: 'direct' | 'group', members: string[]) {
    this.send('room_create', { name, room_type: roomType, members });
  }

  requestRoomList() {
    this.send('room_list', {});
  }

  updatePresence(status: PresenceStatus) {
    this.send('presence_update', { user_id: '', status, last_seen: null });
  }

  queryPresence() {
    this.send('presence_query', { user_ids: [] });
  }

  addReaction(messageId: string, emoji: string) {
    this.send('reaction_add', { message_id: messageId, emoji });
  }

  removeReaction(messageId: string, emoji: string) {
    this.send('reaction_remove', { message_id: messageId, emoji });
  }

  search(query: string, roomId?: string, limit = 50) {
    this.send('search_request', { query, room_id: roomId, limit });
  }

  requestUserList() {
    this.send('user_list', {});
  }

  // WebRTC signaling methods
  sendWebRTCSignal(targetId: string, signalType: string, data: unknown) {
    this.send('webrtc_signal', {
      target_id: targetId,
      signal_type: signalType,
      data,
    });
  }

  sendCallOffer(targetId: string, offer: RTCSessionDescriptionInit, callType: 'audio' | 'video') {
    this.sendWebRTCSignal(targetId, 'offer', { offer, call_type: callType });
  }

  sendCallAnswer(targetId: string, answer: RTCSessionDescriptionInit) {
    this.sendWebRTCSignal(targetId, 'answer', { answer });
  }

  sendIceCandidate(targetId: string, candidate: RTCIceCandidate) {
    this.sendWebRTCSignal(targetId, 'ice-candidate', { candidate });
  }

  sendCallReject(targetId: string) {
    this.sendWebRTCSignal(targetId, 'reject', {});
  }

  sendCallEnd(targetId: string) {
    this.sendWebRTCSignal(targetId, 'end', {});
  }

  sendCallBusy(targetId: string) {
    this.sendWebRTCSignal(targetId, 'busy', {});
  }

  // E2EE key exchange
  sendPublicKey(targetId: string, publicKey: JsonWebKey) {
    this.send('key_exchange', {
      target_id: targetId,
      public_key: publicKey,
    });
  }

  requestPublicKey(userId: string) {
    this.send('key_request', { user_id: userId });
  }

  isConnected(): boolean {
    return this.ws?.readyState === WebSocket.OPEN;
  }
}

export const wsClient = new WebSocketClient();
