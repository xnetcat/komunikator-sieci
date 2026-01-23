import { useEffect } from 'react';
import { wsClient } from '@/services/websocket';
import { webrtcManager } from '@/services/webrtc';
import { e2eeManager } from '@/services/crypto';
import { useMessageStore } from '@/stores/messageStore';
import { useRoomStore } from '@/stores/roomStore';
import { useUserStore } from '@/stores/userStore';
import type { Message, Room, User, WsEnvelope } from '@/types';

interface WebRTCSignalPayload {
  from_id: string;
  from_name?: string;
  signal_type: string;
  data: {
    offer?: RTCSessionDescriptionInit;
    answer?: RTCSessionDescriptionInit;
    candidate?: RTCIceCandidateInit;
    call_type?: 'audio' | 'video';
  };
}

interface KeyExchangePayload {
  from_id: string;
  public_key: JsonWebKey;
}

export function useWebSocket() {
  const { addMessage, setTyping } = useMessageStore();
  const { addRoom, updateRoom, fetchRooms } = useRoomStore();
  const { setUser, updatePresence, fetchUsers, users } = useUserStore();

  useEffect(() => {
    // Auth response
    const unsubAuthResponse = wsClient.on('auth_response', (envelope: WsEnvelope) => {
      const payload = envelope.payload as { success: boolean; user?: User };
      if (payload.success) {
        // Fetch initial data
        fetchRooms();
        fetchUsers();
        wsClient.queryPresence();

        // Initialize E2EE
        e2eeManager.initialize().then(() => {
          console.log('E2EE initialized');
        });
      }
    });

    // Message sent
    const unsubMessageSent = wsClient.on('message_sent', (envelope: WsEnvelope) => {
      const payload = envelope.payload as { message: Message };
      addMessage(payload.message);
    });

    // Typing indicators
    const unsubTypingStart = wsClient.on('typing_start', (envelope: WsEnvelope) => {
      const payload = envelope.payload as { room_id: string; user_id: string };
      setTyping(payload.room_id, payload.user_id, true);
    });

    const unsubTypingStop = wsClient.on('typing_stop', (envelope: WsEnvelope) => {
      const payload = envelope.payload as { room_id: string; user_id: string };
      setTyping(payload.room_id, payload.user_id, false);
    });

    // Room updates
    const unsubRoomUpdate = wsClient.on('room_update', (envelope: WsEnvelope) => {
      const room = envelope.payload as Room;
      updateRoom(room);
    });

    const unsubRoomList = wsClient.on('room_list', (envelope: WsEnvelope) => {
      const payload = envelope.payload as { rooms: Room[] };
      payload.rooms.forEach(addRoom);
    });

    // Presence updates
    const unsubPresenceUpdate = wsClient.on('presence_update', (envelope: WsEnvelope) => {
      const payload = envelope.payload as { user_id: string; status: string; last_seen?: string };
      updatePresence(
        payload.user_id,
        payload.status as 'online' | 'away' | 'busy' | 'offline',
        payload.status === 'online'
      );
    });

    // User list
    const unsubUserList = wsClient.on('user_list', (envelope: WsEnvelope) => {
      const payload = envelope.payload as { users: User[] };
      payload.users.forEach(setUser);
    });

    // Message read
    const unsubMessageRead = wsClient.on('message_read', (envelope: WsEnvelope) => {
      // Handle read receipts
      console.log('Message read:', envelope.payload);
    });

    // Reaction updates
    const unsubReactionAdd = wsClient.on('reaction_add', (envelope: WsEnvelope) => {
      console.log('Reaction added:', envelope.payload);
    });

    const unsubReactionRemove = wsClient.on('reaction_remove', (envelope: WsEnvelope) => {
      console.log('Reaction removed:', envelope.payload);
    });

    // WebRTC signaling
    const unsubWebRTCSignal = wsClient.on('webrtc_signal', (envelope: WsEnvelope) => {
      const payload = envelope.payload as WebRTCSignalPayload;
      const { from_id, from_name, signal_type, data } = payload;

      // Get the peer's display name
      const peer = users[from_id];
      const peerName = from_name || peer?.display_name || peer?.username || 'Unknown';

      switch (signal_type) {
        case 'offer':
          if (data.offer && data.call_type) {
            webrtcManager.handleOffer(from_id, peerName, data.offer, data.call_type);
          }
          break;

        case 'answer':
          if (data.answer) {
            webrtcManager.handleAnswer(data.answer);
          }
          break;

        case 'ice-candidate':
          if (data.candidate) {
            webrtcManager.handleIceCandidate(data.candidate);
          }
          break;

        case 'reject':
        case 'end':
        case 'busy':
          webrtcManager.handleCallEnd(signal_type);
          break;

        default:
          console.warn('Unknown WebRTC signal type:', signal_type);
      }
    });

    // E2EE key exchange
    const unsubKeyExchange = wsClient.on('key_exchange', async (envelope: WsEnvelope) => {
      const payload = envelope.payload as KeyExchangePayload;
      const { from_id, public_key } = payload;

      try {
        await e2eeManager.establishSharedSecret(from_id, public_key);
        console.log('E2EE shared secret established with:', from_id);
      } catch (e) {
        console.error('Failed to establish E2EE shared secret:', e);
      }
    });

    const unsubKeyRequest = wsClient.on('key_request', async (envelope: WsEnvelope) => {
      const payload = envelope.payload as { from_id: string };
      const publicKey = await e2eeManager.getPublicKey();
      if (publicKey) {
        wsClient.sendPublicKey(payload.from_id, publicKey);
      }
    });

    const unsubKeyResponse = wsClient.on('key_response', async (envelope: WsEnvelope) => {
      const payload = envelope.payload as KeyExchangePayload;
      const { from_id, public_key } = payload;

      try {
        await e2eeManager.establishSharedSecret(from_id, public_key);
        console.log('E2EE shared secret established with:', from_id);
      } catch (e) {
        console.error('Failed to establish E2EE shared secret:', e);
      }
    });

    return () => {
      unsubAuthResponse();
      unsubMessageSent();
      unsubTypingStart();
      unsubTypingStop();
      unsubRoomUpdate();
      unsubRoomList();
      unsubPresenceUpdate();
      unsubUserList();
      unsubMessageRead();
      unsubReactionAdd();
      unsubReactionRemove();
      unsubWebRTCSignal();
      unsubKeyExchange();
      unsubKeyRequest();
      unsubKeyResponse();
    };
  }, [addMessage, setTyping, addRoom, updateRoom, fetchRooms, setUser, updatePresence, fetchUsers, users]);
}
