import { create } from 'zustand';
import { webrtcManager } from '@/services/webrtc';
import type { CallState, CallType, CallInfo, CallEvent } from '@/services/webrtc';

interface CallStoreState {
  // State
  callState: CallState;
  currentCall: CallInfo | null;
  localStream: MediaStream | null;
  remoteStream: MediaStream | null;
  isMuted: boolean;
  isVideoOff: boolean;
  error: string | null;

  // Actions
  startCall: (peerId: string, peerName: string, type: CallType) => Promise<void>;
  acceptCall: () => Promise<void>;
  rejectCall: () => void;
  endCall: () => void;
  toggleMute: () => void;
  toggleVideo: () => void;
  clearError: () => void;

  // Internal
  _handleEvent: (event: CallEvent) => void;
  _initialize: () => void;
}

export const useCallStore = create<CallStoreState>()((set, get) => ({
  // Initial state
  callState: 'idle',
  currentCall: null,
  localStream: null,
  remoteStream: null,
  isMuted: false,
  isVideoOff: false,
  error: null,

  // Actions
  startCall: async (peerId, peerName, type) => {
    try {
      set({ error: null });
      await webrtcManager.startCall(peerId, peerName, type);
      set({
        localStream: webrtcManager.getLocalStream(),
        currentCall: webrtcManager.getCurrentCall(),
      });
    } catch (e) {
      set({ error: (e as Error).message });
    }
  },

  acceptCall: async () => {
    try {
      set({ error: null });
      await webrtcManager.acceptCall();
      set({
        localStream: webrtcManager.getLocalStream(),
        currentCall: webrtcManager.getCurrentCall(),
      });
    } catch (e) {
      set({ error: (e as Error).message });
    }
  },

  rejectCall: () => {
    webrtcManager.rejectCall();
    set({
      callState: 'idle',
      currentCall: null,
      localStream: null,
      remoteStream: null,
    });
  },

  endCall: () => {
    webrtcManager.endCall();
    set({
      callState: 'idle',
      currentCall: null,
      localStream: null,
      remoteStream: null,
      isMuted: false,
      isVideoOff: false,
    });
  },

  toggleMute: () => {
    const isMuted = webrtcManager.toggleMute();
    set({ isMuted });
  },

  toggleVideo: () => {
    const isVideoOff = webrtcManager.toggleVideo();
    set({ isVideoOff });
  },

  clearError: () => set({ error: null }),

  _handleEvent: (event) => {
    switch (event.type) {
      case 'state_change':
        set({
          callState: event.state!,
          currentCall: webrtcManager.getCurrentCall(),
        });
        break;
      case 'remote_stream':
        set({ remoteStream: event.stream! });
        break;
      case 'incoming_call':
        set({
          callState: 'ringing',
          currentCall: event.callInfo!,
        });
        break;
      case 'error':
        set({ error: event.error!.message });
        break;
    }
  },

  _initialize: () => {
    // Subscribe to WebRTC events
    webrtcManager.onEvent(get()._handleEvent);
  },
}));

// Initialize on import
if (typeof window !== 'undefined') {
  useCallStore.getState()._initialize();
}
