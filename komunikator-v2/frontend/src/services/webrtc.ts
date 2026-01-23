/**
 * WebRTC Service for Voice and Video Calls
 *
 * Handles peer-to-peer connections for real-time audio/video communication.
 * Uses WebSocket for signaling (offer/answer/ICE candidates).
 */

import { wsClient } from './websocket';

export type CallType = 'audio' | 'video';
export type CallState = 'idle' | 'calling' | 'ringing' | 'connected' | 'ended';

export interface CallInfo {
  peerId: string;
  peerName: string;
  type: CallType;
  isIncoming: boolean;
  startTime?: Date;
}

interface RTCConfig {
  iceServers: RTCIceServer[];
}

// STUN/TURN servers for NAT traversal
const DEFAULT_RTC_CONFIG: RTCConfig = {
  iceServers: [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun2.l.google.com:19302' },
  ],
};

type CallEventHandler = (event: CallEvent) => void;

export interface CallEvent {
  type: 'state_change' | 'remote_stream' | 'error' | 'incoming_call';
  state?: CallState;
  stream?: MediaStream;
  error?: Error;
  callInfo?: CallInfo;
}

/**
 * WebRTC Call Manager
 */
export class WebRTCManager {
  private peerConnection: RTCPeerConnection | null = null;
  private localStream: MediaStream | null = null;
  private remoteStream: MediaStream | null = null;
  private callState: CallState = 'idle';
  private currentCall: CallInfo | null = null;
  private eventHandlers: Set<CallEventHandler> = new Set();
  private iceCandidateQueue: RTCIceCandidate[] = [];

  constructor() {
    // Set up WebSocket message handlers for signaling
    this.setupSignalingHandlers();
  }

  /**
   * Subscribe to call events
   */
  onEvent(handler: CallEventHandler): () => void {
    this.eventHandlers.add(handler);
    return () => this.eventHandlers.delete(handler);
  }

  /**
   * Emit an event to all handlers
   */
  private emit(event: CallEvent): void {
    this.eventHandlers.forEach((handler) => handler(event));
  }

  /**
   * Set up WebSocket handlers for WebRTC signaling
   */
  private setupSignalingHandlers(): void {
    // These will be connected to the WebSocket client
    // The WebSocket client should call these methods when receiving signaling messages
  }

  /**
   * Handle incoming call offer
   */
  async handleOffer(
    peerId: string,
    peerName: string,
    offer: RTCSessionDescriptionInit,
    callType: CallType
  ): Promise<void> {
    if (this.callState !== 'idle') {
      // Already in a call, reject
      this.sendSignal(peerId, 'busy', {});
      return;
    }

    this.currentCall = {
      peerId,
      peerName,
      type: callType,
      isIncoming: true,
    };

    this.setCallState('ringing');
    this.emit({
      type: 'incoming_call',
      callInfo: this.currentCall,
    });

    // Store the offer to be used when user accepts
    (this as any).pendingOffer = offer;
  }

  /**
   * Handle answer to our call offer
   */
  async handleAnswer(answer: RTCSessionDescriptionInit): Promise<void> {
    if (!this.peerConnection) return;

    await this.peerConnection.setRemoteDescription(new RTCSessionDescription(answer));

    // Process any queued ICE candidates
    for (const candidate of this.iceCandidateQueue) {
      await this.peerConnection.addIceCandidate(candidate);
    }
    this.iceCandidateQueue = [];
  }

  /**
   * Handle incoming ICE candidate
   */
  async handleIceCandidate(candidate: RTCIceCandidateInit): Promise<void> {
    if (!this.peerConnection) {
      this.iceCandidateQueue.push(new RTCIceCandidate(candidate));
      return;
    }

    if (this.peerConnection.remoteDescription) {
      await this.peerConnection.addIceCandidate(new RTCIceCandidate(candidate));
    } else {
      this.iceCandidateQueue.push(new RTCIceCandidate(candidate));
    }
  }

  /**
   * Handle call rejection or end
   */
  handleCallEnd(_reason: string): void {
    this.endCall();
    this.emit({
      type: 'state_change',
      state: 'ended',
    });
  }

  /**
   * Start an outgoing call
   */
  async startCall(peerId: string, peerName: string, type: CallType): Promise<void> {
    if (this.callState !== 'idle') {
      throw new Error('Already in a call');
    }

    this.currentCall = {
      peerId,
      peerName,
      type,
      isIncoming: false,
    };

    try {
      // Get local media stream
      this.localStream = await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: type === 'video',
      });

      // Create peer connection
      this.peerConnection = new RTCPeerConnection(DEFAULT_RTC_CONFIG);
      this.setupPeerConnectionHandlers();

      // Add local tracks to connection
      this.localStream.getTracks().forEach((track) => {
        this.peerConnection!.addTrack(track, this.localStream!);
      });

      // Create and send offer
      const offer = await this.peerConnection.createOffer();
      await this.peerConnection.setLocalDescription(offer);

      this.sendSignal(peerId, 'offer', {
        offer: this.peerConnection.localDescription,
        call_type: type,
      });

      this.setCallState('calling');
    } catch (error) {
      this.emit({
        type: 'error',
        error: error as Error,
      });
      this.endCall();
    }
  }

  /**
   * Accept an incoming call
   */
  async acceptCall(): Promise<void> {
    if (!this.currentCall || this.callState !== 'ringing') {
      throw new Error('No incoming call to accept');
    }

    const pendingOffer = (this as any).pendingOffer;
    if (!pendingOffer) {
      throw new Error('No pending offer');
    }

    try {
      // Get local media stream
      this.localStream = await navigator.mediaDevices.getUserMedia({
        audio: true,
        video: this.currentCall.type === 'video',
      });

      // Create peer connection
      this.peerConnection = new RTCPeerConnection(DEFAULT_RTC_CONFIG);
      this.setupPeerConnectionHandlers();

      // Add local tracks
      this.localStream.getTracks().forEach((track) => {
        this.peerConnection!.addTrack(track, this.localStream!);
      });

      // Set remote description (the offer)
      await this.peerConnection.setRemoteDescription(new RTCSessionDescription(pendingOffer));

      // Process any queued ICE candidates
      for (const candidate of this.iceCandidateQueue) {
        await this.peerConnection.addIceCandidate(candidate);
      }
      this.iceCandidateQueue = [];

      // Create and send answer
      const answer = await this.peerConnection.createAnswer();
      await this.peerConnection.setLocalDescription(answer);

      this.sendSignal(this.currentCall.peerId, 'answer', {
        answer: this.peerConnection.localDescription,
      });

      this.currentCall.startTime = new Date();
      this.setCallState('connected');
    } catch (error) {
      this.emit({
        type: 'error',
        error: error as Error,
      });
      this.endCall();
    }
  }

  /**
   * Reject an incoming call
   */
  rejectCall(): void {
    if (!this.currentCall || this.callState !== 'ringing') {
      return;
    }

    this.sendSignal(this.currentCall.peerId, 'reject', {});
    this.endCall();
  }

  /**
   * End the current call
   */
  endCall(): void {
    if (this.currentCall && this.callState !== 'idle' && this.callState !== 'ended') {
      this.sendSignal(this.currentCall.peerId, 'end', {});
    }

    // Stop all local tracks
    if (this.localStream) {
      this.localStream.getTracks().forEach((track) => track.stop());
      this.localStream = null;
    }

    // Close peer connection
    if (this.peerConnection) {
      this.peerConnection.close();
      this.peerConnection = null;
    }

    this.remoteStream = null;
    this.currentCall = null;
    this.iceCandidateQueue = [];
    (this as any).pendingOffer = null;

    this.setCallState('idle');
  }

  /**
   * Toggle mute for audio
   */
  toggleMute(): boolean {
    if (!this.localStream) return false;

    const audioTrack = this.localStream.getAudioTracks()[0];
    if (audioTrack) {
      audioTrack.enabled = !audioTrack.enabled;
      return !audioTrack.enabled;
    }
    return false;
  }

  /**
   * Toggle video on/off
   */
  toggleVideo(): boolean {
    if (!this.localStream) return false;

    const videoTrack = this.localStream.getVideoTracks()[0];
    if (videoTrack) {
      videoTrack.enabled = !videoTrack.enabled;
      return !videoTrack.enabled;
    }
    return false;
  }

  /**
   * Get the local media stream
   */
  getLocalStream(): MediaStream | null {
    return this.localStream;
  }

  /**
   * Get the remote media stream
   */
  getRemoteStream(): MediaStream | null {
    return this.remoteStream;
  }

  /**
   * Get the current call state
   */
  getCallState(): CallState {
    return this.callState;
  }

  /**
   * Get the current call info
   */
  getCurrentCall(): CallInfo | null {
    return this.currentCall;
  }

  /**
   * Set up event handlers for the peer connection
   */
  private setupPeerConnectionHandlers(): void {
    if (!this.peerConnection) return;

    // Handle ICE candidates
    this.peerConnection.onicecandidate = (event) => {
      if (event.candidate && this.currentCall) {
        this.sendSignal(this.currentCall.peerId, 'ice-candidate', {
          candidate: event.candidate,
        });
      }
    };

    // Handle connection state changes
    this.peerConnection.onconnectionstatechange = () => {
      const state = this.peerConnection?.connectionState;
      console.log('Connection state:', state);

      if (state === 'connected') {
        if (this.currentCall) {
          this.currentCall.startTime = new Date();
        }
        this.setCallState('connected');
      } else if (state === 'disconnected' || state === 'failed' || state === 'closed') {
        this.endCall();
      }
    };

    // Handle incoming remote tracks
    this.peerConnection.ontrack = (event) => {
      console.log('Received remote track:', event.track.kind);
      this.remoteStream = event.streams[0];
      this.emit({
        type: 'remote_stream',
        stream: this.remoteStream,
      });
    };

    // Handle ICE connection state changes
    this.peerConnection.oniceconnectionstatechange = () => {
      console.log('ICE connection state:', this.peerConnection?.iceConnectionState);
    };
  }

  /**
   * Send a signaling message through WebSocket
   */
  private sendSignal(peerId: string, type: string, data: unknown): void {
    wsClient.send('webrtc_signal', {
      target_id: peerId,
      signal_type: type,
      data,
    });
  }

  /**
   * Set the call state and emit event
   */
  private setCallState(state: CallState): void {
    this.callState = state;
    this.emit({
      type: 'state_change',
      state,
    });
  }
}

// Singleton instance
export const webrtcManager = new WebRTCManager();
