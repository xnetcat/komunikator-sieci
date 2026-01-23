import { useEffect, useRef, useState } from 'react';
import {
  PhoneOff,
  Mic,
  MicOff,
  Video,
  VideoOff,
  Maximize2,
  Minimize2,
} from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { useCallStore } from '@/stores/callStore';
import { useUserStore } from '@/stores/userStore';
import { useAuthStore } from '@/stores/authStore';
import { cn, getInitials, formatDuration } from '@/lib/utils';
import { useAudioAnalysis } from '@/hooks/useAudioAnalysis';
import { VoiceLevelIndicator } from '@/components/call/VoiceLevelIndicator';

export function ActiveCallView() {
  const {
    callState,
    currentCall,
    localStream,
    remoteStream,
    isMuted,
    isVideoOff,
    endCall,
    toggleMute,
    toggleVideo,
  } = useCallStore();
  const { users } = useUserStore();
  const { user: currentUser } = useAuthStore();

  const localVideoRef = useRef<HTMLVideoElement>(null);
  const remoteVideoRef = useRef<HTMLVideoElement>(null);
  const [duration, setDuration] = useState(0);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [showControls, setShowControls] = useState(true);

  // Audio analysis for voice level indicators
  const localAudio = useAudioAnalysis(localStream);
  const remoteAudio = useAudioAnalysis(remoteStream);

  const peer = currentCall?.peerId ? users[currentCall.peerId] : null;
  const peerName = currentCall?.peerName || peer?.display_name || peer?.username || 'Unknown';
  const peerAvatar = peer?.avatar_url;
  const isVideo = currentCall?.type === 'video';

  useEffect(() => {
    if (localVideoRef.current && localStream) {
      localVideoRef.current.srcObject = localStream;
    }
  }, [localStream]);

  useEffect(() => {
    if (remoteVideoRef.current && remoteStream) {
      remoteVideoRef.current.srcObject = remoteStream;
    }
  }, [remoteStream]);

  useEffect(() => {
    if (callState === 'connected' && currentCall?.startTime) {
      const interval = setInterval(() => {
        const now = new Date();
        const diff = now.getTime() - currentCall.startTime!.getTime();
        setDuration(diff);
      }, 1000);
      return () => clearInterval(interval);
    }
  }, [callState, currentCall?.startTime]);

  useEffect(() => {
    if (isVideo && callState === 'connected') {
      const timeout = setTimeout(() => setShowControls(false), 3000);
      return () => clearTimeout(timeout);
    }
  }, [showControls, isVideo, callState]);

  const handleMouseMove = () => {
    setShowControls(true);
  };

  if (callState !== 'calling' && callState !== 'connected') {
    return null;
  }

  // Calling state
  if (callState === 'calling') {
    return (
      <div className="fixed inset-0 z-50 flex items-center justify-center bg-background">
        <div className="text-center animate-fade-in">
          <Avatar className="h-24 w-24 mx-auto mb-6 ring-4 ring-primary/20">
            {peerAvatar ? <AvatarImage src={peerAvatar} alt={peerName} /> : null}
            <AvatarFallback className="bg-primary text-primary-foreground text-2xl font-bold">
              {getInitials(peerName)}
            </AvatarFallback>
          </Avatar>

          <h2 className="font-display text-xl mb-2">{peerName}</h2>
          <div className="flex items-center justify-center gap-2 text-muted-foreground mb-8">
            <div className="flex gap-1">
              <span className="h-1.5 w-1.5 rounded-full bg-foreground/60 animate-pulse" />
              <span className="h-1.5 w-1.5 rounded-full bg-foreground/60 animate-pulse" style={{ animationDelay: '200ms' }} />
              <span className="h-1.5 w-1.5 rounded-full bg-foreground/60 animate-pulse" style={{ animationDelay: '400ms' }} />
            </div>
            <span className="text-sm">Calling</span>
          </div>

          <button
            onClick={endCall}
            className={cn(
              'flex h-14 w-14 items-center justify-center rounded-full mx-auto ink-transition',
              'bg-destructive text-destructive-foreground',
              'hover:opacity-90 active:scale-95'
            )}
          >
            <PhoneOff className="h-6 w-6" />
          </button>
        </div>
      </div>
    );
  }

  // Connected state
  return (
    <div
      className="fixed inset-0 z-50 bg-[#0c0a09] flex flex-col"
      onMouseMove={handleMouseMove}
    >
      {isVideo ? (
        <div className="relative flex-1">
          {remoteStream ? (
            <video
              ref={remoteVideoRef}
              autoPlay
              playsInline
              className="absolute inset-0 h-full w-full object-cover"
            />
          ) : (
            <div className="absolute inset-0 flex items-center justify-center">
              <Avatar className="h-24 w-24">
                {peerAvatar ? <AvatarImage src={peerAvatar} alt={peerName} /> : null}
                <AvatarFallback className="bg-white/10 text-white text-2xl font-bold">
                  {getInitials(peerName)}
                </AvatarFallback>
              </Avatar>
            </div>
          )}

          {localStream && !isVideoOff && (
            <div className="absolute bottom-24 right-4 h-36 w-24 overflow-hidden rounded-xl ring-2 ring-white/20">
              <video
                ref={localVideoRef}
                autoPlay
                playsInline
                muted
                className="h-full w-full object-cover mirror"
              />
            </div>
          )}

          <div
            className={cn(
              'absolute top-0 left-0 right-0 p-4 bg-gradient-to-b from-black/60 to-transparent ink-transition',
              showControls ? 'opacity-100' : 'opacity-0'
            )}
          >
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-3">
                <Avatar className="h-9 w-9 ring-2 ring-white/20">
                  {peerAvatar ? <AvatarImage src={peerAvatar} alt={peerName} /> : null}
                  <AvatarFallback className="bg-white/20 text-white text-xs">
                    {getInitials(peerName)}
                  </AvatarFallback>
                </Avatar>
                <div>
                  <p className="text-white font-medium text-sm">{peerName}</p>
                  <p className="text-white/60 text-xs">{formatDuration(duration)}</p>
                </div>
              </div>
              <button
                onClick={() => setIsFullscreen(!isFullscreen)}
                className="text-white/70 hover:text-white p-2 ink-transition"
              >
                {isFullscreen ? <Minimize2 className="h-5 w-5" /> : <Maximize2 className="h-5 w-5" />}
              </button>
            </div>
          </div>
        </div>
      ) : (
        <div className="flex-1 flex flex-col items-center justify-center px-8">
          {/* Both users with photos and waveforms */}
          <div className="flex items-center justify-center gap-8 md:gap-16 mb-8">
            {/* Local user (You) */}
            <div className="flex flex-col items-center">
              <div className="relative mb-4">
                {/* Voice level rings around avatar */}
                <VoiceLevelIndicator
                  amplitude={localAudio.amplitude}
                  isMuted={isMuted}
                  variant="rings"
                  size="lg"
                  className="absolute inset-0 -m-4"
                />
                {/* Glow effect */}
                <VoiceLevelIndicator
                  amplitude={localAudio.amplitude}
                  isMuted={isMuted}
                  variant="glow"
                  size="lg"
                  className="absolute inset-0"
                />
                <Avatar className="relative h-28 w-28 ring-4 ring-white/20">
                  {currentUser?.avatar_url ? (
                    <AvatarImage src={currentUser.avatar_url} alt={currentUser.display_name || currentUser.username} />
                  ) : null}
                  <AvatarFallback className="bg-primary/30 text-white text-2xl font-bold">
                    {getInitials(currentUser?.display_name || currentUser?.username || 'You')}
                  </AvatarFallback>
                </Avatar>
                {/* Muted indicator badge */}
                {isMuted && (
                  <div className="absolute -bottom-1 -right-1 h-8 w-8 rounded-full bg-destructive flex items-center justify-center ring-2 ring-[#0c0a09]">
                    <MicOff className="h-4 w-4 text-white" />
                  </div>
                )}
              </div>
              <p className="text-white font-medium text-sm">You</p>
              {/* Voice level bars below name */}
              <div className="mt-2 h-8 flex items-center">
                <VoiceLevelIndicator
                  amplitude={localAudio.amplitude}
                  isMuted={isMuted}
                  variant="bars"
                  size="sm"
                />
              </div>
            </div>

            {/* Divider */}
            <div className="flex flex-col items-center gap-2 text-white/40">
              <div className="h-16 w-px bg-white/20" />
              <span className="text-xs font-mono">{formatDuration(duration)}</span>
              <div className="h-16 w-px bg-white/20" />
            </div>

            {/* Remote user (Peer) */}
            <div className="flex flex-col items-center">
              <div className="relative mb-4">
                {/* Voice level rings around avatar */}
                <VoiceLevelIndicator
                  amplitude={remoteAudio.amplitude}
                  isMuted={false}
                  variant="rings"
                  size="lg"
                  className="absolute inset-0 -m-4"
                />
                {/* Glow effect */}
                <VoiceLevelIndicator
                  amplitude={remoteAudio.amplitude}
                  isMuted={false}
                  variant="glow"
                  size="lg"
                  className="absolute inset-0"
                />
                <Avatar className="relative h-28 w-28 ring-4 ring-white/20">
                  {peerAvatar ? <AvatarImage src={peerAvatar} alt={peerName} /> : null}
                  <AvatarFallback className="bg-white/10 text-white text-2xl font-bold">
                    {getInitials(peerName)}
                  </AvatarFallback>
                </Avatar>
              </div>
              <p className="text-white font-medium text-sm">{peerName}</p>
              {/* Voice level bars below name */}
              <div className="mt-2 h-8 flex items-center">
                <VoiceLevelIndicator
                  amplitude={remoteAudio.amplitude}
                  isMuted={false}
                  variant="bars"
                  size="sm"
                />
              </div>
            </div>
          </div>

          {/* Call status text */}
          <p className="text-white/50 text-sm">Voice call in progress</p>
        </div>
      )}

      {/* Controls */}
      <div
        className={cn(
          'absolute bottom-0 left-0 right-0 p-6 bg-gradient-to-t from-black/80 to-transparent ink-transition',
          showControls || !isVideo ? 'opacity-100' : 'opacity-0'
        )}
      >
        <div className="flex items-center justify-center gap-4">
          <button
            onClick={toggleMute}
            className={cn(
              'flex h-12 w-12 items-center justify-center rounded-full ink-transition',
              isMuted
                ? 'bg-white text-[#0c0a09]'
                : 'bg-white/20 text-white hover:bg-white/30',
              'active:scale-95'
            )}
          >
            {isMuted ? <MicOff className="h-5 w-5" /> : <Mic className="h-5 w-5" />}
          </button>

          {isVideo && (
            <button
              onClick={toggleVideo}
              className={cn(
                'flex h-12 w-12 items-center justify-center rounded-full ink-transition',
                isVideoOff
                  ? 'bg-white text-[#0c0a09]'
                  : 'bg-white/20 text-white hover:bg-white/30',
                'active:scale-95'
              )}
            >
              {isVideoOff ? <VideoOff className="h-5 w-5" /> : <Video className="h-5 w-5" />}
            </button>
          )}

          <button
            onClick={endCall}
            className={cn(
              'flex h-12 w-12 items-center justify-center rounded-full ink-transition',
              'bg-destructive text-white',
              'hover:opacity-90 active:scale-95'
            )}
          >
            <PhoneOff className="h-5 w-5" />
          </button>
        </div>
      </div>
    </div>
  );
}
