import { useEffect } from 'react';
import { Phone, PhoneOff, Video } from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { useCallStore } from '@/stores/callStore';
import { useUserStore } from '@/stores/userStore';
import { cn, getInitials } from '@/lib/utils';

export function IncomingCallModal() {
  const { callState, currentCall, acceptCall, rejectCall } = useCallStore();
  const { users } = useUserStore();

  const caller = currentCall?.peerId ? users[currentCall.peerId] : null;
  const callerName = currentCall?.peerName || caller?.display_name || caller?.username || 'Unknown';
  const callerAvatar = caller?.avatar_url;
  const isVideo = currentCall?.type === 'video';

  // Play ringtone
  useEffect(() => {
    if (callState === 'ringing') {
      const audioContext = new (window.AudioContext || (window as unknown as { webkitAudioContext: typeof AudioContext }).webkitAudioContext)();
      const oscillator = audioContext.createOscillator();
      const gainNode = audioContext.createGain();

      oscillator.connect(gainNode);
      gainNode.connect(audioContext.destination);

      oscillator.frequency.value = 440;
      oscillator.type = 'sine';
      gainNode.gain.value = 0.1;

      let isPlaying = true;
      const ringInterval = setInterval(() => {
        if (isPlaying) {
          oscillator.frequency.value = 440;
          setTimeout(() => {
            oscillator.frequency.value = 0;
          }, 400);
        }
      }, 1000);

      oscillator.start();

      return () => {
        isPlaying = false;
        clearInterval(ringInterval);
        oscillator.stop();
        audioContext.close();
      };
    }
  }, [callState]);

  if (callState !== 'ringing' || !currentCall?.isIncoming) {
    return null;
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-foreground/10 backdrop-blur-sm animate-fade-in">
      <div className="bg-card rounded-2xl p-8 elevation-3 max-w-sm w-full mx-4 animate-scale-in border border-border">
        <div className="text-center">
          {/* Avatar */}
          <div className="relative mx-auto mb-6 inline-block">
            <Avatar className="h-20 w-20 ring-4 ring-primary/20">
              {callerAvatar ? (
                <AvatarImage src={callerAvatar} alt={callerName} />
              ) : null}
              <AvatarFallback className="bg-primary text-primary-foreground text-xl font-bold">
                {getInitials(callerName)}
              </AvatarFallback>
            </Avatar>
            <div className="absolute -bottom-1 -right-1 flex h-7 w-7 items-center justify-center rounded-full bg-foreground text-background">
              {isVideo ? <Video className="h-3.5 w-3.5" /> : <Phone className="h-3.5 w-3.5" />}
            </div>
          </div>

          {/* Caller info */}
          <h2 className="font-display text-xl mb-1">{callerName}</h2>
          <p className="text-muted-foreground text-sm mb-8">
            Incoming {isVideo ? 'video' : 'voice'} call
          </p>

          {/* Action buttons */}
          <div className="flex items-center justify-center gap-6">
            <button
              onClick={rejectCall}
              className={cn(
                'flex h-14 w-14 items-center justify-center rounded-full ink-transition',
                'bg-destructive text-destructive-foreground',
                'hover:opacity-90 active:scale-95'
              )}
            >
              <PhoneOff className="h-6 w-6" />
            </button>

            <button
              onClick={acceptCall}
              className={cn(
                'flex h-14 w-14 items-center justify-center rounded-full ink-transition',
                'bg-success text-white',
                'hover:opacity-90 active:scale-95'
              )}
            >
              {isVideo ? (
                <Video className="h-6 w-6" />
              ) : (
                <Phone className="h-6 w-6" />
              )}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
