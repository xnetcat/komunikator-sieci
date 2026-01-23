import { useState, useRef, useEffect, useCallback } from 'react';
import { Play, Pause, Loader2 } from 'lucide-react';
import { cn, formatDuration } from '@/lib/utils';
import { api } from '@/services/api';

interface VoiceMessagePlayerProps {
  voiceUrl: string;
  duration: number; // in milliseconds
  waveform?: number[];
  isOwnMessage?: boolean;
  className?: string;
}

export function VoiceMessagePlayer({
  voiceUrl,
  duration: propDuration,
  waveform = [],
  isOwnMessage = false,
  className,
}: VoiceMessagePlayerProps) {
  const [isPlaying, setIsPlaying] = useState(false);
  const [currentTime, setCurrentTime] = useState(0);
  const [audioDuration, setAudioDuration] = useState(propDuration); // Use prop or get from audio
  const [isLoaded, setIsLoaded] = useState(false);
  const [isLoading, setIsLoading] = useState(false);
  const [blobUrl, setBlobUrl] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const animationRef = useRef<number | null>(null);
  const isPlayingRef = useRef(false); // Track playing state for animation loop
  const blobUrlRef = useRef<string | null>(null); // Track blob URL for cleanup

  // Use prop duration if available, otherwise use detected duration
  const duration = propDuration > 0 ? propDuration : audioDuration;

  // Generate placeholder waveform if none provided
  // Backend stores waveform as 0-255 values, normalize to 0-1 range
  const displayWaveform = waveform.length > 0
    ? waveform.map(v => v / 255)
    : Array.from({ length: 30 }, () => 0.3 + Math.random() * 0.5);

  // Fetch audio with auth when component mounts
  useEffect(() => {
    let cancelled = false;

    const fetchAudio = async () => {
      setIsLoading(true);
      setError(null);
      try {
        const url = await api.fetchMediaAsBlob(voiceUrl);
        if (!cancelled) {
          blobUrlRef.current = url;
          setBlobUrl(url);
        } else {
          // If cancelled, revoke immediately
          URL.revokeObjectURL(url);
        }
      } catch (e) {
        if (!cancelled) {
          setError(e instanceof Error ? e.message : 'Failed to load audio');
        }
      } finally {
        if (!cancelled) {
          setIsLoading(false);
        }
      }
    };

    fetchAudio();

    return () => {
      cancelled = true;
      // Use ref to get the current blob URL value
      if (blobUrlRef.current) {
        URL.revokeObjectURL(blobUrlRef.current);
        blobUrlRef.current = null;
      }
    };
  }, [voiceUrl]);

  useEffect(() => {
    const audio = audioRef.current;
    if (!audio) return;

    const updateDuration = () => {
      // Get duration from audio element if prop duration is 0
      if (audio.duration && !isNaN(audio.duration) && audio.duration !== Infinity && audio.duration > 0) {
        setAudioDuration(audio.duration * 1000); // Convert to milliseconds
      }
    };

    const handleLoadedMetadata = () => {
      setIsLoaded(true);
      updateDuration();
    };

    const handleLoadedData = () => {
      setIsLoaded(true);
      updateDuration();
    };

    const handleCanPlayThrough = () => {
      updateDuration();
    };

    // Also listen for durationchange for better compatibility
    const handleDurationChange = () => {
      updateDuration();
    };

    const handleEnded = () => {
      isPlayingRef.current = false;
      setIsPlaying(false);
      setCurrentTime(0);
      if (animationRef.current) {
        cancelAnimationFrame(animationRef.current);
      }
    };

    const handleTimeUpdate = () => {
      // Also update duration here in case it becomes available later
      updateDuration();
    };

    audio.addEventListener('loadedmetadata', handleLoadedMetadata);
    audio.addEventListener('loadeddata', handleLoadedData);
    audio.addEventListener('canplaythrough', handleCanPlayThrough);
    audio.addEventListener('durationchange', handleDurationChange);
    audio.addEventListener('ended', handleEnded);
    audio.addEventListener('timeupdate', handleTimeUpdate);

    // Try to get duration immediately if already loaded
    if (audio.readyState >= 1) {
      updateDuration();
      setIsLoaded(true);
    }

    return () => {
      audio.removeEventListener('loadedmetadata', handleLoadedMetadata);
      audio.removeEventListener('loadeddata', handleLoadedData);
      audio.removeEventListener('canplaythrough', handleCanPlayThrough);
      audio.removeEventListener('durationchange', handleDurationChange);
      audio.removeEventListener('ended', handleEnded);
      audio.removeEventListener('timeupdate', handleTimeUpdate);
      if (animationRef.current) {
        cancelAnimationFrame(animationRef.current);
      }
    };
  }, [blobUrl]);

  const updateProgress = useCallback(() => {
    if (audioRef.current) {
      setCurrentTime(audioRef.current.currentTime * 1000);
      if (isPlayingRef.current) {
        animationRef.current = requestAnimationFrame(updateProgress);
      }
    }
  }, []);

  const togglePlayback = async () => {
    if (!audioRef.current || !blobUrl) return;

    if (isPlaying) {
      isPlayingRef.current = false;
      audioRef.current.pause();
      if (animationRef.current) {
        cancelAnimationFrame(animationRef.current);
      }
    } else {
      try {
        isPlayingRef.current = true;
        await audioRef.current.play();
        animationRef.current = requestAnimationFrame(updateProgress);
      } catch (e) {
        console.error('Failed to play audio:', e);
        isPlayingRef.current = false;
      }
    }
    setIsPlaying(!isPlaying);
  };

  const handleWaveformClick = (e: React.MouseEvent<HTMLDivElement>) => {
    if (!audioRef.current || !isLoaded) return;

    const rect = e.currentTarget.getBoundingClientRect();
    const clickX = e.clientX - rect.left;
    const percentage = clickX / rect.width;
    const newTime = (duration / 1000) * percentage;

    audioRef.current.currentTime = newTime;
    setCurrentTime(newTime * 1000);
  };

  const progress = duration > 0 ? currentTime / duration : 0;

  if (error) {
    return (
      <div className={cn('flex items-center gap-2 min-w-[180px] text-sm', className)}>
        <span className={isOwnMessage ? 'text-white/70' : 'text-muted-foreground'}>
          Failed to load audio
        </span>
      </div>
    );
  }

  return (
    <div
      className={cn(
        'flex items-center gap-3 min-w-[200px] max-w-[280px]',
        className
      )}
    >
      {blobUrl && <audio ref={audioRef} src={blobUrl} preload="auto" />}

      {/* Play/Pause button */}
      <button
        onClick={togglePlayback}
        disabled={isLoading || !blobUrl}
        className={cn(
          'flex h-10 w-10 shrink-0 items-center justify-center rounded-full transition-all hover:scale-105 active:scale-95',
          isOwnMessage
            ? 'bg-white/20 text-white hover:bg-white/30'
            : 'bg-primary/10 text-primary hover:bg-primary/20',
          (isLoading || !blobUrl) && 'opacity-50 cursor-not-allowed'
        )}
      >
        {isLoading ? (
          <Loader2 className="h-4 w-4 animate-spin" />
        ) : isPlaying ? (
          <Pause className="h-4 w-4" />
        ) : (
          <Play className="h-4 w-4 ml-0.5" />
        )}
      </button>

      {/* Waveform and progress */}
      <div className="flex-1 flex flex-col gap-1">
        <div
          className="relative flex items-center gap-[2px] h-8 cursor-pointer"
          onClick={handleWaveformClick}
        >
          {displayWaveform.map((amplitude, index) => {
            const barProgress = index / displayWaveform.length;
            const isActive = barProgress <= progress;

            return (
              <div
                key={index}
                className={cn(
                  'flex-1 rounded-full transition-all duration-75',
                  isOwnMessage
                    ? isActive ? 'bg-white' : 'bg-white/40'
                    : isActive ? 'bg-primary' : 'bg-primary/30'
                )}
                style={{ height: `${Math.max(4, amplitude * 28)}px` }}
              />
            );
          })}
        </div>

        {/* Duration */}
        <div className="flex justify-between text-[10px]">
          <span className={isOwnMessage ? 'text-white/70' : 'text-muted-foreground'}>
            {formatDuration(currentTime)}
          </span>
          <span className={isOwnMessage ? 'text-white/70' : 'text-muted-foreground'}>
            {formatDuration(duration)}
          </span>
        </div>
      </div>
    </div>
  );
}
