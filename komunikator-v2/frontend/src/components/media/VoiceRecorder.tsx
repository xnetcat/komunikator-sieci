import { useState, useRef, useEffect, useCallback } from 'react';
import { Mic, Square, Send, Trash2, Pause, Play } from 'lucide-react';
import { cn, formatDuration } from '@/lib/utils';

interface VoiceRecorderProps {
  onSend: (audioBlob: Blob, duration: number, waveform: number[]) => void;
  onCancel: () => void;
  className?: string;
}

type RecordingState = 'idle' | 'recording' | 'paused' | 'preview';

const MAX_WAVEFORM_POINTS = 60; // Max visible points
const WAVEFORM_WIDTH = 280; // Container width for waveform
const DOT_SIZE = 3;

export function VoiceRecorder({ onSend, onCancel, className }: VoiceRecorderProps) {
  const [state, setState] = useState<RecordingState>('idle');
  const [duration, setDuration] = useState(0);
  const [waveform, setWaveform] = useState<number[]>([]);
  const [audioUrl, setAudioUrl] = useState<string | null>(null);
  const [isPlaying, setIsPlaying] = useState(false);
  const [playbackTime, setPlaybackTime] = useState(0);

  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const audioChunksRef = useRef<Blob[]>([]);
  const audioContextRef = useRef<AudioContext | null>(null);
  const analyserRef = useRef<AnalyserNode | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const animationRef = useRef<number | null>(null);
  const audioRef = useRef<HTMLAudioElement | null>(null);
  const audioBlobRef = useRef<Blob | null>(null);
  const isRecordingRef = useRef(false);
  const waveformContainerRef = useRef<HTMLDivElement>(null);

  // Cleanup on unmount
  useEffect(() => {
    return () => {
      cleanup();
    };
  }, []);

  const cleanup = () => {
    if (timerRef.current) clearInterval(timerRef.current);
    if (animationRef.current) cancelAnimationFrame(animationRef.current);
    if (streamRef.current) {
      streamRef.current.getTracks().forEach(track => track.stop());
    }
    if (audioContextRef.current) {
      audioContextRef.current.close();
    }
    if (audioUrl) {
      URL.revokeObjectURL(audioUrl);
    }
  };

  const startRecording = async () => {
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      streamRef.current = stream;

      // Set up audio context for waveform visualization
      audioContextRef.current = new AudioContext();
      analyserRef.current = audioContextRef.current.createAnalyser();
      const source = audioContextRef.current.createMediaStreamSource(stream);
      source.connect(analyserRef.current);
      analyserRef.current.fftSize = 256;

      // Set up MediaRecorder
      const mediaRecorder = new MediaRecorder(stream, {
        mimeType: MediaRecorder.isTypeSupported('audio/webm') ? 'audio/webm' : 'audio/mp4'
      });
      mediaRecorderRef.current = mediaRecorder;
      audioChunksRef.current = [];

      mediaRecorder.ondataavailable = (e) => {
        if (e.data.size > 0) {
          audioChunksRef.current.push(e.data);
        }
      };

      mediaRecorder.onstop = () => {
        const audioBlob = new Blob(audioChunksRef.current, { type: mediaRecorder.mimeType });
        audioBlobRef.current = audioBlob;
        const url = URL.createObjectURL(audioBlob);
        setAudioUrl(url);
        setState('preview');
      };

      mediaRecorder.start(100); // Collect data every 100ms
      setState('recording');
      isRecordingRef.current = true;
      setDuration(0);
      setWaveform([]);

      // Start timer
      timerRef.current = setInterval(() => {
        setDuration(prev => prev + 100);
      }, 100);

      // Start waveform visualization
      visualizeWaveform();
    } catch (error) {
      console.error('Failed to start recording:', error);
    }
  };

  const visualizeWaveform = () => {
    if (!analyserRef.current) return;

    const bufferLength = analyserRef.current.frequencyBinCount;
    const dataArray = new Uint8Array(bufferLength);

    const draw = () => {
      // Use ref instead of state to avoid stale closure
      if (!isRecordingRef.current) return;

      analyserRef.current!.getByteFrequencyData(dataArray);

      // Calculate average amplitude
      const average = dataArray.reduce((a, b) => a + b, 0) / bufferLength;
      const normalized = average / 255;

      setWaveform(prev => {
        const newWaveform = [...prev, normalized];
        return newWaveform; // Keep all points for final waveform
      });

      animationRef.current = requestAnimationFrame(draw);
    };

    draw();
  };

  const stopRecording = useCallback(() => {
    isRecordingRef.current = false;
    if (timerRef.current) {
      clearInterval(timerRef.current);
      timerRef.current = null;
    }
    if (animationRef.current) {
      cancelAnimationFrame(animationRef.current);
      animationRef.current = null;
    }
    if (mediaRecorderRef.current && mediaRecorderRef.current.state !== 'inactive') {
      mediaRecorderRef.current.stop();
    }
    if (streamRef.current) {
      streamRef.current.getTracks().forEach(track => track.stop());
    }
  }, []);

  const handleSend = () => {
    if (audioBlobRef.current) {
      // Normalize waveform to 0-255 for storage
      const normalizedWaveform = waveform.map(v => Math.round(v * 255));
      // Sample waveform to ~50 points for storage
      const sampledWaveform = sampleWaveform(normalizedWaveform, 50);
      onSend(audioBlobRef.current, duration, sampledWaveform);
      cleanup();
      setState('idle');
      setDuration(0);
      setWaveform([]);
      setAudioUrl(null);
    }
  };

  const sampleWaveform = (waveform: number[], targetLength: number): number[] => {
    if (waveform.length <= targetLength) return waveform;
    const step = waveform.length / targetLength;
    const result: number[] = [];
    for (let i = 0; i < targetLength; i++) {
      const index = Math.floor(i * step);
      result.push(waveform[index]);
    }
    return result;
  };

  const handleCancel = () => {
    cleanup();
    setState('idle');
    setDuration(0);
    setWaveform([]);
    setAudioUrl(null);
    onCancel();
  };

  const togglePlayback = () => {
    if (!audioRef.current || !audioUrl) return;

    if (isPlaying) {
      audioRef.current.pause();
    } else {
      audioRef.current.play();
    }
    setIsPlaying(!isPlaying);
  };

  // Handle audio events
  useEffect(() => {
    if (audioRef.current) {
      audioRef.current.onended = () => {
        setIsPlaying(false);
        setPlaybackTime(0);
      };
      audioRef.current.ontimeupdate = () => {
        if (audioRef.current) {
          setPlaybackTime(audioRef.current.currentTime * 1000);
        }
      };
    }
  }, [audioUrl]);

  // Calculate visible waveform with scrolling effect
  const getVisibleWaveform = () => {
    if (waveform.length <= MAX_WAVEFORM_POINTS) {
      return waveform;
    }
    // Show the last MAX_WAVEFORM_POINTS points (scrolling effect)
    return waveform.slice(-MAX_WAVEFORM_POINTS);
  };

  const visibleWaveform = getVisibleWaveform();

  return (
    <div className={cn('flex items-center gap-3', className)}>
      {state === 'idle' && (
        <button
          onClick={startRecording}
          className="flex h-12 w-12 items-center justify-center rounded-full bg-primary text-primary-foreground shadow-lg transition-all hover:scale-105 hover:shadow-xl active:scale-95"
        >
          <Mic className="h-5 w-5" />
        </button>
      )}

      {state === 'recording' && (
        <>
          {/* Recording indicator */}
          <div className="flex items-center gap-2">
            <div className="h-3 w-3 rounded-full bg-red-500 animate-pulse" />
          </div>

          {/* Scrolling waveform visualization - Messenger style */}
          <div
            ref={waveformContainerRef}
            className="flex-1 flex items-center h-10 px-2 rounded-full bg-muted overflow-hidden"
            style={{ maxWidth: WAVEFORM_WIDTH }}
          >
            <div
              className="flex items-center justify-start gap-[2px] h-full"
              style={{
                transition: waveform.length > MAX_WAVEFORM_POINTS ? 'none' : undefined
              }}
            >
              {visibleWaveform.map((amplitude, index) => (
                <div
                  key={`dot-${waveform.length - visibleWaveform.length + index}`}
                  className="bg-primary rounded-full flex-shrink-0 transition-all duration-75"
                  style={{
                    width: DOT_SIZE,
                    height: Math.max(DOT_SIZE, amplitude * 28),
                  }}
                />
              ))}
              {/* Placeholder dots when starting */}
              {visibleWaveform.length === 0 && (
                <span className="text-xs text-muted-foreground">Recording...</span>
              )}
            </div>
          </div>

          {/* Duration */}
          <span className="text-sm font-mono text-muted-foreground min-w-[50px] text-right">
            {formatDuration(duration)}
          </span>

          {/* Stop button */}
          <button
            onClick={stopRecording}
            className="flex h-10 w-10 items-center justify-center rounded-full bg-destructive text-white transition-all hover:scale-105 active:scale-95"
          >
            <Square className="h-4 w-4" />
          </button>

          {/* Cancel button */}
          <button
            onClick={handleCancel}
            className="flex h-10 w-10 items-center justify-center rounded-full text-muted-foreground hover:bg-muted hover:text-foreground transition-colors"
          >
            <Trash2 className="h-4 w-4" />
          </button>
        </>
      )}

      {state === 'preview' && audioUrl && (
        <>
          <audio ref={audioRef} src={audioUrl} />

          {/* Play/Pause button */}
          <button
            onClick={togglePlayback}
            className="flex h-10 w-10 items-center justify-center rounded-full bg-muted text-foreground transition-all hover:bg-muted/80"
          >
            {isPlaying ? <Pause className="h-4 w-4" /> : <Play className="h-4 w-4 ml-0.5" />}
          </button>

          {/* Waveform display with playback progress */}
          <div
            className="flex-1 flex items-center h-10 px-2 rounded-full bg-muted overflow-hidden"
            style={{ maxWidth: WAVEFORM_WIDTH }}
          >
            <div className="flex items-center justify-start gap-[2px] h-full w-full">
              {sampleWaveform(waveform, MAX_WAVEFORM_POINTS).map((amplitude, index) => {
                const progress = duration > 0 ? playbackTime / duration : 0;
                const dotProgress = index / MAX_WAVEFORM_POINTS;
                const isActive = dotProgress <= progress;

                return (
                  <div
                    key={index}
                    className={cn(
                      'rounded-full flex-shrink-0 transition-colors duration-75',
                      isActive ? 'bg-primary' : 'bg-primary/30'
                    )}
                    style={{
                      width: DOT_SIZE,
                      height: Math.max(DOT_SIZE, amplitude * 28),
                    }}
                  />
                );
              })}
            </div>
          </div>

          {/* Duration */}
          <span className="text-sm font-mono text-muted-foreground min-w-[50px] text-right">
            {formatDuration(isPlaying ? playbackTime : duration)}
          </span>

          {/* Send button */}
          <button
            onClick={handleSend}
            className="flex h-10 w-10 items-center justify-center rounded-full bg-primary text-primary-foreground transition-all hover:scale-105 active:scale-95"
          >
            <Send className="h-4 w-4" />
          </button>

          {/* Cancel button */}
          <button
            onClick={handleCancel}
            className="flex h-10 w-10 items-center justify-center rounded-full text-muted-foreground hover:bg-muted hover:text-foreground transition-colors"
          >
            <Trash2 className="h-4 w-4" />
          </button>
        </>
      )}
    </div>
  );
}
