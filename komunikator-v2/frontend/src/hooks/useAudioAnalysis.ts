import { useState, useEffect, useRef, useCallback } from 'react';

interface AudioAnalysisOptions {
  fftSize?: number;
  smoothingFactor?: number;
  minDecibels?: number;
  maxDecibels?: number;
}

interface AudioAnalysisResult {
  amplitude: number;      // Normalized amplitude (0-1)
  isActive: boolean;      // Whether sound is being detected
  frequencyData: Uint8Array<ArrayBuffer> | null;
}

/**
 * Hook for analyzing audio from a MediaStream
 * Returns real-time amplitude data for visualizations
 */
export function useAudioAnalysis(
  stream: MediaStream | null,
  options: AudioAnalysisOptions = {}
): AudioAnalysisResult {
  const {
    fftSize = 256,
    smoothingFactor = 0.8,
    minDecibels = -90,
    maxDecibels = -10,
  } = options;

  const [amplitude, setAmplitude] = useState(0);
  const [isActive, setIsActive] = useState(false);
  const [frequencyData, setFrequencyData] = useState<Uint8Array<ArrayBuffer> | null>(null);

  const audioContextRef = useRef<AudioContext | null>(null);
  const analyserRef = useRef<AnalyserNode | null>(null);
  const sourceRef = useRef<MediaStreamAudioSourceNode | null>(null);
  const animationRef = useRef<number | null>(null);
  const dataArrayRef = useRef<Uint8Array<ArrayBuffer> | null>(null);

  const cleanup = useCallback(() => {
    if (animationRef.current) {
      cancelAnimationFrame(animationRef.current);
      animationRef.current = null;
    }
    if (sourceRef.current) {
      sourceRef.current.disconnect();
      sourceRef.current = null;
    }
    if (analyserRef.current) {
      analyserRef.current.disconnect();
      analyserRef.current = null;
    }
    if (audioContextRef.current) {
      audioContextRef.current.close().catch(() => {});
      audioContextRef.current = null;
    }
    dataArrayRef.current = null;
    setAmplitude(0);
    setIsActive(false);
    setFrequencyData(null);
  }, []);

  useEffect(() => {
    if (!stream) {
      cleanup();
      return;
    }

    // Create audio context and analyser
    const audioContext = new AudioContext();
    const analyser = audioContext.createAnalyser();
    analyser.fftSize = fftSize;
    analyser.smoothingTimeConstant = smoothingFactor;
    analyser.minDecibels = minDecibels;
    analyser.maxDecibels = maxDecibels;

    // Connect stream to analyser
    const source = audioContext.createMediaStreamSource(stream);
    source.connect(analyser);

    audioContextRef.current = audioContext;
    analyserRef.current = analyser;
    sourceRef.current = source;

    const bufferLength = analyser.frequencyBinCount;
    const dataArray = new Uint8Array(bufferLength);
    dataArrayRef.current = dataArray;

    // Animation loop for continuous analysis
    const analyze = () => {
      if (!analyserRef.current || !dataArrayRef.current) return;

      analyserRef.current.getByteFrequencyData(dataArrayRef.current);

      // Calculate average amplitude
      let sum = 0;
      for (let i = 0; i < dataArrayRef.current.length; i++) {
        sum += dataArrayRef.current[i];
      }
      const average = sum / dataArrayRef.current.length;
      const normalizedAmplitude = average / 255;

      setAmplitude(normalizedAmplitude);
      setIsActive(normalizedAmplitude > 0.05); // Threshold for "active" speaking
      // Create a copy of the frequency data for the state
      const copy = new Uint8Array(dataArrayRef.current.length);
      copy.set(dataArrayRef.current);
      setFrequencyData(copy);

      animationRef.current = requestAnimationFrame(analyze);
    };

    analyze();

    return cleanup;
  }, [stream, fftSize, smoothingFactor, minDecibels, maxDecibels, cleanup]);

  return { amplitude, isActive, frequencyData };
}
