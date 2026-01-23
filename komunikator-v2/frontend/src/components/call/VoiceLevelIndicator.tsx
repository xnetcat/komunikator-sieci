import { cn } from '@/lib/utils';

interface VoiceLevelIndicatorProps {
  amplitude: number;      // 0-1
  isMuted?: boolean;
  variant?: 'rings' | 'bars' | 'glow';
  size?: 'sm' | 'md' | 'lg';
  className?: string;
}

const sizeClasses = {
  sm: { rings: 'h-16 w-16', bars: 'h-8', glow: 'h-16 w-16' },
  md: { rings: 'h-24 w-24', bars: 'h-12', glow: 'h-24 w-24' },
  lg: { rings: 'h-32 w-32', bars: 'h-16', glow: 'h-32 w-32' },
};

/**
 * Voice level indicator component with multiple visualization styles
 */
export function VoiceLevelIndicator({
  amplitude,
  isMuted = false,
  variant = 'rings',
  size = 'md',
  className,
}: VoiceLevelIndicatorProps) {
  // Clamp amplitude between 0 and 1
  const normalizedAmplitude = Math.min(Math.max(amplitude, 0), 1);

  if (isMuted) {
    return (
      <div className={cn('relative flex items-center justify-center', className)}>
        {variant === 'bars' ? (
          <MutedBars size={size} />
        ) : (
          <MutedIndicator size={size} />
        )}
      </div>
    );
  }

  switch (variant) {
    case 'rings':
      return <RingsIndicator amplitude={normalizedAmplitude} size={size} className={className} />;
    case 'bars':
      return <BarsIndicator amplitude={normalizedAmplitude} size={size} className={className} />;
    case 'glow':
      return <GlowIndicator amplitude={normalizedAmplitude} size={size} className={className} />;
    default:
      return <RingsIndicator amplitude={normalizedAmplitude} size={size} className={className} />;
  }
}

/**
 * Concentric rings that pulse with voice activity
 */
function RingsIndicator({
  amplitude,
  size,
  className,
}: {
  amplitude: number;
  size: 'sm' | 'md' | 'lg';
  className?: string;
}) {
  const baseSize = size === 'sm' ? 64 : size === 'md' ? 96 : 128;
  const ringCount = 3;

  return (
    <div
      className={cn('relative flex items-center justify-center', sizeClasses[size].rings, className)}
    >
      {Array.from({ length: ringCount }).map((_, i) => {
        const scale = 1 + (amplitude * 0.3 * (i + 1));
        const opacity = Math.max(0.1, amplitude * (1 - i * 0.25));
        const delay = i * 50;

        return (
          <div
            key={i}
            className="absolute rounded-full border-2 border-primary/40 transition-all duration-75"
            style={{
              width: baseSize,
              height: baseSize,
              transform: `scale(${scale})`,
              opacity,
              transitionDelay: `${delay}ms`,
            }}
          />
        );
      })}
    </div>
  );
}

/**
 * Equalizer-style vertical bars
 */
function BarsIndicator({
  amplitude,
  size,
  className,
}: {
  amplitude: number;
  size: 'sm' | 'md' | 'lg';
  className?: string;
}) {
  const barCount = 5;
  const baseHeight = size === 'sm' ? 32 : size === 'md' ? 48 : 64;
  const barWidth = size === 'sm' ? 3 : size === 'md' ? 4 : 5;
  const gap = size === 'sm' ? 2 : size === 'md' ? 3 : 4;

  return (
    <div
      className={cn('flex items-end gap-[--gap]', className)}
      style={{ '--gap': `${gap}px` } as React.CSSProperties}
    >
      {Array.from({ length: barCount }).map((_, i) => {
        // Create varied heights for each bar
        const variation = Math.sin((i / barCount) * Math.PI);
        const barHeight = Math.max(4, amplitude * baseHeight * (0.5 + variation * 0.5));

        return (
          <div
            key={i}
            className="bg-primary rounded-full transition-all duration-75"
            style={{
              width: barWidth,
              height: barHeight,
              transitionDelay: `${i * 20}ms`,
            }}
          />
        );
      })}
    </div>
  );
}

/**
 * Subtle pulsing glow behind element
 */
function GlowIndicator({
  amplitude,
  size,
  className,
}: {
  amplitude: number;
  size: 'sm' | 'md' | 'lg';
  className?: string;
}) {
  const baseSize = size === 'sm' ? 64 : size === 'md' ? 96 : 128;
  const glowScale = 1 + amplitude * 0.5;
  const glowOpacity = amplitude * 0.6;

  return (
    <div
      className={cn('relative flex items-center justify-center', sizeClasses[size].glow, className)}
    >
      <div
        className="absolute rounded-full bg-primary blur-xl transition-all duration-100"
        style={{
          width: baseSize,
          height: baseSize,
          transform: `scale(${glowScale})`,
          opacity: glowOpacity,
        }}
      />
    </div>
  );
}

/**
 * Muted state indicator (static)
 */
function MutedIndicator({ size }: { size: 'sm' | 'md' | 'lg' }) {
  const baseSize = size === 'sm' ? 64 : size === 'md' ? 96 : 128;

  return (
    <div
      className="rounded-full border-2 border-muted-foreground/30"
      style={{ width: baseSize, height: baseSize }}
    />
  );
}

/**
 * Muted bars indicator (static, grayed out)
 */
function MutedBars({ size }: { size: 'sm' | 'md' | 'lg' }) {
  const barCount = 5;
  const barHeight = size === 'sm' ? 8 : size === 'md' ? 12 : 16;
  const barWidth = size === 'sm' ? 3 : size === 'md' ? 4 : 5;
  const gap = size === 'sm' ? 2 : size === 'md' ? 3 : 4;

  return (
    <div
      className="flex items-end gap-[--gap]"
      style={{ '--gap': `${gap}px` } as React.CSSProperties}
    >
      {Array.from({ length: barCount }).map((_, i) => (
        <div
          key={i}
          className="bg-muted-foreground/30 rounded-full"
          style={{ width: barWidth, height: barHeight }}
        />
      ))}
    </div>
  );
}
