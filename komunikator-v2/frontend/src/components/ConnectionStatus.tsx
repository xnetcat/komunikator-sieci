import { useEffect, useState } from 'react';
import { Wifi, WifiOff, Loader2 } from 'lucide-react';
import { cn } from '@/lib/utils';

type ConnectionState = 'connected' | 'connecting' | 'disconnected';

interface ConnectionStatusProps {
  className?: string;
}

export function ConnectionStatus({ className }: ConnectionStatusProps) {
  const [connectionState, setConnectionState] = useState<ConnectionState>('connecting');
  const [isVisible, setIsVisible] = useState(true);

  useEffect(() => {
    const handleConnectionChange = (event: CustomEvent<{ state: ConnectionState }>) => {
      setConnectionState(event.detail.state);
      setIsVisible(true);

      // Auto-hide when connected after a delay
      if (event.detail.state === 'connected') {
        const timer = setTimeout(() => setIsVisible(false), 3000);
        return () => clearTimeout(timer);
      }
    };

    window.addEventListener('ws-connection-change' as keyof WindowEventMap, handleConnectionChange as EventListener);
    return () => {
      window.removeEventListener('ws-connection-change' as keyof WindowEventMap, handleConnectionChange as EventListener);
    };
  }, []);

  // Don't show anything if connected and visibility timer expired
  if (connectionState === 'connected' && !isVisible) {
    return null;
  }

  const getStatusConfig = () => {
    switch (connectionState) {
      case 'connected':
        return {
          icon: Wifi,
          text: 'Connected',
          bgClass: 'bg-green-500/10 border-green-500/20',
          textClass: 'text-green-600 dark:text-green-400',
          iconClass: 'text-green-500',
        };
      case 'connecting':
        return {
          icon: Loader2,
          text: 'Connecting...',
          bgClass: 'bg-yellow-500/10 border-yellow-500/20',
          textClass: 'text-yellow-600 dark:text-yellow-400',
          iconClass: 'text-yellow-500 animate-spin',
        };
      case 'disconnected':
        return {
          icon: WifiOff,
          text: 'Disconnected - Reconnecting...',
          bgClass: 'bg-red-500/10 border-red-500/20',
          textClass: 'text-red-600 dark:text-red-400',
          iconClass: 'text-red-500',
        };
    }
  };

  const config = getStatusConfig();
  const Icon = config.icon;

  return (
    <div
      className={cn(
        'fixed bottom-4 left-1/2 -translate-x-1/2 z-50',
        'flex items-center gap-2 px-4 py-2 rounded-full',
        'border backdrop-blur-lg shadow-lg',
        'animate-slide-up',
        config.bgClass,
        className
      )}
    >
      <Icon className={cn('h-4 w-4', config.iconClass)} />
      <span className={cn('text-sm font-medium', config.textClass)}>
        {config.text}
      </span>
    </div>
  );
}

// Helper function to dispatch connection state changes
export function dispatchConnectionChange(state: ConnectionState) {
  window.dispatchEvent(
    new CustomEvent('ws-connection-change', { detail: { state } })
  );
}
