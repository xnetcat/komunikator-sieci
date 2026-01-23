import { Shield, ShieldCheck, ShieldAlert, ShieldOff } from 'lucide-react';
import { useSettingsStore } from '@/stores/settingsStore';
import { e2eeManager } from '@/services/crypto';
import { cn } from '@/lib/utils';

interface E2EEStatusBadgeProps {
  roomId: string;
  onClick?: () => void;
  showLabel?: boolean;
  size?: 'sm' | 'md';
}

export function E2EEStatusBadge({
  roomId,
  onClick,
  showLabel = false,
  size = 'sm',
}: E2EEStatusBadgeProps) {
  const { isRoomE2EEEnabled, isRoomVerified } = useSettingsStore();

  const isEnabled = isRoomE2EEEnabled(roomId);
  const isVerified = isRoomVerified(roomId);
  const hasKey = e2eeManager.hasRoomKey(roomId);

  const getStatus = () => {
    if (!isEnabled) {
      return {
        icon: ShieldOff,
        label: 'Not encrypted',
        color: 'text-muted-foreground',
        bgColor: 'bg-muted',
      };
    }
    if (!hasKey) {
      return {
        icon: ShieldAlert,
        label: 'Key exchange needed',
        color: 'text-amber-500',
        bgColor: 'bg-amber-500/10',
      };
    }
    if (isVerified) {
      return {
        icon: ShieldCheck,
        label: 'Encrypted & verified',
        color: 'text-success',
        bgColor: 'bg-success/10',
      };
    }
    return {
      icon: Shield,
      label: 'Encrypted',
      color: 'text-primary',
      bgColor: 'bg-primary/10',
    };
  };

  const status = getStatus();
  const Icon = status.icon;
  const iconSize = size === 'sm' ? 'h-3 w-3' : 'h-4 w-4';

  if (!showLabel) {
    return (
      <button
        onClick={onClick}
        className={cn(
          'flex items-center justify-center rounded transition-colors',
          onClick && 'hover:opacity-80 cursor-pointer',
          status.bgColor,
          status.color,
          size === 'sm' ? 'h-5 w-5' : 'h-6 w-6'
        )}
        title={status.label}
      >
        <Icon className={iconSize} />
      </button>
    );
  }

  return (
    <button
      onClick={onClick}
      className={cn(
        'flex items-center gap-1.5 px-2 py-1 rounded text-xs font-medium transition-colors',
        onClick && 'hover:opacity-80 cursor-pointer',
        status.bgColor,
        status.color
      )}
    >
      <Icon className={iconSize} />
      <span>{status.label}</span>
    </button>
  );
}
