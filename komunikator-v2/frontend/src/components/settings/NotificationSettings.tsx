import { Bell, Phone, Volume2, BellOff } from 'lucide-react';
import { useSettingsStore } from '@/stores/settingsStore';
import { cn } from '@/lib/utils';

interface ToggleItemProps {
  icon: React.ReactNode;
  title: string;
  description: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
}

function ToggleItem({ icon, title, description, checked, onChange, disabled }: ToggleItemProps) {
  return (
    <div className={cn('flex items-center justify-between py-4', disabled && 'opacity-50')}>
      <div className="flex items-start gap-4">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-muted text-muted-foreground">
          {icon}
        </div>
        <div className="space-y-1">
          <p className="font-medium">{title}</p>
          <p className="text-sm text-muted-foreground">{description}</p>
        </div>
      </div>
      <button
        role="switch"
        aria-checked={checked}
        onClick={() => !disabled && onChange(!checked)}
        disabled={disabled}
        className={cn(
          'relative h-6 w-11 rounded-full transition-colors',
          checked ? 'bg-primary' : 'bg-muted',
          disabled && 'cursor-not-allowed'
        )}
      >
        <span
          className={cn(
            'absolute top-0.5 left-0.5 h-5 w-5 rounded-full bg-white shadow-sm transition-transform',
            checked && 'translate-x-5'
          )}
        />
      </button>
    </div>
  );
}

export function NotificationSettings() {
  const {
    messageNotifications,
    callNotifications,
    soundEnabled,
    setMessageNotifications,
    setCallNotifications,
    setSoundEnabled,
  } = useSettingsStore();

  const allNotificationsDisabled = !messageNotifications && !callNotifications;

  const requestNotificationPermission = async () => {
    if ('Notification' in window && Notification.permission === 'default') {
      const permission = await Notification.requestPermission();
      if (permission === 'granted') {
        setMessageNotifications(true);
        setCallNotifications(true);
      }
    }
  };

  const notificationPermission =
    typeof window !== 'undefined' && 'Notification' in window ? Notification.permission : 'default';

  return (
    <div className="space-y-6">
      {/* Browser Permission Notice */}
      {notificationPermission === 'denied' && (
        <div className="rounded-xl bg-amber-500/10 border border-amber-500/20 p-4">
          <div className="flex items-start gap-3">
            <BellOff className="h-5 w-5 text-amber-500 mt-0.5 flex-shrink-0" />
            <div className="space-y-1">
              <p className="font-medium text-amber-600 dark:text-amber-400">
                Notifications blocked
              </p>
              <p className="text-sm text-muted-foreground">
                Browser notifications are blocked. Please enable them in your browser settings to
                receive notifications.
              </p>
            </div>
          </div>
        </div>
      )}

      {notificationPermission === 'default' && (
        <div className="rounded-xl bg-blue-500/10 border border-blue-500/20 p-4">
          <div className="flex items-start gap-3">
            <Bell className="h-5 w-5 text-blue-500 mt-0.5 flex-shrink-0" />
            <div className="space-y-2">
              <p className="font-medium text-blue-600 dark:text-blue-400">
                Enable browser notifications
              </p>
              <p className="text-sm text-muted-foreground">
                Get notified about new messages and calls even when the app is in the background.
              </p>
              <button
                onClick={requestNotificationPermission}
                className="inline-flex items-center gap-2 rounded-lg bg-blue-500 px-4 py-2 text-sm font-medium text-white hover:bg-blue-600 transition-colors"
              >
                <Bell className="h-4 w-4" />
                Enable Notifications
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Notification Toggles */}
      <div className="space-y-4">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          Notifications
        </h3>

        <div className="divide-y divide-border">
          <ToggleItem
            icon={<Bell className="h-5 w-5" />}
            title="Message notifications"
            description="Get notified when you receive new messages"
            checked={messageNotifications}
            onChange={setMessageNotifications}
            disabled={notificationPermission === 'denied'}
          />

          <ToggleItem
            icon={<Phone className="h-5 w-5" />}
            title="Call notifications"
            description="Get notified for incoming calls"
            checked={callNotifications}
            onChange={setCallNotifications}
            disabled={notificationPermission === 'denied'}
          />
        </div>
      </div>

      {/* Sound Settings */}
      <div className="space-y-4 pt-4 border-t border-border">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          Sound
        </h3>

        <div className="divide-y divide-border">
          <ToggleItem
            icon={<Volume2 className="h-5 w-5" />}
            title="Notification sounds"
            description="Play sounds for notifications"
            checked={soundEnabled}
            onChange={setSoundEnabled}
          />
        </div>
      </div>

      {/* Do Not Disturb */}
      <div className="space-y-4 pt-4 border-t border-border">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          Do Not Disturb
        </h3>

        <div className="rounded-xl border border-border p-4">
          <div className="flex items-start gap-4">
            <div
              className={cn(
                'flex h-10 w-10 items-center justify-center rounded-xl',
                allNotificationsDisabled
                  ? 'bg-destructive/10 text-destructive'
                  : 'bg-muted text-muted-foreground'
              )}
            >
              <BellOff className="h-5 w-5" />
            </div>
            <div className="flex-1 space-y-2">
              <div className="flex items-center justify-between">
                <p className="font-medium">
                  {allNotificationsDisabled ? 'Do Not Disturb is on' : 'Do Not Disturb'}
                </p>
                <button
                  onClick={() => {
                    if (allNotificationsDisabled) {
                      setMessageNotifications(true);
                      setCallNotifications(true);
                    } else {
                      setMessageNotifications(false);
                      setCallNotifications(false);
                    }
                  }}
                  className={cn(
                    'rounded-lg px-4 py-1.5 text-sm font-medium transition-colors',
                    allNotificationsDisabled
                      ? 'bg-primary text-primary-foreground hover:bg-primary/90'
                      : 'bg-muted hover:bg-muted/80'
                  )}
                >
                  {allNotificationsDisabled ? 'Turn Off' : 'Turn On'}
                </button>
              </div>
              <p className="text-sm text-muted-foreground">
                Temporarily disable all notifications. You can still see messages when you open the
                app.
              </p>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
