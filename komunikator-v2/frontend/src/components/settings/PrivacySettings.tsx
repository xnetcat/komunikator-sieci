import { MessageSquare, Eye, CheckCheck, ChevronRight } from 'lucide-react';
import { useSettingsStore, type MessagePermission } from '@/stores/settingsStore';
import { cn } from '@/lib/utils';

const messagePermissionOptions: { value: MessagePermission; label: string; description: string }[] = [
  { value: 'everyone', label: 'Everyone', description: 'Anyone can send you messages' },
  { value: 'contacts', label: 'Contacts only', description: 'Only people you have messaged can reach you' },
  { value: 'nobody', label: 'Nobody', description: 'Block all new message requests' },
];

interface ToggleItemProps {
  icon: React.ReactNode;
  title: string;
  description: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}

function ToggleItem({ icon, title, description, checked, onChange }: ToggleItemProps) {
  return (
    <div className="flex items-center justify-between py-4">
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
        onClick={() => onChange(!checked)}
        className={cn(
          'relative h-6 w-11 rounded-full transition-colors',
          checked ? 'bg-primary' : 'bg-muted'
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

export function PrivacySettings() {
  const {
    messagePermission,
    showOnlineStatus,
    showReadReceipts,
    setMessagePermission,
    setShowOnlineStatus,
    setShowReadReceipts,
  } = useSettingsStore();

  return (
    <div className="space-y-6">
      {/* Message Permission */}
      <div className="space-y-4">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          Who can message me
        </h3>
        <div className="space-y-2">
          {messagePermissionOptions.map((option) => (
            <button
              key={option.value}
              onClick={() => setMessagePermission(option.value)}
              className={cn(
                'w-full flex items-center justify-between p-4 rounded-xl border transition-all',
                messagePermission === option.value
                  ? 'border-primary bg-primary/5'
                  : 'border-border hover:border-muted-foreground/30 hover:bg-muted/50'
              )}
            >
              <div className="flex items-center gap-4">
                <div
                  className={cn(
                    'flex h-10 w-10 items-center justify-center rounded-xl',
                    messagePermission === option.value
                      ? 'bg-primary text-primary-foreground'
                      : 'bg-muted text-muted-foreground'
                  )}
                >
                  <MessageSquare className="h-5 w-5" />
                </div>
                <div className="text-left">
                  <p className="font-medium">{option.label}</p>
                  <p className="text-sm text-muted-foreground">{option.description}</p>
                </div>
              </div>
              <div
                className={cn(
                  'h-5 w-5 rounded-full border-2 flex items-center justify-center transition-colors',
                  messagePermission === option.value
                    ? 'border-primary bg-primary'
                    : 'border-muted-foreground/30'
                )}
              >
                {messagePermission === option.value && (
                  <div className="h-2 w-2 rounded-full bg-white" />
                )}
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* Privacy Toggles */}
      <div className="space-y-4 pt-4 border-t border-border">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          Visibility
        </h3>

        <div className="divide-y divide-border">
          <ToggleItem
            icon={<Eye className="h-5 w-5" />}
            title="Show online status"
            description="Let others see when you're online"
            checked={showOnlineStatus}
            onChange={setShowOnlineStatus}
          />

          <ToggleItem
            icon={<CheckCheck className="h-5 w-5" />}
            title="Read receipts"
            description="Let others see when you've read their messages"
            checked={showReadReceipts}
            onChange={setShowReadReceipts}
          />
        </div>
      </div>

      {/* Blocked Users */}
      <div className="space-y-4 pt-4 border-t border-border">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          Blocked Users
        </h3>
        <button className="w-full flex items-center justify-between p-4 rounded-xl border border-border hover:bg-muted/50 transition-colors">
          <div className="flex items-center gap-4">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-muted text-muted-foreground">
              <svg
                xmlns="http://www.w3.org/2000/svg"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
                className="h-5 w-5"
              >
                <circle cx="12" cy="12" r="10" />
                <line x1="4.93" y1="4.93" x2="19.07" y2="19.07" />
              </svg>
            </div>
            <div className="text-left">
              <p className="font-medium">Manage blocked users</p>
              <p className="text-sm text-muted-foreground">View and unblock users</p>
            </div>
          </div>
          <ChevronRight className="h-5 w-5 text-muted-foreground" />
        </button>
      </div>
    </div>
  );
}
