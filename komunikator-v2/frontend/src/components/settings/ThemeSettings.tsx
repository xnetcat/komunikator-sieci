import { Monitor, Moon, Sun, Check } from 'lucide-react';
import { useSettingsStore, type ThemeMode, type AccentColor } from '@/stores/settingsStore';
import { cn } from '@/lib/utils';

const themeModes: { value: ThemeMode; label: string; icon: React.ReactNode; description: string }[] =
  [
    {
      value: 'light',
      label: 'Light',
      icon: <Sun className="h-5 w-5" />,
      description: 'Always use light theme',
    },
    {
      value: 'dark',
      label: 'Dark',
      icon: <Moon className="h-5 w-5" />,
      description: 'Always use dark theme',
    },
    {
      value: 'system',
      label: 'System',
      icon: <Monitor className="h-5 w-5" />,
      description: 'Follow system preference',
    },
  ];

const accentColors: { value: AccentColor; label: string; color: string; darkColor: string }[] = [
  { value: 'cyan', label: 'Cyan', color: '#06b6d4', darkColor: '#22d3ee' },
  { value: 'violet', label: 'Violet', color: '#8b5cf6', darkColor: '#a78bfa' },
  { value: 'pink', label: 'Pink', color: '#ec4899', darkColor: '#f472b6' },
  { value: 'emerald', label: 'Emerald', color: '#10b981', darkColor: '#34d399' },
  { value: 'amber', label: 'Amber', color: '#f59e0b', darkColor: '#fbbf24' },
  { value: 'rose', label: 'Rose', color: '#f43f5e', darkColor: '#fb7185' },
];

export function ThemeSettings() {
  const { themeMode, accentColor, setThemeMode, setAccentColor } = useSettingsStore();

  return (
    <div className="space-y-8">
      {/* Theme Mode */}
      <div className="space-y-4">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          Appearance
        </h3>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          {themeModes.map((mode) => (
            <button
              key={mode.value}
              onClick={() => setThemeMode(mode.value)}
              className={cn(
                'relative flex flex-col items-center gap-3 rounded-xl border p-4 transition-all',
                themeMode === mode.value
                  ? 'border-primary bg-primary/5 ring-1 ring-primary/20'
                  : 'border-border hover:border-muted-foreground/30 hover:bg-muted/50'
              )}
            >
              {themeMode === mode.value && (
                <div className="absolute top-2 right-2">
                  <div className="flex h-5 w-5 items-center justify-center rounded-full bg-primary">
                    <Check className="h-3 w-3 text-primary-foreground" />
                  </div>
                </div>
              )}
              <div
                className={cn(
                  'flex h-12 w-12 items-center justify-center rounded-xl transition-colors',
                  themeMode === mode.value
                    ? 'bg-primary text-primary-foreground'
                    : 'bg-muted text-muted-foreground'
                )}
              >
                {mode.icon}
              </div>
              <div className="text-center">
                <p className="font-medium">{mode.label}</p>
                <p className="text-xs text-muted-foreground">{mode.description}</p>
              </div>
            </button>
          ))}
        </div>
      </div>

      {/* Accent Color */}
      <div className="space-y-4 pt-4 border-t border-border">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          Accent Color
        </h3>
        <p className="text-sm text-muted-foreground">
          Choose the primary color used throughout the app
        </p>

        <div className="grid grid-cols-3 sm:grid-cols-6 gap-3">
          {accentColors.map((color) => (
            <button
              key={color.value}
              onClick={() => setAccentColor(color.value)}
              className={cn(
                'group relative flex flex-col items-center gap-2 rounded-xl border p-3 transition-all',
                accentColor === color.value
                  ? 'border-primary bg-primary/5'
                  : 'border-border hover:border-muted-foreground/30'
              )}
            >
              <div
                className="h-10 w-10 rounded-full shadow-sm transition-transform group-hover:scale-110"
                style={{
                  background: `linear-gradient(135deg, ${color.color}, ${color.darkColor})`,
                }}
              >
                {accentColor === color.value && (
                  <div className="flex h-full w-full items-center justify-center">
                    <Check className="h-5 w-5 text-white drop-shadow-sm" />
                  </div>
                )}
              </div>
              <span className="text-xs font-medium">{color.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Preview */}
      <div className="space-y-4 pt-4 border-t border-border">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          Preview
        </h3>

        <div className="rounded-xl border border-border bg-card p-4 space-y-4">
          {/* Sample UI elements */}
          <div className="flex items-center gap-3">
            <div className="h-10 w-10 rounded-full bg-primary/20 flex items-center justify-center">
              <div className="h-5 w-5 rounded-full bg-primary" />
            </div>
            <div className="flex-1 space-y-1">
              <div className="h-3 w-24 rounded bg-foreground/10" />
              <div className="h-2 w-32 rounded bg-muted-foreground/20" />
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex justify-start">
              <div className="rounded-2xl rounded-bl-md bg-muted px-4 py-2">
                <span className="text-sm">Hello there!</span>
              </div>
            </div>
            <div className="flex justify-end">
              <div className="rounded-2xl rounded-br-md bg-primary px-4 py-2">
                <span className="text-sm text-primary-foreground">Hi! How are you?</span>
              </div>
            </div>
          </div>

          <div className="flex gap-2">
            <button className="flex-1 rounded-lg bg-primary py-2 text-sm font-medium text-primary-foreground">
              Primary Button
            </button>
            <button className="flex-1 rounded-lg border border-border bg-background py-2 text-sm font-medium">
              Secondary
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
