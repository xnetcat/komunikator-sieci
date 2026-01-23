import { useState } from 'react';
import {
  ArrowLeft,
  User,
  Shield,
  Bell,
  Palette,
  Lock,
  ChevronRight,
} from 'lucide-react';
import { ScrollArea } from '@/components/ui/scroll-area';
import { ProfileSettings } from './ProfileSettings';
import { PrivacySettings } from './PrivacySettings';
import { NotificationSettings } from './NotificationSettings';
import { ThemeSettings } from './ThemeSettings';
import { EncryptionSettings } from './EncryptionSettings';
import { cn } from '@/lib/utils';

type SettingsSection = 'profile' | 'privacy' | 'notifications' | 'theme' | 'encryption';

interface SettingsNavItemProps {
  icon: React.ReactNode;
  title: string;
  description: string;
  section: SettingsSection;
  isActive: boolean;
  onClick: () => void;
  badge?: string;
  badgeColor?: string;
}

function SettingsNavItem({
  icon,
  title,
  description,
  isActive,
  onClick,
  badge,
  badgeColor = 'bg-primary',
}: SettingsNavItemProps) {
  return (
    <button
      onClick={onClick}
      className={cn(
        'w-full flex items-center gap-4 rounded-xl p-4 text-left transition-all btn-press',
        isActive
          ? 'bg-primary/10 border border-primary/20'
          : 'hover:bg-muted/50 border border-transparent'
      )}
    >
      <div
        className={cn(
          'flex h-10 w-10 items-center justify-center rounded-xl transition-colors',
          isActive ? 'bg-primary text-primary-foreground' : 'bg-muted text-muted-foreground'
        )}
      >
        {icon}
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <p className="font-medium truncate">{title}</p>
          {badge && (
            <span
              className={cn(
                'inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium text-white',
                badgeColor
              )}
            >
              {badge}
            </span>
          )}
        </div>
        <p className="text-sm text-muted-foreground truncate">{description}</p>
      </div>
      <ChevronRight
        className={cn(
          'h-5 w-5 flex-shrink-0 transition-colors',
          isActive ? 'text-primary' : 'text-muted-foreground'
        )}
      />
    </button>
  );
}

interface SettingsPageProps {
  onClose: () => void;
}

export function SettingsPage({ onClose }: SettingsPageProps) {
  const [activeSection, setActiveSection] = useState<SettingsSection>('profile');
  const [showContent, setShowContent] = useState(false);

  const handleSectionClick = (section: SettingsSection) => {
    setActiveSection(section);
    setShowContent(true);
  };

  const handleBack = () => {
    setShowContent(false);
  };

  const sections: Array<{
    section: SettingsSection;
    icon: React.ReactNode;
    title: string;
    description: string;
    badge?: string;
    badgeColor?: string;
  }> = [
    {
      section: 'profile',
      icon: <User className="h-5 w-5" />,
      title: 'Profile',
      description: 'Display name, avatar, password',
    },
    {
      section: 'privacy',
      icon: <Shield className="h-5 w-5" />,
      title: 'Privacy',
      description: 'Who can message you, online status',
    },
    {
      section: 'notifications',
      icon: <Bell className="h-5 w-5" />,
      title: 'Notifications',
      description: 'Messages, calls, sounds',
    },
    {
      section: 'theme',
      icon: <Palette className="h-5 w-5" />,
      title: 'Appearance',
      description: 'Theme, colors',
    },
    {
      section: 'encryption',
      icon: <Lock className="h-5 w-5" />,
      title: 'Encryption',
      description: 'End-to-end encryption, key verification',
      badge: 'E2EE',
      badgeColor: 'bg-emerald-500',
    },
  ];

  const renderContent = () => {
    switch (activeSection) {
      case 'profile':
        return <ProfileSettings />;
      case 'privacy':
        return <PrivacySettings />;
      case 'notifications':
        return <NotificationSettings />;
      case 'theme':
        return <ThemeSettings />;
      case 'encryption':
        return <EncryptionSettings />;
      default:
        return null;
    }
  };

  const activeSectionData = sections.find((s) => s.section === activeSection);

  return (
    <div className="fixed inset-0 z-50 bg-background animate-fade-in">
      <div className="flex h-full flex-col lg:flex-row">
        {/* Navigation Sidebar */}
        <div
          className={cn(
            'w-full lg:w-80 xl:w-96 border-r border-border flex-shrink-0',
            'transition-transform duration-300 lg:translate-x-0',
            showContent ? '-translate-x-full lg:translate-x-0' : 'translate-x-0'
          )}
        >
          <div className="flex h-full flex-col">
            {/* Header */}
            <div className="flex h-16 items-center gap-4 border-b border-border px-4">
              <button
                onClick={onClose}
                className="flex h-10 w-10 items-center justify-center rounded-xl text-muted-foreground hover:bg-muted hover:text-foreground transition-colors btn-press"
              >
                <ArrowLeft className="h-5 w-5" />
              </button>
              <h1 className="text-xl font-semibold">Settings</h1>
            </div>

            {/* Navigation */}
            <ScrollArea className="flex-1 p-4">
              <nav className="space-y-2">
                {sections.map((item) => (
                  <SettingsNavItem
                    key={item.section}
                    section={item.section}
                    icon={item.icon}
                    title={item.title}
                    description={item.description}
                    badge={item.badge}
                    badgeColor={item.badgeColor}
                    isActive={activeSection === item.section}
                    onClick={() => handleSectionClick(item.section)}
                  />
                ))}
              </nav>
            </ScrollArea>

            {/* Footer */}
            <div className="border-t border-border p-4">
              <p className="text-center text-xs text-muted-foreground">
                Komunikator v2.0
                <br />
                End-to-end encrypted
              </p>
            </div>
          </div>
        </div>

        {/* Content Area */}
        <div
          className={cn(
            'flex-1 flex flex-col min-w-0',
            'absolute lg:relative inset-0 lg:inset-auto',
            'transition-transform duration-300 lg:translate-x-0',
            showContent ? 'translate-x-0' : 'translate-x-full lg:translate-x-0'
          )}
        >
          {/* Content Header (Mobile) */}
          <div className="flex h-16 items-center gap-4 border-b border-border px-4 lg:hidden">
            <button
              onClick={handleBack}
              className="flex h-10 w-10 items-center justify-center rounded-xl text-muted-foreground hover:bg-muted hover:text-foreground transition-colors btn-press"
            >
              <ArrowLeft className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-3">
              <div
                className={cn(
                  'flex h-9 w-9 items-center justify-center rounded-xl',
                  'bg-primary text-primary-foreground'
                )}
              >
                {activeSectionData?.icon}
              </div>
              <h2 className="text-lg font-semibold">{activeSectionData?.title}</h2>
            </div>
          </div>

          {/* Content Header (Desktop) */}
          <div className="hidden lg:flex h-16 items-center gap-4 border-b border-border px-8">
            <div
              className={cn(
                'flex h-10 w-10 items-center justify-center rounded-xl',
                'bg-primary text-primary-foreground'
              )}
            >
              {activeSectionData?.icon}
            </div>
            <div>
              <h2 className="text-lg font-semibold">{activeSectionData?.title}</h2>
              <p className="text-sm text-muted-foreground">{activeSectionData?.description}</p>
            </div>
          </div>

          {/* Content */}
          <ScrollArea className="flex-1">
            <div className="max-w-2xl mx-auto p-6 lg:p-8">{renderContent()}</div>
          </ScrollArea>
        </div>
      </div>
    </div>
  );
}
