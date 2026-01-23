import { useState } from 'react';
import { MessageSquare, Users, LogOut, Search, Settings, Moon, Sun, UsersRound, UserPlus } from 'lucide-react';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { useAuthStore } from '@/stores/authStore';
import { cn, getInitials } from '@/lib/utils';
import { RoomList } from '../contacts/RoomList';
import { UserList } from '../contacts/UserList';
import { AddContactModal } from '../contacts/AddContactModal';
import { CreateGroupModal } from '../groups';

type Tab = 'chats' | 'users';

interface SidebarProps {
  onOpenSettings?: () => void;
}

export function Sidebar({ onOpenSettings }: SidebarProps) {
  const [activeTab, setActiveTab] = useState<Tab>('chats');
  const [searchQuery, setSearchQuery] = useState('');
  const [isDark, setIsDark] = useState(() => document.documentElement.classList.contains('dark'));
  const [isCreateGroupOpen, setIsCreateGroupOpen] = useState(false);
  const [isAddContactOpen, setIsAddContactOpen] = useState(false);
  const { user, logout } = useAuthStore();

  const toggleTheme = () => {
    const newIsDark = !isDark;
    if (newIsDark) {
      document.documentElement.classList.add('dark');
      localStorage.setItem('theme', 'dark');
    } else {
      document.documentElement.classList.remove('dark');
      localStorage.setItem('theme', 'light');
    }
    setIsDark(newIsDark);
  };

  return (
    <div className="flex h-full w-80 max-w-[85vw] flex-col border-r border-border bg-card">
      {/* Header */}
      <div className="flex h-14 items-center justify-between border-b border-border px-4">
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-foreground">
            <MessageSquare className="h-4 w-4 text-background" />
          </div>
          <span className="font-display text-base">Komunikator</span>
        </div>
        <div className="flex gap-0.5">
          <button
            onClick={toggleTheme}
            className="btn-ghost h-8 w-8 rounded-lg btn-press"
            title={isDark ? 'Light mode' : 'Dark mode'}
          >
            {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>
          <button
            onClick={() => setIsAddContactOpen(true)}
            className="btn-ghost h-8 w-8 rounded-lg btn-press"
            title="Add Contact"
          >
            <UserPlus className="h-4 w-4" />
          </button>
          <button
            onClick={() => setIsCreateGroupOpen(true)}
            className="btn-ghost h-8 w-8 rounded-lg btn-press"
            title="New Group"
          >
            <UsersRound className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* Search */}
      <div className="px-3 py-3">
        <div className="relative">
          <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search..."
            className={cn(
              'w-full rounded-lg border bg-background py-2 pl-9 pr-3 text-sm',
              'placeholder:text-muted-foreground/60',
              'ink-transition input-focus',
              'hover:border-muted-foreground/30'
            )}
          />
        </div>
      </div>

      {/* Tabs */}
      <div className="mx-3 flex rounded-lg bg-secondary p-1">
        <button
          className={cn(
            'flex flex-1 items-center justify-center gap-1.5 rounded-md py-1.5 text-sm font-medium ink-transition btn-press',
            activeTab === 'chats'
              ? 'bg-background text-foreground elevation-1'
              : 'text-muted-foreground hover:text-foreground'
          )}
          onClick={() => setActiveTab('chats')}
        >
          <MessageSquare className="h-3.5 w-3.5" />
          Chats
        </button>
        <button
          className={cn(
            'flex flex-1 items-center justify-center gap-1.5 rounded-md py-1.5 text-sm font-medium ink-transition btn-press',
            activeTab === 'users'
              ? 'bg-background text-foreground elevation-1'
              : 'text-muted-foreground hover:text-foreground'
          )}
          onClick={() => setActiveTab('users')}
        >
          <Users className="h-3.5 w-3.5" />
          Users
        </button>
      </div>

      {/* Content */}
      <ScrollArea className="flex-1 px-2 py-3">
        <div className="stagger">
          {activeTab === 'chats' ? <RoomList searchQuery={searchQuery} /> : <UserList searchQuery={searchQuery} />}
        </div>
      </ScrollArea>

      {/* User Profile */}
      <div className="border-t border-border p-3">
        <div className="flex items-center gap-3 rounded-lg bg-secondary/50 p-2.5">
          <div className="relative">
            <Avatar className="h-10 w-10">
              {user?.avatar_url ? (
                <AvatarImage src={user.avatar_url} alt={user.display_name || user.username} />
              ) : null}
              <AvatarFallback className="bg-foreground text-background text-sm font-medium">
                {getInitials(user?.display_name || user?.username || '?')}
              </AvatarFallback>
            </Avatar>
            <span className="absolute -bottom-0.5 -right-0.5 h-3 w-3 rounded-full border-2 border-card bg-success online-pulse" />
          </div>
          <div className="flex-1 min-w-0">
            <p className="truncate text-sm font-medium">{user?.display_name || user?.username}</p>
            <p className="truncate text-xs text-muted-foreground">@{user?.username}</p>
          </div>
          <div className="flex gap-0.5">
            <button
              onClick={onOpenSettings}
              className="btn-ghost h-8 w-8 rounded-lg btn-press"
              title="Settings"
            >
              <Settings className="h-4 w-4" />
            </button>
            <button
              onClick={() => logout()}
              className="btn-ghost h-8 w-8 rounded-lg hover:bg-destructive/10 hover:text-destructive btn-press"
              title="Logout"
            >
              <LogOut className="h-4 w-4" />
            </button>
          </div>
        </div>
      </div>

      {/* Create Group Modal */}
      <CreateGroupModal
        isOpen={isCreateGroupOpen}
        onClose={() => setIsCreateGroupOpen(false)}
      />

      {/* Add Contact Modal */}
      <AddContactModal
        isOpen={isAddContactOpen}
        onClose={() => setIsAddContactOpen(false)}
      />
    </div>
  );
}
