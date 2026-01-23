import { UserPlus, MessageSquare } from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { useUserStore } from '@/stores/userStore';
import { useRoomStore } from '@/stores/roomStore';
import { useAuthStore } from '@/stores/authStore';
import { cn, getInitials } from '@/lib/utils';

interface UserListProps {
  searchQuery?: string;
}

export function UserList({ searchQuery = '' }: UserListProps) {
  const { users } = useUserStore();
  const { getOrCreateDm, setCurrentRoom } = useRoomStore();
  const { user: currentUser } = useAuthStore();

  const userList = Object.values(users).filter((u) => u.id !== currentUser?.id);

  const handleUserClick = async (userId: string) => {
    const room = await getOrCreateDm(userId);
    if (room) {
      setCurrentRoom(room.id);
    }
  };

  const filteredUsers = userList.filter((user) => {
    if (!searchQuery.trim()) return true;
    const name = (user.display_name || user.username).toLowerCase();
    const username = user.username.toLowerCase();
    const query = searchQuery.toLowerCase();
    return name.includes(query) || username.includes(query);
  });

  const sortedUsers = [...filteredUsers].sort((a, b) => {
    if (a.is_online && !b.is_online) return -1;
    if (!a.is_online && b.is_online) return 1;
    return (a.display_name || a.username).localeCompare(b.display_name || b.username);
  });

  if (userList.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center p-8 text-center">
        <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-secondary">
          <UserPlus className="h-5 w-5 text-muted-foreground" />
        </div>
        <p className="text-sm text-muted-foreground">No other users</p>
        <p className="text-xs text-muted-foreground/70 mt-1">Invite friends to join</p>
      </div>
    );
  }

  if (sortedUsers.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center p-8 text-center">
        <p className="text-sm text-muted-foreground">No results found</p>
      </div>
    );
  }

  const onlineUsers = sortedUsers.filter((u) => u.is_online);
  const offlineUsers = sortedUsers.filter((u) => !u.is_online);

  return (
    <div className="space-y-4">
      {onlineUsers.length > 0 && (
        <div>
          <div className="flex items-center gap-2 px-2 py-1.5">
            <span className="h-2 w-2 rounded-full bg-success online-pulse" />
            <span className="text-xs font-medium text-muted-foreground">
              Online ({onlineUsers.length})
            </span>
          </div>
          <div className="space-y-0.5">
            {onlineUsers.map((user, index) => (
              <UserItem key={user.id} user={user} onClick={() => handleUserClick(user.id)} animationDelay={index * 25} />
            ))}
          </div>
        </div>
      )}

      {offlineUsers.length > 0 && (
        <div>
          <div className="flex items-center gap-2 px-2 py-1.5">
            <span className="h-2 w-2 rounded-full bg-muted-foreground/40" />
            <span className="text-xs font-medium text-muted-foreground">
              Offline ({offlineUsers.length})
            </span>
          </div>
          <div className="space-y-0.5">
            {offlineUsers.map((user, index) => (
              <UserItem key={user.id} user={user} onClick={() => handleUserClick(user.id)} animationDelay={index * 25} />
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

interface UserItemProps {
  user: {
    id: string;
    username: string;
    display_name?: string;
    avatar_url?: string;
    is_online: boolean;
    status: string;
  };
  onClick: () => void;
  animationDelay?: number;
}

function UserItem({ user, onClick, animationDelay = 0 }: UserItemProps) {
  return (
    <button
      onClick={onClick}
      className="group flex w-full items-center gap-3 rounded-lg p-2.5 text-left ink-transition hover:bg-muted/50 list-item-animate btn-press"
      style={{ animationDelay: `${animationDelay}ms` }}
    >
      <div className="relative">
        <Avatar className="h-10 w-10">
          {user.avatar_url ? (
            <AvatarImage src={user.avatar_url} alt={user.display_name || user.username} />
          ) : null}
          <AvatarFallback className={cn(
            'text-xs font-medium',
            user.is_online
              ? 'bg-primary/10 text-primary'
              : 'bg-secondary text-secondary-foreground'
          )}>
            {getInitials(user.display_name || user.username)}
          </AvatarFallback>
        </Avatar>
        <span
          className={cn(
            'absolute -bottom-0.5 -right-0.5 h-3 w-3 rounded-full border-2 border-card',
            user.is_online ? 'bg-success online-pulse' : 'bg-muted-foreground/40'
          )}
        />
      </div>
      <div className="flex-1 min-w-0">
        <p className="truncate text-sm font-medium group-hover:text-primary ink-transition">
          {user.display_name || user.username}
        </p>
        <p className="truncate text-xs text-muted-foreground">
          @{user.username}
        </p>
      </div>
      <div className="opacity-0 group-hover:opacity-100 ink-transition">
        <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-primary/10 text-primary">
          <MessageSquare className="h-4 w-4" />
        </div>
      </div>
    </button>
  );
}
