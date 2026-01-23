import { MessageSquare, Users } from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { useRoomStore } from '@/stores/roomStore';
import { useUserStore } from '@/stores/userStore';
import { useAuthStore } from '@/stores/authStore';
import { cn, getInitials } from '@/lib/utils';

interface RoomListProps {
  searchQuery?: string;
}

export function RoomList({ searchQuery = '' }: RoomListProps) {
  const { rooms, currentRoomId, setCurrentRoom } = useRoomStore();
  const { users } = useUserStore();
  const { user: currentUser } = useAuthStore();

  const getRoomDisplayName = (room: typeof rooms[0]) => {
    if (room.room_type === 'direct') {
      const otherUserId = room.members.find((id) => id !== currentUser?.id);
      if (otherUserId) {
        const otherUser = users[otherUserId];
        return otherUser?.display_name || otherUser?.username || room.name;
      }
    }
    return room.name;
  };

  const getRoomAvatar = (room: typeof rooms[0]) => {
    if (room.room_type === 'direct') {
      const otherUserId = room.members.find((id) => id !== currentUser?.id);
      if (otherUserId) {
        const otherUser = users[otherUserId];
        return otherUser?.avatar_url;
      }
    }
    return undefined;
  };

  const isRoomOnline = (room: typeof rooms[0]) => {
    if (room.room_type === 'direct') {
      const otherUserId = room.members.find((id) => id !== currentUser?.id);
      if (otherUserId) {
        const otherUser = users[otherUserId];
        return otherUser?.is_online;
      }
    }
    return false;
  };

  const filteredRooms = rooms.filter((room) => {
    if (!searchQuery.trim()) return true;
    const displayName = getRoomDisplayName(room).toLowerCase();
    return displayName.includes(searchQuery.toLowerCase());
  });

  if (rooms.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center p-8 text-center">
        <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl bg-secondary">
          <MessageSquare className="h-5 w-5 text-muted-foreground" />
        </div>
        <p className="text-sm text-muted-foreground">No conversations yet</p>
        <p className="text-xs text-muted-foreground/70 mt-1">Start from the Users tab</p>
      </div>
    );
  }

  if (filteredRooms.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center p-8 text-center">
        <p className="text-sm text-muted-foreground">No results found</p>
      </div>
    );
  }

  return (
    <div className="space-y-0.5 list-stagger">
      {filteredRooms.map((room, index) => {
        const displayName = getRoomDisplayName(room);
        const avatarUrl = getRoomAvatar(room);
        const isOnline = isRoomOnline(room);
        const isSelected = room.id === currentRoomId;

        return (
          <button
            key={room.id}
            onClick={() => setCurrentRoom(room.id)}
            className={cn(
              'flex w-full items-center gap-3 rounded-lg p-2.5 text-left ink-transition list-item-animate btn-press',
              isSelected
                ? 'bg-primary/10'
                : 'hover:bg-muted/50'
            )}
            style={{ animationDelay: `${index * 25}ms` }}
          >
            <div className="relative">
              <Avatar className="h-10 w-10">
                {avatarUrl ? <AvatarImage src={avatarUrl} alt={displayName} /> : null}
                <AvatarFallback className={cn(
                  'text-xs font-medium',
                  isSelected
                    ? 'bg-primary text-primary-foreground'
                    : 'bg-secondary text-secondary-foreground'
                )}>
                  {room.room_type === 'group' ? (
                    <Users className="h-4 w-4" />
                  ) : (
                    getInitials(displayName)
                  )}
                </AvatarFallback>
              </Avatar>
              {room.room_type === 'direct' && (
                <span className={cn(
                  'absolute -bottom-0.5 -right-0.5 h-3 w-3 rounded-full border-2 border-card',
                  isOnline ? 'bg-success online-pulse' : 'bg-muted-foreground/40'
                )} />
              )}
            </div>
            <div className="flex-1 min-w-0">
              <p className={cn(
                'truncate text-sm font-medium',
                isSelected && 'text-primary'
              )}>
                {displayName}
              </p>
              <p className="truncate text-xs text-muted-foreground">
                {room.room_type === 'group' ? `${room.members.length} members` : (isOnline ? 'Online' : 'Offline')}
              </p>
            </div>
            {isSelected && (
              <div className="h-6 w-1 rounded-full bg-primary" />
            )}
          </button>
        );
      })}
    </div>
  );
}
