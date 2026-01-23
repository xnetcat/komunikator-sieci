import { useState } from 'react';
import { X, Search, Check, UserPlus } from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import { useUserStore } from '@/stores/userStore';
import { useRoomStore } from '@/stores/roomStore';
import { useAuthStore } from '@/stores/authStore';
import { cn, getInitials } from '@/lib/utils';
import type { Room } from '@/types';

interface AddMemberModalProps {
  isOpen: boolean;
  onClose: () => void;
  room: Room;
  existingMembers: string[];
  onMemberAdded: () => void;
}

export function AddMemberModal({
  isOpen,
  onClose,
  room,
  existingMembers,
  onMemberAdded,
}: AddMemberModalProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedMembers, setSelectedMembers] = useState<string[]>([]);
  const [isAdding, setIsAdding] = useState(false);

  const { users } = useUserStore();
  const { addMembers } = useRoomStore();
  const { user: currentUser } = useAuthStore();

  // Filter users who are not already members
  const availableUsers = Object.values(users).filter(
    (u) => u.id !== currentUser?.id && !existingMembers.includes(u.id)
  );

  const filteredUsers = availableUsers.filter((user) => {
    if (!searchQuery.trim()) return true;
    const name = (user.display_name || user.username).toLowerCase();
    const username = user.username.toLowerCase();
    const query = searchQuery.toLowerCase();
    return name.includes(query) || username.includes(query);
  });

  const toggleMember = (userId: string) => {
    setSelectedMembers((prev) =>
      prev.includes(userId) ? prev.filter((id) => id !== userId) : [...prev, userId]
    );
  };

  const handleAdd = async () => {
    if (selectedMembers.length === 0) return;

    setIsAdding(true);
    try {
      const success = await addMembers(room.id, selectedMembers);
      if (success) {
        onMemberAdded();
        onClose();
        // Reset state
        setSearchQuery('');
        setSelectedMembers([]);
      }
    } finally {
      setIsAdding(false);
    }
  };

  const handleClose = () => {
    onClose();
    setSearchQuery('');
    setSelectedMembers([]);
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-[60] flex items-center justify-center">
      {/* Backdrop */}
      <div className="absolute inset-0 bg-black/50 backdrop-blur-sm animate-backdrop-enter" onClick={handleClose} />

      {/* Modal */}
      <div className="relative z-10 w-full max-w-md mx-4 bg-background rounded-2xl shadow-xl border border-border overflow-hidden animate-modal-enter">
        {/* Header */}
        <div className="flex items-center justify-between p-4 border-b border-border">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-primary/10">
              <UserPlus className="h-5 w-5 text-primary" />
            </div>
            <div>
              <h2 className="text-lg font-semibold">Add Members</h2>
              <p className="text-sm text-muted-foreground">{room.name}</p>
            </div>
          </div>
          <button
            onClick={handleClose}
            className="flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground hover:bg-muted hover:text-foreground transition-colors"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Content */}
        <div className="p-4 space-y-4">
          {/* Search */}
          <div className="relative">
            <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search users..."
              className="pl-9"
            />
          </div>

          {/* Selected count */}
          {selectedMembers.length > 0 && (
            <p className="text-sm text-muted-foreground">
              {selectedMembers.length} user{selectedMembers.length > 1 ? 's' : ''} selected
            </p>
          )}

          {/* User List */}
          <ScrollArea className="h-64 rounded-lg border border-border">
            <div className="p-2 space-y-1">
              {filteredUsers.length === 0 ? (
                <div className="flex flex-col items-center justify-center py-8 text-center">
                  <p className="text-sm text-muted-foreground">
                    {availableUsers.length === 0
                      ? 'All users are already members'
                      : 'No users found'}
                  </p>
                </div>
              ) : (
                filteredUsers.map((user) => {
                  const isSelected = selectedMembers.includes(user.id);
                  return (
                    <button
                      key={user.id}
                      onClick={() => toggleMember(user.id)}
                      className={cn(
                        'flex w-full items-center gap-3 rounded-lg p-2 text-left transition-colors',
                        isSelected ? 'bg-primary/10' : 'hover:bg-muted/50'
                      )}
                    >
                      <div className="relative">
                        <Avatar className="h-9 w-9">
                          {user.avatar_url ? (
                            <AvatarImage src={user.avatar_url} alt={user.display_name || user.username} />
                          ) : null}
                          <AvatarFallback className="text-xs">
                            {getInitials(user.display_name || user.username)}
                          </AvatarFallback>
                        </Avatar>
                        {user.is_online && (
                          <span className="absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 border-background bg-green-500" />
                        )}
                      </div>
                      <div className="flex-1 min-w-0">
                        <p className="text-sm font-medium truncate">
                          {user.display_name || user.username}
                        </p>
                        <p className="text-xs text-muted-foreground truncate">@{user.username}</p>
                      </div>
                      <div
                        className={cn(
                          'flex h-5 w-5 items-center justify-center rounded-full border-2 transition-colors',
                          isSelected
                            ? 'border-primary bg-primary text-primary-foreground'
                            : 'border-muted-foreground/30'
                        )}
                      >
                        {isSelected && <Check className="h-3 w-3" />}
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </ScrollArea>
        </div>

        {/* Footer */}
        <div className="flex items-center justify-end gap-2 p-4 border-t border-border bg-muted/30">
          <Button variant="ghost" onClick={handleClose}>
            Cancel
          </Button>
          <Button onClick={handleAdd} disabled={selectedMembers.length === 0 || isAdding}>
            {isAdding ? 'Adding...' : `Add ${selectedMembers.length > 0 ? selectedMembers.length : ''} Member${selectedMembers.length !== 1 ? 's' : ''}`}
          </Button>
        </div>
      </div>
    </div>
  );
}
