import { useState, useEffect } from 'react';
import { X, Search, UserPlus, Check, Loader2 } from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useUserStore } from '@/stores/userStore';
import { useContactStore } from '@/stores/contactStore';
import { useAuthStore } from '@/stores/authStore';
import { getInitials } from '@/lib/utils';

interface AddContactModalProps {
  isOpen: boolean;
  onClose: () => void;
  onContactAdded?: (userId: string) => void;
}

export function AddContactModal({ isOpen, onClose, onContactAdded }: AddContactModalProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [isSearching, setIsSearching] = useState(false);
  const { users, fetchUsers } = useUserStore();
  const { addContact, isContact, isBlocked } = useContactStore();
  const { user: currentUser } = useAuthStore();

  // Fetch users when modal opens
  useEffect(() => {
    if (isOpen) {
      setIsSearching(true);
      fetchUsers().finally(() => setIsSearching(false));
    }
  }, [isOpen, fetchUsers]);

  // Filter users based on search
  const filteredUsers = Object.values(users).filter((user) => {
    if (user.id === currentUser?.id) return false;
    if (!searchQuery) return true;
    const query = searchQuery.toLowerCase();
    return (
      user.username.toLowerCase().includes(query) ||
      user.display_name?.toLowerCase().includes(query)
    );
  });

  const handleAddContact = (userId: string) => {
    addContact(userId, 'accepted');
    onContactAdded?.(userId);
  };

  if (!isOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center">
      {/* Backdrop */}
      <div
        className="absolute inset-0 bg-black/50 animate-backdrop-enter"
        onClick={onClose}
      />

      {/* Modal */}
      <div className="relative w-full max-w-md mx-4 bg-card rounded-xl shadow-xl animate-modal-enter">
        {/* Header */}
        <div className="flex items-center justify-between p-4 border-b border-border">
          <h2 className="text-lg font-semibold">Add Contact</h2>
          <button
            onClick={onClose}
            className="btn-ghost h-8 w-8 rounded-lg"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Search */}
        <div className="p-4 border-b border-border">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-muted-foreground" />
            <Input
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search by username..."
              className="pl-10"
              autoFocus
            />
          </div>
        </div>

        {/* User List */}
        <div className="max-h-[400px] overflow-y-auto">
          {isSearching ? (
            <div className="flex items-center justify-center py-8">
              <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
            </div>
          ) : filteredUsers.length === 0 ? (
            <div className="py-8 text-center text-muted-foreground">
              {searchQuery ? 'No users found' : 'No users available'}
            </div>
          ) : (
            <div className="divide-y divide-border">
              {filteredUsers.map((user) => {
                const alreadyContact = isContact(user.id);
                const blocked = isBlocked(user.id);

                return (
                  <div
                    key={user.id}
                    className="flex items-center justify-between p-4 hover:bg-secondary/50 transition-colors"
                  >
                    <div className="flex items-center gap-3">
                      <div className="relative">
                        <Avatar className="h-10 w-10">
                          {user.avatar_url ? (
                            <AvatarImage src={user.avatar_url} alt={user.display_name || user.username} />
                          ) : null}
                          <AvatarFallback className="bg-secondary text-secondary-foreground">
                            {getInitials(user.display_name || user.username)}
                          </AvatarFallback>
                        </Avatar>
                        {user.is_online && (
                          <span className="absolute -bottom-0.5 -right-0.5 h-3 w-3 rounded-full border-2 border-card bg-success" />
                        )}
                      </div>
                      <div>
                        <p className="font-medium text-sm">
                          {user.display_name || user.username}
                        </p>
                        <p className="text-xs text-muted-foreground">
                          @{user.username}
                        </p>
                      </div>
                    </div>

                    {blocked ? (
                      <span className="text-xs text-muted-foreground px-2 py-1 bg-secondary rounded">
                        Blocked
                      </span>
                    ) : alreadyContact ? (
                      <span className="flex items-center gap-1 text-xs text-success px-2 py-1 bg-success/10 rounded">
                        <Check className="h-3 w-3" />
                        Contact
                      </span>
                    ) : (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => handleAddContact(user.id)}
                      >
                        <UserPlus className="h-4 w-4 mr-1" />
                        Add
                      </Button>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Footer */}
        <div className="p-4 border-t border-border">
          <p className="text-xs text-muted-foreground text-center">
            Add contacts to easily start conversations and verify their identity
          </p>
        </div>
      </div>
    </div>
  );
}
