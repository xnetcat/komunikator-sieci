import { useState, useEffect } from 'react';
import { X, Users, UserPlus, LogOut, Crown, Pencil } from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ScrollArea } from '@/components/ui/scroll-area';
import { useUserStore } from '@/stores/userStore';
import { useRoomStore } from '@/stores/roomStore';
import { useAuthStore } from '@/stores/authStore';
import { getInitials } from '@/lib/utils';
import type { Room, RoomMember } from '@/types';
import { AddMemberModal } from './AddMemberModal';

interface GroupInfoPanelProps {
  room: Room;
  isOpen: boolean;
  onClose: () => void;
}

export function GroupInfoPanel({ room, isOpen, onClose }: GroupInfoPanelProps) {
  const [members, setMembers] = useState<RoomMember[]>([]);
  const [isLoading, setIsLoading] = useState(false);
  const [isAddMemberOpen, setIsAddMemberOpen] = useState(false);
  const [isEditingName, setIsEditingName] = useState(false);
  const [editedName, setEditedName] = useState(room.name);
  const [isLeaving, setIsLeaving] = useState(false);

  const { users } = useUserStore();
  const { getRoomMembers, removeMember, leaveRoom, updateRoomSettings } = useRoomStore();
  const { user: currentUser } = useAuthStore();

  const isAdmin = members.some(
    (m) => m.user_id === currentUser?.id && m.role === 'admin'
  );

  useEffect(() => {
    if (isOpen) {
      loadMembers();
    }
  }, [isOpen, room.id]);

  const loadMembers = async () => {
    setIsLoading(true);
    try {
      const membersList = await getRoomMembers(room.id);
      setMembers(membersList);
    } finally {
      setIsLoading(false);
    }
  };

  const handleRemoveMember = async (userId: string) => {
    if (!isAdmin || userId === currentUser?.id) return;

    const success = await removeMember(room.id, userId);
    if (success) {
      setMembers((prev) => prev.filter((m) => m.user_id !== userId));
    }
  };

  const handleLeaveGroup = async () => {
    if (isLeaving) return;

    setIsLeaving(true);
    try {
      const success = await leaveRoom(room.id);
      if (success) {
        onClose();
      }
    } finally {
      setIsLeaving(false);
    }
  };

  const handleSaveName = async () => {
    if (!editedName.trim() || editedName === room.name) {
      setIsEditingName(false);
      return;
    }

    await updateRoomSettings(room.id, editedName.trim());
    setIsEditingName(false);
  };

  const handleMemberAdded = () => {
    loadMembers();
  };

  if (!isOpen) return null;

  return (
    <>
      <div className="fixed inset-0 z-50 flex items-center justify-center">
        {/* Backdrop */}
        <div className="absolute inset-0 bg-black/50 backdrop-blur-sm animate-backdrop-enter" onClick={onClose} />

        {/* Panel */}
        <div className="relative z-10 w-full max-w-md mx-4 bg-background rounded-2xl shadow-xl border border-border overflow-hidden animate-modal-enter">
          {/* Header */}
          <div className="flex items-center justify-between p-4 border-b border-border">
            <h2 className="text-lg font-semibold">Group Info</h2>
            <button
              onClick={onClose}
              className="flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground hover:bg-muted hover:text-foreground transition-colors btn-press"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Group Info */}
          <div className="p-4 border-b border-border">
            <div className="flex items-center gap-4">
              <Avatar className="h-16 w-16">
                {room.avatar_url ? (
                  <AvatarImage src={room.avatar_url} alt={room.name} />
                ) : null}
                <AvatarFallback className="bg-gradient-to-br from-violet-500/20 to-pink-500/20 text-foreground text-lg">
                  <Users className="h-6 w-6" />
                </AvatarFallback>
              </Avatar>
              <div className="flex-1 min-w-0">
                {isEditingName ? (
                  <div className="flex items-center gap-2">
                    <Input
                      value={editedName}
                      onChange={(e) => setEditedName(e.target.value)}
                      className="h-8 text-sm"
                      autoFocus
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') handleSaveName();
                        if (e.key === 'Escape') {
                          setIsEditingName(false);
                          setEditedName(room.name);
                        }
                      }}
                    />
                    <Button size="sm" onClick={handleSaveName}>
                      Save
                    </Button>
                  </div>
                ) : (
                  <div className="flex items-center gap-2">
                    <h3 className="text-lg font-semibold truncate">{room.name}</h3>
                    {isAdmin && (
                      <button
                        onClick={() => setIsEditingName(true)}
                        className="flex h-6 w-6 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground transition-colors btn-press"
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                )}
                <p className="text-sm text-muted-foreground">
                  {room.members.length} members
                </p>
              </div>
            </div>
          </div>

          {/* Members Section */}
          <div className="p-4">
            <div className="flex items-center justify-between mb-3">
              <span className="text-sm font-medium text-muted-foreground">Members</span>
              {isAdmin && (
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setIsAddMemberOpen(true)}
                  className="h-8 gap-1.5"
                >
                  <UserPlus className="h-4 w-4" />
                  Add
                </Button>
              )}
            </div>

            <ScrollArea className="h-64">
              {isLoading ? (
                <div className="flex items-center justify-center py-8">
                  <div className="h-6 w-6 border-2 border-primary border-t-transparent rounded-full animate-spin" />
                </div>
              ) : (
                <div className="space-y-1">
                  {members.map((member) => {
                    const user = users[member.user_id];
                    if (!user) return null;

                    const isCurrentUser = member.user_id === currentUser?.id;
                    const isMemberAdmin = member.role === 'admin';

                    return (
                      <div
                        key={member.user_id}
                        className="flex items-center gap-3 rounded-lg p-2 hover:bg-muted/50 transition-colors"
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
                          <div className="flex items-center gap-2">
                            <p className="text-sm font-medium truncate">
                              {user.display_name || user.username}
                              {isCurrentUser && (
                                <span className="ml-1 text-muted-foreground">(You)</span>
                              )}
                            </p>
                            {isMemberAdmin && (
                              <Crown className="h-3.5 w-3.5 text-amber-500" />
                            )}
                          </div>
                          <p className="text-xs text-muted-foreground truncate">@{user.username}</p>
                        </div>
                        {isAdmin && !isCurrentUser && (
                          <button
                            onClick={() => handleRemoveMember(member.user_id)}
                            className="flex h-7 w-7 items-center justify-center rounded text-muted-foreground hover:bg-destructive/10 hover:text-destructive transition-colors btn-press"
                            title="Remove member"
                          >
                            <X className="h-4 w-4" />
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </ScrollArea>
          </div>

          {/* Footer Actions */}
          <div className="p-4 border-t border-border bg-muted/30">
            <Button
              variant="destructive"
              className="w-full gap-2"
              onClick={handleLeaveGroup}
              disabled={isLeaving}
            >
              <LogOut className="h-4 w-4" />
              {isLeaving ? 'Leaving...' : 'Leave Group'}
            </Button>
          </div>
        </div>
      </div>

      {/* Add Member Modal */}
      <AddMemberModal
        isOpen={isAddMemberOpen}
        onClose={() => setIsAddMemberOpen(false)}
        room={room}
        existingMembers={members.map((m) => m.user_id)}
        onMemberAdded={handleMemberAdded}
      />
    </>
  );
}
