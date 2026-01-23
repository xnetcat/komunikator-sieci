import { useState, useRef, useEffect } from 'react';
import { Phone, Video, MoreVertical, ChevronLeft, Users, Info, Search, Bell, BellOff, Trash2, LogOut, Lock, LockOpen, ShieldCheck, Shield } from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { useRoomStore } from '@/stores/roomStore';
import { useUserStore } from '@/stores/userStore';
import { useAuthStore } from '@/stores/authStore';
import { useCallStore } from '@/stores/callStore';
import { useSettingsStore } from '@/stores/settingsStore';
import { cn, getInitials } from '@/lib/utils';
import { GroupInfoPanel } from '@/components/groups';
import { SearchInChat } from './SearchInChat';
import { E2EESetupModal } from '@/components/e2ee';

export function ChatHeader() {
  const [isGroupInfoOpen, setIsGroupInfoOpen] = useState(false);
  const [isMenuOpen, setIsMenuOpen] = useState(false);
  const [isMuted, setIsMuted] = useState(false);
  const [isSearchOpen, setIsSearchOpen] = useState(false);
  const [isE2EESetupOpen, setIsE2EESetupOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const { rooms, currentRoomId, setCurrentRoom, leaveRoom, deleteRoom } = useRoomStore();
  const { users } = useUserStore();
  const { user: currentUser } = useAuthStore();
  const { startCall, callState } = useCallStore();
  const { isRoomE2EEEnabled, setRoomE2EE, isRoomVerified } = useSettingsStore();

  const currentRoom = rooms.find((r) => r.id === currentRoomId);

  // Close menu when clicking outside
  useEffect(() => {
    const handleClickOutside = (event: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(event.target as Node)) {
        setIsMenuOpen(false);
      }
    };

    if (isMenuOpen) {
      document.addEventListener('mousedown', handleClickOutside);
    }
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, [isMenuOpen]);

  if (!currentRoom) return null;

  const getRoomDisplayName = () => {
    if (currentRoom.room_type === 'direct') {
      const otherUserId = currentRoom.members.find((id) => id !== currentUser?.id);
      if (otherUserId) {
        const otherUser = users[otherUserId];
        return otherUser?.display_name || otherUser?.username || currentRoom.name;
      }
    }
    return currentRoom.name;
  };

  const getRoomAvatar = () => {
    if (currentRoom.room_type === 'direct') {
      const otherUserId = currentRoom.members.find((id) => id !== currentUser?.id);
      if (otherUserId) {
        return users[otherUserId]?.avatar_url;
      }
    }
    return undefined;
  };

  const getOnlineStatus = () => {
    if (currentRoom.room_type === 'direct') {
      const otherUserId = currentRoom.members.find((id) => id !== currentUser?.id);
      if (otherUserId) {
        return users[otherUserId]?.is_online;
      }
    }
    return false;
  };

  const getStatusText = () => {
    if (currentRoom.room_type === 'direct') {
      return getOnlineStatus() ? 'Online' : 'Offline';
    }
    const onlineCount = currentRoom.members.filter((id) => users[id]?.is_online).length;
    return `${currentRoom.members.length} members, ${onlineCount} online`;
  };

  const getOtherUserId = () => {
    if (currentRoom.room_type === 'direct') {
      return currentRoom.members.find((id) => id !== currentUser?.id);
    }
    return undefined;
  };

  const handleVoiceCall = () => {
    const otherUserId = getOtherUserId();
    if (otherUserId && callState === 'idle') {
      const displayName = getRoomDisplayName();
      startCall(otherUserId, displayName, 'audio');
    }
  };

  const handleVideoCall = () => {
    const otherUserId = getOtherUserId();
    if (otherUserId && callState === 'idle') {
      const displayName = getRoomDisplayName();
      startCall(otherUserId, displayName, 'video');
    }
  };

  const displayName = getRoomDisplayName();
  const avatarUrl = getRoomAvatar();
  const isOnline = getOnlineStatus();
  const canCall = currentRoom.room_type === 'direct' && callState === 'idle';

  return (
    <div className="flex h-14 items-center justify-between border-b border-border bg-background px-4">
      {/* Left section */}
      <div className="flex items-center gap-3">
        {/* Mobile back button */}
        <button
          onClick={() => setCurrentRoom(null)}
          className="btn-ghost h-8 w-8 rounded-lg md:hidden btn-press"
        >
          <ChevronLeft className="h-5 w-5" />
        </button>

        {/* Avatar */}
        <div className="relative">
          <Avatar className="h-9 w-9">
            {avatarUrl ? <AvatarImage src={avatarUrl} alt={displayName} /> : null}
            <AvatarFallback className={cn(
              currentRoom.room_type === 'group'
                ? 'bg-secondary text-secondary-foreground'
                : 'bg-foreground text-background'
            )}>
              {currentRoom.room_type === 'group' ? (
                <Users className="h-4 w-4" />
              ) : (
                <span className="text-xs font-medium">{getInitials(displayName)}</span>
              )}
            </AvatarFallback>
          </Avatar>
          {currentRoom.room_type === 'direct' && (
            <span
              className={cn(
                'absolute -bottom-0.5 -right-0.5 h-2.5 w-2.5 rounded-full border-2 border-background',
                isOnline ? 'bg-success online-pulse' : 'bg-muted-foreground/40'
              )}
            />
          )}
        </div>

        {/* Info */}
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <h2 className="text-sm font-medium truncate">{displayName}</h2>
            {/* E2EE Indicator */}
            {currentRoomId && currentRoom.room_type === 'direct' && (
              <button
                onClick={() => setIsE2EESetupOpen(true)}
                className={cn(
                  'flex items-center gap-0.5 px-1.5 py-0.5 rounded text-[10px] font-medium transition-colors',
                  isRoomE2EEEnabled(currentRoomId)
                    ? isRoomVerified(currentRoomId)
                      ? 'bg-success/10 text-success hover:bg-success/20'
                      : 'bg-primary/10 text-primary hover:bg-primary/20'
                    : 'bg-muted text-muted-foreground hover:bg-muted/80'
                )}
                title={
                  isRoomE2EEEnabled(currentRoomId)
                    ? isRoomVerified(currentRoomId)
                      ? 'End-to-end encrypted & verified - Click to manage'
                      : 'End-to-end encrypted - Click to verify'
                    : 'Click to enable encryption'
                }
              >
                {isRoomE2EEEnabled(currentRoomId) ? (
                  isRoomVerified(currentRoomId) ? (
                    <ShieldCheck className="h-3 w-3" />
                  ) : (
                    <Shield className="h-3 w-3" />
                  )
                ) : (
                  <Lock className="h-3 w-3" />
                )}
              </button>
            )}
          </div>
          <p className={cn(
            'text-xs truncate',
            isOnline ? 'text-success' : 'text-muted-foreground'
          )}>
            {getStatusText()}
          </p>
        </div>
      </div>

      {/* Right section */}
      <div className="flex items-center gap-0.5">
        <button
          onClick={handleVoiceCall}
          disabled={!canCall}
          className={cn(
            'btn-ghost h-8 w-8 rounded-lg btn-press',
            !canCall && 'opacity-40 cursor-not-allowed'
          )}
          title={canCall ? 'Voice call' : 'Voice calls only available in direct messages'}
        >
          <Phone className="h-4 w-4" />
        </button>
        <button
          onClick={handleVideoCall}
          disabled={!canCall}
          className={cn(
            'btn-ghost h-8 w-8 rounded-lg btn-press',
            !canCall && 'opacity-40 cursor-not-allowed'
          )}
          title={canCall ? 'Video call' : 'Video calls only available in direct messages'}
        >
          <Video className="h-4 w-4" />
        </button>
        {currentRoom.room_type === 'group' && (
          <>
            <div className="mx-1 h-5 w-px bg-border" />
            <button
              onClick={() => setIsGroupInfoOpen(true)}
              className="btn-ghost h-8 w-8 rounded-lg btn-press"
              title="Group info"
            >
              <Info className="h-4 w-4" />
            </button>
          </>
        )}
        <div className="mx-1 h-5 w-px bg-border" />
        <div className="relative" ref={menuRef}>
          <button
            onClick={() => setIsMenuOpen(!isMenuOpen)}
            className={cn(
              'btn-ghost h-8 w-8 rounded-lg btn-press',
              isMenuOpen && 'bg-secondary'
            )}
            title="More options"
          >
            <MoreVertical className="h-4 w-4" />
          </button>

          {/* Dropdown Menu */}
          {isMenuOpen && (
            <div className="absolute right-0 top-full mt-1 w-56 rounded-lg border border-border bg-card shadow-lg animate-fade-in z-50">
              <div className="py-1">
                <button
                  onClick={() => {
                    setIsSearchOpen(true);
                    setIsMenuOpen(false);
                  }}
                  className="flex w-full items-center gap-3 px-3 py-2 text-sm hover:bg-secondary transition-colors"
                >
                  <Search className="h-4 w-4 text-muted-foreground" />
                  Search in chat
                </button>
                <button
                  onClick={() => {
                    setIsMuted(!isMuted);
                    setIsMenuOpen(false);
                  }}
                  className="flex w-full items-center gap-3 px-3 py-2 text-sm hover:bg-secondary transition-colors"
                >
                  {isMuted ? (
                    <>
                      <Bell className="h-4 w-4 text-muted-foreground" />
                      Unmute notifications
                    </>
                  ) : (
                    <>
                      <BellOff className="h-4 w-4 text-muted-foreground" />
                      Mute notifications
                    </>
                  )}
                </button>
                {currentRoom.room_type === 'group' && (
                  <button
                    onClick={() => {
                      setIsGroupInfoOpen(true);
                      setIsMenuOpen(false);
                    }}
                    className="flex w-full items-center gap-3 px-3 py-2 text-sm hover:bg-secondary transition-colors"
                  >
                    <Info className="h-4 w-4 text-muted-foreground" />
                    Group info
                  </button>
                )}
                <div className="my-1 border-t border-border" />
                {/* E2EE Toggle */}
                <button
                  onClick={() => {
                    if (currentRoomId) {
                      const isEnabled = isRoomE2EEEnabled(currentRoomId);
                      setRoomE2EE(currentRoomId, !isEnabled);
                    }
                    setIsMenuOpen(false);
                  }}
                  className="flex w-full items-center justify-between px-3 py-2 text-sm hover:bg-secondary transition-colors"
                >
                  <div className="flex items-center gap-3">
                    {currentRoomId && isRoomE2EEEnabled(currentRoomId) ? (
                      <Lock className="h-4 w-4 text-primary" />
                    ) : (
                      <LockOpen className="h-4 w-4 text-muted-foreground" />
                    )}
                    <span>End-to-end encryption</span>
                  </div>
                  <div
                    className={cn(
                      'h-5 w-9 rounded-full relative transition-colors',
                      currentRoomId && isRoomE2EEEnabled(currentRoomId)
                        ? 'bg-primary'
                        : 'bg-muted'
                    )}
                  >
                    <div
                      className={cn(
                        'absolute top-0.5 h-4 w-4 rounded-full bg-white shadow transition-transform',
                        currentRoomId && isRoomE2EEEnabled(currentRoomId)
                          ? 'translate-x-4'
                          : 'translate-x-0.5'
                      )}
                    />
                  </div>
                </button>
                {currentRoomId && isRoomE2EEEnabled(currentRoomId) && (
                  <div className="px-3 py-1.5 text-[11px] text-muted-foreground bg-secondary/50 mx-2 rounded mb-1">
                    Messages are encrypted end-to-end. Only you and the recipient can read them.
                  </div>
                )}
                <div className="my-1 border-t border-border" />
                {currentRoom.room_type === 'group' ? (
                  <button
                    onClick={() => {
                      if (confirm('Are you sure you want to leave this group?')) {
                        leaveRoom(currentRoom.id);
                        setCurrentRoom(null);
                      }
                      setIsMenuOpen(false);
                    }}
                    className="flex w-full items-center gap-3 px-3 py-2 text-sm text-destructive hover:bg-destructive/10 transition-colors"
                  >
                    <LogOut className="h-4 w-4" />
                    Leave group
                  </button>
                ) : (
                  <button
                    onClick={async () => {
                      if (confirm('Are you sure you want to delete this conversation? This cannot be undone.')) {
                        if (deleteRoom) {
                          await deleteRoom(currentRoom.id);
                        }
                        setCurrentRoom(null);
                      }
                      setIsMenuOpen(false);
                    }}
                    className="flex w-full items-center gap-3 px-3 py-2 text-sm text-destructive hover:bg-destructive/10 transition-colors"
                  >
                    <Trash2 className="h-4 w-4" />
                    Delete conversation
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Group Info Panel */}
      {currentRoom.room_type === 'group' && (
        <GroupInfoPanel
          room={currentRoom}
          isOpen={isGroupInfoOpen}
          onClose={() => setIsGroupInfoOpen(false)}
        />
      )}

      {/* Search in Chat */}
      {isSearchOpen && (
        <SearchInChat
          roomId={currentRoom.id}
          onClose={() => setIsSearchOpen(false)}
        />
      )}

      {/* E2EE Setup Modal */}
      {isE2EESetupOpen && currentRoom.room_type === 'direct' && getOtherUserId() && (
        <E2EESetupModal
          isOpen={isE2EESetupOpen}
          onClose={() => setIsE2EESetupOpen(false)}
          roomId={currentRoom.id}
          peerId={getOtherUserId()!}
          peerName={displayName}
        />
      )}
    </div>
  );
}
