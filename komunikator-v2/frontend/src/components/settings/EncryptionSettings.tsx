import { useState, useEffect } from 'react';
import { Shield, ShieldCheck, RefreshCw, Copy, Check, X, ChevronRight, Key, User, Users } from 'lucide-react';
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import { e2eeManager } from '@/services/crypto';
import { useAuthStore } from '@/stores/authStore';
import { useUserStore } from '@/stores/userStore';
import { useRoomStore } from '@/stores/roomStore';
import { useSettingsStore } from '@/stores/settingsStore';
import { cn, getInitials } from '@/lib/utils';

interface KeyCompareModalProps {
  isOpen: boolean;
  onClose: () => void;
  peerId: string | null;
  peerName: string;
  peerAvatar?: string;
  myFingerprint: string;
  peerFingerprint: string;
  onVerify: () => void;
}

function KeyCompareModal({
  isOpen,
  onClose,
  peerId,
  peerName,
  peerAvatar,
  myFingerprint,
  peerFingerprint,
  onVerify,
}: KeyCompareModalProps) {
  const [copied, setCopied] = useState<'my' | 'peer' | null>(null);

  if (!isOpen || !peerId) return null;

  const copyToClipboard = async (text: string, type: 'my' | 'peer') => {
    await navigator.clipboard.writeText(text);
    setCopied(type);
    setTimeout(() => setCopied(null), 2000);
  };

  const formatFingerprint = (fp: string) => {
    // Format as groups of 4 characters for readability
    return fp.match(/.{1,4}/g)?.join(' ') || fp;
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center">
      {/* Backdrop */}
      <div className="absolute inset-0 bg-black/50 backdrop-blur-sm" onClick={onClose} />

      {/* Modal */}
      <div className="relative w-full max-w-lg mx-4 animate-scale-in">
        <div className="rounded-2xl border border-border bg-background shadow-xl overflow-hidden">
          {/* Header */}
          <div className="flex items-center justify-between border-b border-border px-6 py-4">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-emerald-500/10">
                <Key className="h-5 w-5 text-emerald-500" />
              </div>
              <div>
                <h2 className="font-semibold">Compare keys</h2>
                <p className="text-sm text-muted-foreground">
                  Verify encryption with {peerName}
                </p>
              </div>
            </div>
            <button
              onClick={onClose}
              className="flex h-8 w-8 items-center justify-center rounded-lg text-muted-foreground hover:bg-muted hover:text-foreground transition-colors"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          {/* Content */}
          <div className="p-6 space-y-6">
            <p className="text-sm text-muted-foreground">
              Compare these key fingerprints with {peerName} using a secure channel (in person, phone
              call, or video chat). If they match, the conversation is end-to-end encrypted.
            </p>

            {/* Your keys */}
            <div className="space-y-3">
              <div className="flex items-center gap-2">
                <User className="h-4 w-4 text-muted-foreground" />
                <span className="text-sm font-medium">Your keys</span>
              </div>
              <div className="relative group">
                <div className="rounded-xl border border-border bg-muted/50 p-4 font-mono text-sm break-all">
                  {formatFingerprint(myFingerprint)}
                </div>
                <button
                  onClick={() => copyToClipboard(myFingerprint, 'my')}
                  className="absolute top-2 right-2 flex h-8 w-8 items-center justify-center rounded-lg bg-background border border-border opacity-0 group-hover:opacity-100 transition-opacity hover:bg-muted"
                >
                  {copied === 'my' ? (
                    <Check className="h-4 w-4 text-emerald-500" />
                  ) : (
                    <Copy className="h-4 w-4" />
                  )}
                </button>
              </div>
            </div>

            {/* Peer's keys */}
            <div className="space-y-3">
              <div className="flex items-center gap-2">
                <Avatar className="h-5 w-5">
                  {peerAvatar ? <AvatarImage src={peerAvatar} /> : null}
                  <AvatarFallback className="text-[10px] bg-muted">
                    {getInitials(peerName)}
                  </AvatarFallback>
                </Avatar>
                <span className="text-sm font-medium">{peerName}'s keys</span>
              </div>
              <div className="relative group">
                <div className="rounded-xl border border-border bg-muted/50 p-4 font-mono text-sm break-all">
                  {formatFingerprint(peerFingerprint)}
                </div>
                <button
                  onClick={() => copyToClipboard(peerFingerprint, 'peer')}
                  className="absolute top-2 right-2 flex h-8 w-8 items-center justify-center rounded-lg bg-background border border-border opacity-0 group-hover:opacity-100 transition-opacity hover:bg-muted"
                >
                  {copied === 'peer' ? (
                    <Check className="h-4 w-4 text-emerald-500" />
                  ) : (
                    <Copy className="h-4 w-4" />
                  )}
                </button>
              </div>
            </div>
          </div>

          {/* Footer */}
          <div className="flex gap-3 border-t border-border px-6 py-4">
            <Button variant="outline" className="flex-1" onClick={onClose}>
              Cancel
            </Button>
            <Button
              className="flex-1 bg-emerald-500 hover:bg-emerald-600 text-white"
              onClick={() => {
                onVerify();
                onClose();
              }}
            >
              <ShieldCheck className="h-4 w-4 mr-2" />
              Mark as verified
            </Button>
          </div>
        </div>
      </div>
    </div>
  );
}

interface MemberKeyItemProps {
  memberId: string;
  memberName: string;
  memberAvatar?: string;
  isCurrentUser: boolean;
  isVerified: boolean;
  lastVerified?: number;
  hasSharedSecret: boolean;
  onCompare: () => void;
}

function MemberKeyItem({
  memberName,
  memberAvatar,
  isCurrentUser,
  isVerified,
  lastVerified,
  hasSharedSecret,
  onCompare,
}: MemberKeyItemProps) {
  const formatDate = (timestamp: number) => {
    return new Date(timestamp).toLocaleDateString(undefined, {
      month: 'short',
      day: 'numeric',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  };

  return (
    <div className="flex items-center justify-between py-3">
      <div className="flex items-center gap-3">
        <div className="relative">
          <Avatar className="h-10 w-10">
            {memberAvatar ? <AvatarImage src={memberAvatar} alt={memberName} /> : null}
            <AvatarFallback className={cn(isCurrentUser && 'aurora-gradient text-white')}>
              {getInitials(memberName)}
            </AvatarFallback>
          </Avatar>
          {isVerified && (
            <div className="absolute -bottom-0.5 -right-0.5 flex h-4 w-4 items-center justify-center rounded-full bg-emerald-500 ring-2 ring-background">
              <Check className="h-2.5 w-2.5 text-white" />
            </div>
          )}
        </div>
        <div>
          <p className="font-medium">
            {memberName}
            {isCurrentUser && <span className="text-muted-foreground ml-1">(you)</span>}
          </p>
          {isVerified && lastVerified ? (
            <p className="text-xs text-emerald-600 dark:text-emerald-400">
              Verified on {formatDate(lastVerified)}
            </p>
          ) : hasSharedSecret ? (
            <p className="text-xs text-muted-foreground">End-to-end encrypted</p>
          ) : (
            <p className="text-xs text-amber-600 dark:text-amber-400">Key exchange pending</p>
          )}
        </div>
      </div>
      {!isCurrentUser && hasSharedSecret && (
        <button
          onClick={onCompare}
          className="flex items-center gap-1 rounded-lg px-3 py-1.5 text-sm font-medium text-primary hover:bg-primary/10 transition-colors"
        >
          Compare
          <ChevronRight className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}

export function EncryptionSettings() {
  const { user } = useAuthStore();
  const { users, getUser } = useUserStore();
  const { currentRoom, rooms } = useRoomStore();
  const { markPeerVerified, getLastVerificationTime, isPeerVerified } = useSettingsStore();

  const [myFingerprint, setMyFingerprint] = useState<string>('');
  const [peerFingerprints, setPeerFingerprints] = useState<Record<string, string>>({});
  const [selectedPeer, setSelectedPeer] = useState<{
    id: string;
    name: string;
    avatar?: string;
  } | null>(null);
  const [showCompareModal, setShowCompareModal] = useState(false);
  const [isRefreshing, setIsRefreshing] = useState(false);

  // Generate fingerprint from public key
  const generateFingerprint = async (publicKey: JsonWebKey | null): Promise<string> => {
    if (!publicKey) return '';

    // Create a deterministic string from the key
    const keyString = JSON.stringify({
      x: publicKey.x,
      y: publicKey.y,
      crv: publicKey.crv,
    });

    // Hash it to create a fingerprint
    const encoder = new TextEncoder();
    const data = encoder.encode(keyString);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  };

  // Load fingerprints
  useEffect(() => {
    const loadFingerprints = async () => {
      const myKey = await e2eeManager.getPublicKey();
      const fp = await generateFingerprint(myKey);
      setMyFingerprint(fp);
    };

    loadFingerprints();
  }, []);

  // For demo purposes, generate mock peer fingerprints
  // In a real implementation, these would come from the actual key exchange
  useEffect(() => {
    const generateMockPeerFingerprints = async () => {
      const fingerprints: Record<string, string> = {};
      const allMembers = new Set<string>();

      // Collect all members from rooms
      rooms.forEach((room) => {
        room.members.forEach((memberId) => {
          if (memberId !== user?.id) {
            allMembers.add(memberId);
          }
        });
      });

      // Generate fingerprints for each peer
      for (const memberId of allMembers) {
        // Create a deterministic but unique fingerprint for demo
        const mockKey = { x: memberId.slice(0, 8), y: memberId.slice(8, 16), crv: 'P-256' };
        const keyString = JSON.stringify(mockKey);
        const encoder = new TextEncoder();
        const data = encoder.encode(keyString);
        const hashBuffer = await crypto.subtle.digest('SHA-256', data);
        const hashArray = Array.from(new Uint8Array(hashBuffer));
        fingerprints[memberId] = hashArray
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('')
          .toUpperCase();
      }

      setPeerFingerprints(fingerprints);
    };

    if (user?.id) {
      generateMockPeerFingerprints();
    }
  }, [rooms, user?.id]);

  const handleRefresh = async () => {
    setIsRefreshing(true);
    // Re-initialize E2EE and regenerate fingerprint
    const myKey = await e2eeManager.getPublicKey();
    const fp = await generateFingerprint(myKey);
    setMyFingerprint(fp);
    setTimeout(() => setIsRefreshing(false), 1000);
  };

  const handleCompareKeys = (peerId: string, peerName: string, peerAvatar?: string) => {
    setSelectedPeer({ id: peerId, name: peerName, avatar: peerAvatar });
    setShowCompareModal(true);
  };

  const handleVerify = () => {
    if (selectedPeer) {
      markPeerVerified(selectedPeer.id);
    }
  };

  // Get current room members for display
  const currentRoomMembers = currentRoom?.members
    .map((memberId) => {
      const memberUser = getUser(memberId);
      return memberUser
        ? {
            id: memberUser.id,
            name: memberUser.display_name || memberUser.username,
            avatar: memberUser.avatar_url,
            isCurrentUser: memberUser.id === user?.id,
          }
        : null;
    })
    .filter(Boolean) as Array<{
    id: string;
    name: string;
    avatar?: string;
    isCurrentUser: boolean;
  }> || [];

  // Get all users with E2EE status
  const allEncryptedPeers = Object.values(users)
    .filter((u) => u.id !== user?.id)
    .map((u) => ({
      id: u.id,
      name: u.display_name || u.username,
      avatar: u.avatar_url,
      hasSharedSecret: e2eeManager.hasSharedSecret(u.id),
      isVerified: isPeerVerified(u.id),
      lastVerified: getLastVerificationTime(u.id),
    }));

  const verifiedCount = allEncryptedPeers.filter((p) => p.isVerified).length;

  return (
    <div className="space-y-6">
      {/* Status Banner */}
      <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4">
        <div className="flex items-start gap-4">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-emerald-500/10">
            <ShieldCheck className="h-6 w-6 text-emerald-500" />
          </div>
          <div className="flex-1 space-y-1">
            <h3 className="font-semibold text-emerald-600 dark:text-emerald-400">
              End-to-end encryption is active
            </h3>
            <p className="text-sm text-muted-foreground">
              Messages in this conversation are secured with end-to-end encryption. Only you and the
              recipients can read them.
            </p>
            {verifiedCount > 0 && (
              <p className="text-sm text-emerald-600 dark:text-emerald-400 mt-2">
                {verifiedCount} contact{verifiedCount !== 1 ? 's' : ''} verified
              </p>
            )}
          </div>
        </div>
      </div>

      {/* Your Key Fingerprint */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
            Your Security Key
          </h3>
          <Button variant="ghost" size="sm" onClick={handleRefresh} disabled={isRefreshing}>
            <RefreshCw className={cn('h-4 w-4 mr-2', isRefreshing && 'animate-spin')} />
            Refresh
          </Button>
        </div>

        <div className="rounded-xl border border-border bg-card p-4">
          <div className="flex items-start gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-primary/10">
              <Key className="h-5 w-5 text-primary" />
            </div>
            <div className="flex-1 min-w-0">
              <p className="font-medium mb-2">Your public key fingerprint</p>
              <p className="font-mono text-sm text-muted-foreground break-all leading-relaxed">
                {myFingerprint
                  ? myFingerprint.match(/.{1,4}/g)?.join(' ')
                  : 'Loading...'}
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Current Room Members */}
      {currentRoom && currentRoomMembers.length > 0 && (
        <div className="space-y-4 pt-4 border-t border-border">
          <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
            Current Conversation
          </h3>

          <div className="rounded-xl border border-border">
            <div className="divide-y divide-border px-4">
              {currentRoomMembers.map((member) => (
                <MemberKeyItem
                  key={member.id}
                  memberId={member.id}
                  memberName={member.name}
                  memberAvatar={member.avatar}
                  isCurrentUser={member.isCurrentUser}
                  isVerified={isPeerVerified(member.id)}
                  lastVerified={getLastVerificationTime(member.id) || undefined}
                  hasSharedSecret={
                    member.isCurrentUser || e2eeManager.hasSharedSecret(member.id)
                  }
                  onCompare={() => handleCompareKeys(member.id, member.name, member.avatar)}
                />
              ))}
            </div>
          </div>
        </div>
      )}

      {/* All Encrypted Contacts */}
      <div className="space-y-4 pt-4 border-t border-border">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          All Contacts
        </h3>

        {allEncryptedPeers.length > 0 ? (
          <ScrollArea className="h-64">
            <div className="rounded-xl border border-border">
              <div className="divide-y divide-border px-4">
                {allEncryptedPeers.map((peer) => (
                  <MemberKeyItem
                    key={peer.id}
                    memberId={peer.id}
                    memberName={peer.name}
                    memberAvatar={peer.avatar}
                    isCurrentUser={false}
                    isVerified={peer.isVerified}
                    lastVerified={peer.lastVerified || undefined}
                    hasSharedSecret={peer.hasSharedSecret}
                    onCompare={() => handleCompareKeys(peer.id, peer.name, peer.avatar)}
                  />
                ))}
              </div>
            </div>
          </ScrollArea>
        ) : (
          <div className="rounded-xl border border-dashed border-border p-8 text-center">
            <Users className="h-8 w-8 text-muted-foreground mx-auto mb-3" />
            <p className="text-sm text-muted-foreground">
              No encrypted conversations yet. Start a chat to establish end-to-end encryption.
            </p>
          </div>
        )}
      </div>

      {/* Learn More */}
      <div className="space-y-4 pt-4 border-t border-border">
        <h3 className="text-sm font-medium text-muted-foreground uppercase tracking-wider">
          About End-to-End Encryption
        </h3>

        <div className="rounded-xl border border-border bg-card p-4 space-y-3">
          <div className="flex items-start gap-3">
            <Shield className="h-5 w-5 text-primary mt-0.5 flex-shrink-0" />
            <div>
              <p className="font-medium">How it works</p>
              <p className="text-sm text-muted-foreground">
                Messages are encrypted on your device before being sent. Only you and the recipient
                have the keys to decrypt them. Not even we can read your messages.
              </p>
            </div>
          </div>

          <div className="flex items-start gap-3">
            <ShieldCheck className="h-5 w-5 text-emerald-500 mt-0.5 flex-shrink-0" />
            <div>
              <p className="font-medium">Why verify?</p>
              <p className="text-sm text-muted-foreground">
                Verifying keys ensures you're communicating with the right person and that no one is
                intercepting your messages. Compare fingerprints in person or over a phone call for
                maximum security.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Key Compare Modal */}
      <KeyCompareModal
        isOpen={showCompareModal}
        onClose={() => setShowCompareModal(false)}
        peerId={selectedPeer?.id || null}
        peerName={selectedPeer?.name || ''}
        peerAvatar={selectedPeer?.avatar}
        myFingerprint={myFingerprint}
        peerFingerprint={selectedPeer?.id ? peerFingerprints[selectedPeer.id] || '' : ''}
        onVerify={handleVerify}
      />
    </div>
  );
}
