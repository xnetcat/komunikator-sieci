import { useState, useEffect } from 'react';
import { X, Shield, ShieldCheck, Key, Loader2, Copy, Check, AlertTriangle } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { e2eeManager } from '@/services/crypto';
import { wsClient } from '@/services/websocket';
import { useSettingsStore } from '@/stores/settingsStore';

interface E2EESetupModalProps {
  isOpen: boolean;
  onClose: () => void;
  roomId: string;
  peerId: string; // The other user in direct room
  peerName: string;
  onSetupComplete?: () => void;
}

type SetupStep = 'init' | 'exchanging' | 'verify' | 'complete';

export function E2EESetupModal({
  isOpen,
  onClose,
  roomId,
  peerId,
  peerName,
  onSetupComplete,
}: E2EESetupModalProps) {
  const [step, setStep] = useState<SetupStep>('init');
  const [myFingerprint, setMyFingerprint] = useState<string>('');
  const [peerFingerprint, setPeerFingerprint] = useState<string>('');
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const { setRoomE2EE, markRoomVerified, isRoomVerified } = useSettingsStore();

  // Initialize fingerprints
  useEffect(() => {
    if (isOpen) {
      loadFingerprints();
    }
  }, [isOpen, peerId]);

  const loadFingerprints = async () => {
    try {
      const myFp = await e2eeManager.getFingerprint();
      setMyFingerprint(myFp || 'Not available');

      const peerFp = await e2eeManager.getPeerFingerprint(peerId);
      if (peerFp) {
        setPeerFingerprint(peerFp);
        // If we already have peer's key, skip to verify
        if (e2eeManager.hasRoomKey(roomId)) {
          setStep('verify');
        }
      }
    } catch (e) {
      console.error('Failed to load fingerprints:', e);
    }
  };

  const startKeyExchange = async () => {
    setStep('exchanging');
    setError(null);

    try {
      // Request peer's public key
      wsClient.requestPublicKey(peerId);

      // Send our public key
      const myPublicKey = await e2eeManager.getPublicKey();
      if (myPublicKey) {
        wsClient.sendPublicKey(peerId, myPublicKey);
      }

      // Wait for key exchange to complete (with timeout)
      const checkInterval = setInterval(async () => {
        const peerFp = await e2eeManager.getPeerFingerprint(peerId);
        if (peerFp) {
          clearInterval(checkInterval);
          setPeerFingerprint(peerFp);

          // Derive room key
          await e2eeManager.deriveDirectRoomKey(roomId, peerId);
          setStep('verify');
        }
      }, 500);

      // Timeout after 30 seconds
      setTimeout(() => {
        clearInterval(checkInterval);
        if (step === 'exchanging') {
          setError('Key exchange timed out. The other user may be offline.');
          setStep('init');
        }
      }, 30000);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Key exchange failed');
      setStep('init');
    }
  };

  const handleEnableE2EE = () => {
    setRoomE2EE(roomId, true);
    setStep('complete');
    onSetupComplete?.();
  };

  const handleVerifyAndEnable = () => {
    setRoomE2EE(roomId, true);
    markRoomVerified(roomId, peerFingerprint);
    setStep('complete');
    onSetupComplete?.();
  };

  const copyFingerprint = () => {
    navigator.clipboard.writeText(myFingerprint);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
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
          <div className="flex items-center gap-2">
            <Shield className="h-5 w-5 text-primary" />
            <h2 className="text-lg font-semibold">End-to-End Encryption</h2>
          </div>
          <button onClick={onClose} className="btn-ghost h-8 w-8 rounded-lg">
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Content */}
        <div className="p-6">
          {step === 'init' && (
            <div className="space-y-4">
              <p className="text-sm text-muted-foreground">
                Enable end-to-end encryption for your conversation with{' '}
                <span className="font-medium text-foreground">{peerName}</span>.
                Messages will be encrypted so only you and {peerName} can read them.
              </p>

              {error && (
                <div className="flex items-center gap-2 p-3 bg-destructive/10 text-destructive rounded-lg text-sm">
                  <AlertTriangle className="h-4 w-4 shrink-0" />
                  {error}
                </div>
              )}

              <div className="bg-secondary/50 rounded-lg p-4 space-y-3">
                <div className="flex items-center gap-2">
                  <Key className="h-4 w-4 text-muted-foreground" />
                  <span className="text-sm font-medium">Your Security Key</span>
                </div>
                <div className="flex items-center gap-2">
                  <code className="flex-1 text-xs font-mono bg-background px-3 py-2 rounded border border-border">
                    {myFingerprint || 'Loading...'}
                  </code>
                  <Button
                    size="sm"
                    variant="ghost"
                    onClick={copyFingerprint}
                    disabled={!myFingerprint}
                  >
                    {copied ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />}
                  </Button>
                </div>
              </div>

              <Button className="w-full" onClick={startKeyExchange}>
                <Shield className="h-4 w-4 mr-2" />
                Start Secure Connection
              </Button>
            </div>
          )}

          {step === 'exchanging' && (
            <div className="flex flex-col items-center py-8 space-y-4">
              <Loader2 className="h-12 w-12 animate-spin text-primary" />
              <p className="text-sm text-muted-foreground text-center">
                Exchanging encryption keys with {peerName}...
              </p>
              <p className="text-xs text-muted-foreground">
                This may take a moment if they are offline.
              </p>
            </div>
          )}

          {step === 'verify' && (
            <div className="space-y-4">
              <div className="flex items-center gap-2 p-3 bg-success/10 text-success rounded-lg text-sm">
                <ShieldCheck className="h-4 w-4 shrink-0" />
                Keys exchanged successfully!
              </div>

              <p className="text-sm text-muted-foreground">
                For maximum security, verify these fingerprints match by comparing them
                with {peerName} through another channel (in person, phone call, etc).
              </p>

              <div className="space-y-3">
                <div className="bg-secondary/50 rounded-lg p-4">
                  <p className="text-xs text-muted-foreground mb-2">Your fingerprint</p>
                  <code className="text-sm font-mono">{myFingerprint}</code>
                </div>
                <div className="bg-secondary/50 rounded-lg p-4">
                  <p className="text-xs text-muted-foreground mb-2">{peerName}'s fingerprint</p>
                  <code className="text-sm font-mono">{peerFingerprint}</code>
                </div>
              </div>

              <div className="flex gap-2">
                <Button variant="outline" className="flex-1" onClick={handleEnableE2EE}>
                  Enable Without Verifying
                </Button>
                <Button className="flex-1" onClick={handleVerifyAndEnable}>
                  <ShieldCheck className="h-4 w-4 mr-2" />
                  Verified
                </Button>
              </div>
            </div>
          )}

          {step === 'complete' && (
            <div className="flex flex-col items-center py-8 space-y-4">
              <div className="h-16 w-16 rounded-full bg-success/10 flex items-center justify-center">
                <ShieldCheck className="h-8 w-8 text-success" />
              </div>
              <h3 className="text-lg font-semibold">Encryption Enabled</h3>
              <p className="text-sm text-muted-foreground text-center">
                Your messages with {peerName} are now end-to-end encrypted.
                {isRoomVerified(roomId) && ' Keys have been verified.'}
              </p>
              <Button onClick={onClose}>Done</Button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
