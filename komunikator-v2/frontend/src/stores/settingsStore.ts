import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import { api } from '@/services/api';
import { toast } from '@/components/Toast';

export type ThemeMode = 'light' | 'dark' | 'system';
export type AccentColor = 'cyan' | 'violet' | 'pink' | 'emerald' | 'amber' | 'rose';
export type MessagePermission = 'everyone' | 'contacts' | 'nobody';

interface RoomEncryptionSettings {
  roomId: string;
  e2eeEnabled: boolean;
  verified: boolean;
  verifiedAt: string | null;
  fingerprint: string | null;
}

interface SettingsState {
  // Theme
  themeMode: ThemeMode;
  accentColor: AccentColor;

  // Privacy
  messagePermission: MessagePermission;
  showOnlineStatus: boolean;
  showReadReceipts: boolean;

  // Notifications
  messageNotifications: boolean;
  callNotifications: boolean;
  soundEnabled: boolean;

  // Encryption - per room
  roomEncryptionSettings: Record<string, RoomEncryptionSettings>;

  // Sync state
  isSyncing: boolean;
  lastSyncedAt: number | null;

  // Actions
  setThemeMode: (mode: ThemeMode) => void;
  setAccentColor: (color: AccentColor) => void;
  setMessagePermission: (permission: MessagePermission) => void;
  setShowOnlineStatus: (show: boolean) => void;
  setShowReadReceipts: (show: boolean) => void;
  setMessageNotifications: (enabled: boolean) => void;
  setCallNotifications: (enabled: boolean) => void;
  setSoundEnabled: (enabled: boolean) => void;

  // Per-room E2EE
  setRoomE2EE: (roomId: string, enabled: boolean) => void;
  isRoomE2EEEnabled: (roomId: string) => boolean;
  markRoomVerified: (roomId: string, fingerprint: string) => void;
  clearRoomVerification: (roomId: string) => void;
  isRoomVerified: (roomId: string) => boolean;
  getRoomFingerprint: (roomId: string) => string | null;

  // Per-peer verification (for individual contact verification)
  peerVerifications: Record<string, { verified: boolean; verifiedAt: number | null }>;
  markPeerVerified: (peerId: string) => void;
  isPeerVerified: (peerId: string) => boolean;
  getLastVerificationTime: (peerId: string) => number | null;

  // Sync
  syncFromBackend: () => Promise<void>;
  syncToBackend: () => Promise<void>;
}

// Apply theme to document
function applyTheme(mode: ThemeMode) {
  const prefersDark = window.matchMedia('(prefers-color-scheme: dark)').matches;
  const shouldBeDark = mode === 'dark' || (mode === 'system' && prefersDark);

  if (shouldBeDark) {
    document.documentElement.classList.add('dark');
  } else {
    document.documentElement.classList.remove('dark');
  }

  // Store the explicit preference (or remove it for system)
  if (mode === 'system') {
    localStorage.removeItem('theme');
  } else {
    localStorage.setItem('theme', mode);
  }
}

// Debounce helper
let syncTimeout: ReturnType<typeof setTimeout> | null = null;
const debouncedSync = (fn: () => void, delay = 1000) => {
  if (syncTimeout) clearTimeout(syncTimeout);
  syncTimeout = setTimeout(fn, delay);
};

export const useSettingsStore = create<SettingsState>()(
  persist(
    (set, get) => ({
      // Theme defaults
      themeMode: 'system',
      accentColor: 'cyan',

      // Privacy defaults
      messagePermission: 'everyone',
      showOnlineStatus: true,
      showReadReceipts: true,

      // Notification defaults
      messageNotifications: true,
      callNotifications: true,
      soundEnabled: true,

      // Encryption - per room
      roomEncryptionSettings: {},

      // Per-peer verification
      peerVerifications: {},

      // Sync state
      isSyncing: false,
      lastSyncedAt: null,

      // Theme actions
      setThemeMode: (mode) => {
        applyTheme(mode);
        set({ themeMode: mode });
        debouncedSync(() => get().syncToBackend());
      },

      setAccentColor: (color) => {
        set({ accentColor: color });
        debouncedSync(() => get().syncToBackend());
      },

      // Privacy actions
      setMessagePermission: (permission) => {
        set({ messagePermission: permission });
        debouncedSync(() => get().syncToBackend());
      },
      setShowOnlineStatus: (show) => {
        set({ showOnlineStatus: show });
        debouncedSync(() => get().syncToBackend());
      },
      setShowReadReceipts: (show) => {
        set({ showReadReceipts: show });
        debouncedSync(() => get().syncToBackend());
      },

      // Notification actions
      setMessageNotifications: (enabled) => {
        set({ messageNotifications: enabled });
        debouncedSync(() => get().syncToBackend());
      },
      setCallNotifications: (enabled) => {
        set({ callNotifications: enabled });
        debouncedSync(() => get().syncToBackend());
      },
      setSoundEnabled: (enabled) => {
        set({ soundEnabled: enabled });
        debouncedSync(() => get().syncToBackend());
      },

      // Per-room E2EE actions
      setRoomE2EE: (roomId, enabled) => {
        set((state) => ({
          roomEncryptionSettings: {
            ...state.roomEncryptionSettings,
            [roomId]: {
              ...state.roomEncryptionSettings[roomId],
              roomId,
              e2eeEnabled: enabled,
              verified: state.roomEncryptionSettings[roomId]?.verified ?? false,
              verifiedAt: state.roomEncryptionSettings[roomId]?.verifiedAt ?? null,
              fingerprint: state.roomEncryptionSettings[roomId]?.fingerprint ?? null,
            },
          },
        }));
        // Sync to backend
        api.put(`/rooms/${roomId}/encryption`, { e2ee_enabled: enabled })
          .then(() => {
            toast.success(
              enabled ? 'Encryption enabled' : 'Encryption disabled',
              enabled ? 'Messages in this chat are now end-to-end encrypted' : 'Encryption has been turned off'
            );
          })
          .catch(() => {
            toast.error('Failed to update encryption settings');
          });
      },

      isRoomE2EEEnabled: (roomId) => {
        return get().roomEncryptionSettings[roomId]?.e2eeEnabled ?? false;
      },

      markRoomVerified: (roomId, fingerprint) => {
        set((state) => ({
          roomEncryptionSettings: {
            ...state.roomEncryptionSettings,
            [roomId]: {
              ...state.roomEncryptionSettings[roomId],
              roomId,
              e2eeEnabled: state.roomEncryptionSettings[roomId]?.e2eeEnabled ?? true,
              verified: true,
              verifiedAt: new Date().toISOString(),
              fingerprint,
            },
          },
        }));
        api.put(`/rooms/${roomId}/encryption`, { mark_verified: true, fingerprint })
          .then(() => {
            toast.success('Keys verified', 'This conversation is now verified as secure');
          })
          .catch(() => {
            toast.error('Failed to save verification');
          });
      },

      clearRoomVerification: (roomId) => {
        set((state) => ({
          roomEncryptionSettings: {
            ...state.roomEncryptionSettings,
            [roomId]: {
              ...state.roomEncryptionSettings[roomId],
              roomId,
              e2eeEnabled: state.roomEncryptionSettings[roomId]?.e2eeEnabled ?? false,
              verified: false,
              verifiedAt: null,
              fingerprint: null,
            },
          },
        }));
        api.put(`/rooms/${roomId}/encryption`, { mark_verified: false }).catch(console.error);
      },

      isRoomVerified: (roomId) => {
        return get().roomEncryptionSettings[roomId]?.verified ?? false;
      },

      getRoomFingerprint: (roomId) => {
        return get().roomEncryptionSettings[roomId]?.fingerprint ?? null;
      },

      // Per-peer verification functions
      markPeerVerified: (peerId) => {
        set((state) => ({
          peerVerifications: {
            ...state.peerVerifications,
            [peerId]: {
              verified: true,
              verifiedAt: Date.now(),
            },
          },
        }));
      },

      isPeerVerified: (peerId) => {
        return get().peerVerifications[peerId]?.verified ?? false;
      },

      getLastVerificationTime: (peerId) => {
        return get().peerVerifications[peerId]?.verifiedAt ?? null;
      },

      // Sync from backend
      syncFromBackend: async () => {
        const state = get();
        if (state.isSyncing) return;

        set({ isSyncing: true });
        try {
          // Fetch user settings
          const settingsRes = await api.get('/settings') as { success?: boolean; settings?: Record<string, unknown> };
          if (settingsRes.success && settingsRes.settings) {
            const s = settingsRes.settings as Record<string, unknown>;
            applyTheme(s.theme_mode as ThemeMode);
            set({
              themeMode: s.theme_mode as ThemeMode,
              accentColor: s.accent_color as AccentColor,
              messagePermission: s.message_permission as MessagePermission,
              showOnlineStatus: s.show_online_status as boolean,
              showReadReceipts: s.show_read_receipts as boolean,
              messageNotifications: s.message_notifications as boolean,
              callNotifications: s.call_notifications as boolean,
              soundEnabled: s.sound_enabled as boolean,
            });
          }

          // Fetch encryption settings
          const encryptionRes = await api.get('/settings/encryption') as { success?: boolean; settings?: Array<Record<string, unknown>> };
          if (encryptionRes.success && encryptionRes.settings) {
            const encSettings: Record<string, RoomEncryptionSettings> = {};
            for (const s of encryptionRes.settings as Array<Record<string, unknown>>) {
              const roomId = s.room_id as string;
              encSettings[roomId] = {
                roomId: roomId,
                e2eeEnabled: s.e2ee_enabled as boolean,
                verified: s.verified as boolean,
                verifiedAt: s.verified_at as string | null,
                fingerprint: s.fingerprint as string | null,
              };
            }
            set({ roomEncryptionSettings: encSettings });
          }

          set({ lastSyncedAt: Date.now() });
        } catch (error) {
          console.error('Failed to sync settings from backend:', error);
        } finally {
          set({ isSyncing: false });
        }
      },

      // Sync to backend
      syncToBackend: async () => {
        const state = get();
        if (state.isSyncing) return;

        set({ isSyncing: true });
        try {
          await api.put('/settings', {
            theme_mode: state.themeMode,
            accent_color: state.accentColor,
            message_permission: state.messagePermission,
            show_online_status: state.showOnlineStatus,
            show_read_receipts: state.showReadReceipts,
            message_notifications: state.messageNotifications,
            call_notifications: state.callNotifications,
            sound_enabled: state.soundEnabled,
          });
          set({ lastSyncedAt: Date.now() });
          toast.success('Settings saved', 'Your preferences have been updated');
        } catch (error) {
          console.error('Failed to sync settings to backend:', error);
          toast.error('Failed to save settings', 'Please try again later');
        } finally {
          set({ isSyncing: false });
        }
      },
    }),
    {
      name: 'settings-storage',
      partialize: (state) => ({
        themeMode: state.themeMode,
        accentColor: state.accentColor,
        messagePermission: state.messagePermission,
        showOnlineStatus: state.showOnlineStatus,
        showReadReceipts: state.showReadReceipts,
        messageNotifications: state.messageNotifications,
        callNotifications: state.callNotifications,
        soundEnabled: state.soundEnabled,
        roomEncryptionSettings: state.roomEncryptionSettings,
        peerVerifications: state.peerVerifications,
        lastSyncedAt: state.lastSyncedAt,
      }),
    }
  )
);

// Initialize theme on load
if (typeof window !== 'undefined') {
  const stored = localStorage.getItem('settings-storage');
  if (stored) {
    try {
      const parsed = JSON.parse(stored);
      if (parsed.state?.themeMode) {
        applyTheme(parsed.state.themeMode);
      }
    } catch {
      // Ignore parse errors
    }
  }
}
