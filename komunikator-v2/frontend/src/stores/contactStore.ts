import { create } from 'zustand';
import { persist } from 'zustand/middleware';

export type ContactStatus = 'pending' | 'accepted' | 'blocked';

export interface Contact {
  userId: string;
  status: ContactStatus;
  addedAt: number;
  nickname?: string;
  notes?: string;
}

interface ContactState {
  contacts: Record<string, Contact>;
  pendingRequests: string[]; // User IDs who sent us requests

  // Actions
  addContact: (userId: string, status?: ContactStatus) => void;
  removeContact: (userId: string) => void;
  updateContact: (userId: string, updates: Partial<Contact>) => void;
  blockContact: (userId: string) => void;
  unblockContact: (userId: string) => void;
  acceptRequest: (userId: string) => void;
  isContact: (userId: string) => boolean;
  isBlocked: (userId: string) => boolean;
  getContact: (userId: string) => Contact | undefined;
  getContactsByStatus: (status: ContactStatus) => Contact[];
}

export const useContactStore = create<ContactState>()(
  persist(
    (set, get) => ({
      contacts: {},
      pendingRequests: [],

      addContact: (userId, status = 'accepted') => {
        set((state) => ({
          contacts: {
            ...state.contacts,
            [userId]: {
              userId,
              status,
              addedAt: Date.now(),
            },
          },
        }));
      },

      removeContact: (userId) => {
        set((state) => {
          const { [userId]: _, ...rest } = state.contacts;
          return { contacts: rest };
        });
      },

      updateContact: (userId, updates) => {
        set((state) => {
          const existing = state.contacts[userId];
          if (!existing) return state;
          return {
            contacts: {
              ...state.contacts,
              [userId]: { ...existing, ...updates },
            },
          };
        });
      },

      blockContact: (userId) => {
        set((state) => ({
          contacts: {
            ...state.contacts,
            [userId]: {
              ...state.contacts[userId],
              userId,
              status: 'blocked' as ContactStatus,
              addedAt: state.contacts[userId]?.addedAt || Date.now(),
            },
          },
        }));
      },

      unblockContact: (userId) => {
        set((state) => {
          const existing = state.contacts[userId];
          if (!existing || existing.status !== 'blocked') return state;
          return {
            contacts: {
              ...state.contacts,
              [userId]: { ...existing, status: 'accepted' },
            },
          };
        });
      },

      acceptRequest: (userId) => {
        set((state) => ({
          contacts: {
            ...state.contacts,
            [userId]: {
              ...state.contacts[userId],
              userId,
              status: 'accepted',
              addedAt: state.contacts[userId]?.addedAt || Date.now(),
            },
          },
          pendingRequests: state.pendingRequests.filter((id) => id !== userId),
        }));
      },

      isContact: (userId) => {
        const contact = get().contacts[userId];
        return contact?.status === 'accepted';
      },

      isBlocked: (userId) => {
        const contact = get().contacts[userId];
        return contact?.status === 'blocked';
      },

      getContact: (userId) => {
        return get().contacts[userId];
      },

      getContactsByStatus: (status) => {
        return Object.values(get().contacts).filter((c) => c.status === status);
      },
    }),
    {
      name: 'contacts-storage',
    }
  )
);
