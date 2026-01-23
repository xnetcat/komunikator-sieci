import { create } from 'zustand';
import type { User, PresenceStatus } from '@/types';
import { api } from '@/services/api';
import { wsClient } from '@/services/websocket';

interface UserState {
  users: Record<string, User>;
  isLoading: boolean;

  // Actions
  fetchUsers: () => Promise<void>;
  setUser: (user: User) => void;
  updatePresence: (userId: string, status: PresenceStatus, isOnline: boolean) => void;
  setMyPresence: (status: PresenceStatus) => void;

  // Getters
  getUser: (userId: string) => User | undefined;
  getUserList: () => User[];
  getOnlineUsers: () => User[];
}

export const useUserStore = create<UserState>()((set, get) => ({
  users: {},
  isLoading: false,

  fetchUsers: async () => {
    set({ isLoading: true });
    try {
      const response = await api.listUsers();
      const usersMap: Record<string, User> = {};
      response.users.forEach((user) => {
        usersMap[user.id] = user;
      });
      set({ users: usersMap, isLoading: false });
    } catch (e) {
      console.error('Failed to fetch users', e);
      set({ isLoading: false });
    }
  },

  setUser: (user) => {
    set((state) => ({
      users: { ...state.users, [user.id]: user },
    }));
  },

  updatePresence: (userId, status, isOnline) => {
    set((state) => {
      const user = state.users[userId];
      if (!user) return state;
      return {
        users: {
          ...state.users,
          [userId]: { ...user, status, is_online: isOnline },
        },
      };
    });
  },

  setMyPresence: (status) => {
    wsClient.updatePresence(status);
  },

  getUser: (userId) => {
    return get().users[userId];
  },

  getUserList: () => {
    return Object.values(get().users);
  },

  getOnlineUsers: () => {
    return Object.values(get().users).filter((u) => u.is_online);
  },
}));
