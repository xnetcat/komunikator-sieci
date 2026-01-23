import { create } from 'zustand';
import { persist } from 'zustand/middleware';
import type { User } from '@/types';
import { api } from '@/services/api';
import { wsClient } from '@/services/websocket';

interface AuthState {
  user: User | null;
  token: string | null;
  isLoading: boolean;
  error: string | null;

  // Actions
  login: (username: string, password: string) => Promise<boolean>;
  register: (username: string, password: string, displayName?: string) => Promise<boolean>;
  logout: () => Promise<void>;
  checkAuth: () => Promise<boolean>;
  clearError: () => void;
}

export const useAuthStore = create<AuthState>()(
  persist(
    (set, get) => ({
      user: null,
      token: null,
      isLoading: false,
      error: null,

      login: async (username, password) => {
        set({ isLoading: true, error: null });
        try {
          const response = await api.login(username, password);
          if (response.success && response.token && response.user) {
            api.setToken(response.token);
            wsClient.connect(response.token);
            set({
              user: response.user as User,
              token: response.token,
              isLoading: false,
            });
            return true;
          } else {
            set({ error: response.error || 'Login failed', isLoading: false });
            return false;
          }
        } catch (e) {
          set({ error: (e as Error).message, isLoading: false });
          return false;
        }
      },

      register: async (username, password, displayName) => {
        set({ isLoading: true, error: null });
        try {
          const response = await api.register(username, password, displayName);
          if (response.success && response.token && response.user) {
            api.setToken(response.token);
            wsClient.connect(response.token);
            set({
              user: response.user as User,
              token: response.token,
              isLoading: false,
            });
            return true;
          } else {
            set({ error: response.error || 'Registration failed', isLoading: false });
            return false;
          }
        } catch (e) {
          set({ error: (e as Error).message, isLoading: false });
          return false;
        }
      },

      logout: async () => {
        try {
          await api.logout();
        } catch (e) {
          // Ignore logout errors
        }
        wsClient.disconnect();
        api.setToken(null);
        set({ user: null, token: null });
      },

      checkAuth: async () => {
        const { token } = get();
        if (!token) {
          return false;
        }

        set({ isLoading: true });
        try {
          api.setToken(token);
          const response = await api.me();
          if (response.success && response.user) {
            wsClient.connect(token);
            set({ user: response.user as User, isLoading: false });
            return true;
          } else {
            api.setToken(null);
            set({ user: null, token: null, isLoading: false });
            return false;
          }
        } catch (e) {
          api.setToken(null);
          set({ user: null, token: null, isLoading: false });
          return false;
        }
      },

      clearError: () => set({ error: null }),
    }),
    {
      name: 'auth-storage',
      partialize: (state) => ({ token: state.token }),
    }
  )
);
