import { create } from 'zustand';
import type { Room, RoomMember } from '@/types';
import { api } from '@/services/api';
import { wsClient } from '@/services/websocket';

interface RoomState {
  rooms: Room[];
  currentRoomId: string | null;
  isLoading: boolean;

  // Computed
  currentRoom: Room | null;

  // Actions
  fetchRooms: () => Promise<void>;
  setCurrentRoom: (roomId: string | null) => void;
  addRoom: (room: Room) => void;
  updateRoom: (room: Room) => void;
  removeRoom: (roomId: string) => void;
  createRoom: (name: string, members: string[]) => Promise<Room | null>;
  createGroup: (name: string, members: string[]) => Promise<Room | null>;
  getOrCreateDm: (userId: string) => Promise<Room | null>;
  addMembers: (roomId: string, members: string[]) => Promise<boolean>;
  removeMember: (roomId: string, userId: string) => Promise<boolean>;
  updateRoomSettings: (roomId: string, name?: string, avatarUrl?: string) => Promise<Room | null>;
  leaveRoom: (roomId: string) => Promise<boolean>;
  deleteRoom: (roomId: string) => Promise<boolean>;
  getRoomMembers: (roomId: string) => Promise<RoomMember[]>;
}

export const useRoomStore = create<RoomState>()((set, get) => ({
  rooms: [],
  currentRoomId: null,
  isLoading: false,

  get currentRoom() {
    const { rooms, currentRoomId } = get();
    return rooms.find((r) => r.id === currentRoomId) || null;
  },

  fetchRooms: async () => {
    set({ isLoading: true });
    try {
      const response = await api.listRooms();
      set({ rooms: response.rooms, isLoading: false });
    } catch (e) {
      console.error('Failed to fetch rooms', e);
      set({ isLoading: false });
    }
  },

  setCurrentRoom: (roomId) => {
    set({ currentRoomId: roomId });
    if (roomId) {
      wsClient.joinRoom(roomId);
    }
  },

  addRoom: (room) => {
    set((state) => {
      if (state.rooms.some((r) => r.id === room.id)) {
        return state;
      }
      return { rooms: [...state.rooms, room] };
    });
  },

  updateRoom: (room) => {
    set((state) => ({
      rooms: state.rooms.map((r) => (r.id === room.id ? room : r)),
    }));
  },

  removeRoom: (roomId) => {
    set((state) => ({
      rooms: state.rooms.filter((r) => r.id !== roomId),
      currentRoomId: state.currentRoomId === roomId ? null : state.currentRoomId,
    }));
  },

  createRoom: async (name, members) => {
    try {
      const response = await api.createRoom(name, 'group', members);
      if (response.success && response.room) {
        get().addRoom(response.room);
        return response.room;
      }
      return null;
    } catch (e) {
      console.error('Failed to create room', e);
      return null;
    }
  },

  createGroup: async (name, members) => {
    try {
      const response = await api.createGroup(name, members);
      if (response.success && response.room) {
        get().addRoom(response.room);
        return response.room;
      }
      return null;
    } catch (e) {
      console.error('Failed to create group', e);
      return null;
    }
  },

  getOrCreateDm: async (userId) => {
    try {
      const response = await api.getOrCreateDm(userId);
      if (response.success && response.room) {
        get().addRoom(response.room);
        return response.room;
      }
      return null;
    } catch (e) {
      console.error('Failed to get/create DM', e);
      return null;
    }
  },

  addMembers: async (roomId, members) => {
    try {
      const response = await api.addMembers(roomId, members);
      if (response.success) {
        // Refresh the room to get updated member list
        const roomResponse = await api.getRoom(roomId);
        if (roomResponse) {
          get().updateRoom(roomResponse);
        }
        return true;
      }
      return false;
    } catch (e) {
      console.error('Failed to add members', e);
      return false;
    }
  },

  removeMember: async (roomId, userId) => {
    try {
      const response = await api.removeMember(roomId, userId);
      if (response.success) {
        // Refresh the room to get updated member list
        const roomResponse = await api.getRoom(roomId);
        if (roomResponse) {
          get().updateRoom(roomResponse);
        }
        return true;
      }
      return false;
    } catch (e) {
      console.error('Failed to remove member', e);
      return false;
    }
  },

  updateRoomSettings: async (roomId, name, avatarUrl) => {
    try {
      const response = await api.updateRoom(roomId, name, avatarUrl);
      if (response.success && response.room) {
        get().updateRoom(response.room);
        return response.room;
      }
      return null;
    } catch (e) {
      console.error('Failed to update room', e);
      return null;
    }
  },

  leaveRoom: async (roomId) => {
    try {
      const response = await api.leaveRoom(roomId);
      if (response.success) {
        get().removeRoom(roomId);
        return true;
      }
      return false;
    } catch (e) {
      console.error('Failed to leave room', e);
      return false;
    }
  },

  deleteRoom: async (roomId) => {
    try {
      const response = await api.deleteRoom(roomId);
      if (response.success) {
        get().removeRoom(roomId);
        return true;
      }
      return false;
    } catch (e) {
      console.error('Failed to delete room', e);
      return false;
    }
  },

  getRoomMembers: async (roomId) => {
    try {
      const response = await api.getRoomMembers(roomId);
      if (response.success) {
        return response.members;
      }
      return [];
    } catch (e) {
      console.error('Failed to get room members', e);
      return [];
    }
  },
}));
