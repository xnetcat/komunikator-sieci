import type { AuthResponse, MessagesListResponse, Room, RoomMember, RoomsListResponse, User, UsersListResponse } from '@/types';

const API_BASE = '/api';

class ApiClient {
  private token: string | null = null;

  setToken(token: string | null) {
    this.token = token;
    if (token) {
      localStorage.setItem('token', token);
    } else {
      localStorage.removeItem('token');
    }
  }

  getToken(): string | null {
    if (!this.token) {
      this.token = localStorage.getItem('token');
    }
    return this.token;
  }

  private async fetch<T>(path: string, options: RequestInit = {}): Promise<T> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      ...((options.headers as Record<string, string>) || {}),
    };

    const token = this.getToken();
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }

    const response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: 'Unknown error' }));
      throw new Error(error.error || `HTTP ${response.status}`);
    }

    return response.json();
  }

  // Generic methods for external use
  async get<T = unknown>(path: string): Promise<T> {
    return this.fetch<T>(path);
  }

  async put<T = unknown>(path: string, body: unknown): Promise<T> {
    return this.fetch<T>(path, {
      method: 'PUT',
      body: JSON.stringify(body),
    });
  }

  // Auth
  async register(username: string, password: string, displayName?: string): Promise<AuthResponse> {
    return this.fetch<AuthResponse>('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ username, password, display_name: displayName }),
    });
  }

  async login(username: string, password: string): Promise<AuthResponse> {
    return this.fetch<AuthResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
  }

  async logout(): Promise<void> {
    await this.fetch('/auth/logout', { method: 'POST' });
    this.setToken(null);
  }

  async me(): Promise<AuthResponse> {
    return this.fetch<AuthResponse>('/auth/me');
  }

  // Users
  async listUsers(): Promise<UsersListResponse> {
    return this.fetch<UsersListResponse>('/users');
  }

  async getUser(id: string): Promise<User | null> {
    return this.fetch<User | null>(`/users/${id}`);
  }

  async updateProfile(displayName?: string, avatarData?: string): Promise<AuthResponse> {
    // Try PUT first, then POST as fallback
    try {
      return await this.fetch<AuthResponse>('/users/profile', {
        method: 'PUT',
        body: JSON.stringify({ display_name: displayName, avatar_data: avatarData }),
      });
    } catch {
      // Fallback to POST if PUT fails
      return this.fetch<AuthResponse>('/users/profile', {
        method: 'POST',
        body: JSON.stringify({ display_name: displayName, avatar_data: avatarData }),
      });
    }
  }

  async uploadAvatar(file: File): Promise<{ success: boolean; avatar_url?: string; error?: string }> {
    const formData = new FormData();
    formData.append('avatar', file);

    const response = await fetch(`${API_BASE}/users/avatar`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.getToken()}`,
      },
      body: formData,
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: 'Unknown error' }));
      return { success: false, error: error.error || `HTTP ${response.status}` };
    }

    return response.json();
  }

  // Rooms
  async listRooms(): Promise<RoomsListResponse> {
    return this.fetch<RoomsListResponse>('/rooms');
  }

  async createRoom(name: string, roomType: 'direct' | 'group', members: string[]): Promise<{ success: boolean; room?: Room; error?: string }> {
    return this.fetch('/rooms', {
      method: 'POST',
      body: JSON.stringify({ name, room_type: roomType, members }),
    });
  }

  async getRoom(id: string): Promise<Room | null> {
    return this.fetch<Room | null>(`/rooms/${id}`);
  }

  async getMessages(roomId: string, before?: string, limit = 50): Promise<MessagesListResponse> {
    const params = new URLSearchParams();
    if (before) params.set('before', before);
    params.set('limit', limit.toString());
    return this.fetch<MessagesListResponse>(`/rooms/${roomId}/messages?${params}`);
  }

  async getOrCreateDm(userId: string): Promise<{ success: boolean; room?: Room; error?: string }> {
    return this.fetch(`/rooms/dm/${userId}`, { method: 'POST' });
  }

  async createGroup(name: string, members: string[]): Promise<{ success: boolean; room?: Room; error?: string }> {
    return this.fetch('/rooms/group', {
      method: 'POST',
      body: JSON.stringify({ name, members }),
    });
  }

  async addMembers(roomId: string, members: string[]): Promise<{ success: boolean; error?: string }> {
    return this.fetch(`/rooms/${roomId}/members`, {
      method: 'POST',
      body: JSON.stringify({ members }),
    });
  }

  async removeMember(roomId: string, userId: string): Promise<{ success: boolean; error?: string }> {
    return this.fetch(`/rooms/${roomId}/members/${userId}`, {
      method: 'DELETE',
    });
  }

  async updateRoom(roomId: string, name?: string, avatarUrl?: string): Promise<{ success: boolean; room?: Room; error?: string }> {
    return this.fetch(`/rooms/${roomId}`, {
      method: 'PUT',
      body: JSON.stringify({ name, avatar_url: avatarUrl }),
    });
  }

  async leaveRoom(roomId: string): Promise<{ success: boolean; error?: string }> {
    return this.fetch(`/rooms/${roomId}/leave`, {
      method: 'DELETE',
    });
  }

  async deleteRoom(roomId: string): Promise<{ success: boolean; error?: string }> {
    return this.fetch(`/rooms/${roomId}`, {
      method: 'DELETE',
    });
  }

  async getRoomMembers(roomId: string): Promise<{ success: boolean; members: RoomMember[]; error?: string }> {
    return this.fetch(`/rooms/${roomId}/members`);
  }

  // Files
  getFileUrl(fileId: string): string {
    return `${API_BASE}/files/${fileId}`;
  }

  getThumbnailUrl(fileId: string): string {
    return `${API_BASE}/files/${fileId}/thumbnail`;
  }

  async uploadFile(
    file: File,
    roomId: string,
    onProgress?: (progress: number) => void
  ): Promise<{ success: boolean; file_id?: string; attachment?: { id: string; filename: string; mime_type: string; file_size: number; url: string; thumbnail_url?: string }; error?: string }> {
    return new Promise((resolve, reject) => {
      const formData = new FormData();
      formData.append('file', file);
      formData.append('room_id', roomId);

      const xhr = new XMLHttpRequest();

      xhr.upload.addEventListener('progress', (e) => {
        if (e.lengthComputable && onProgress) {
          onProgress((e.loaded / e.total) * 100);
        }
      });

      xhr.addEventListener('load', () => {
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            resolve(JSON.parse(xhr.responseText));
          } catch {
            reject(new Error('Invalid response'));
          }
        } else {
          try {
            const error = JSON.parse(xhr.responseText);
            reject(new Error(error.error || `HTTP ${xhr.status}`));
          } catch {
            reject(new Error(`HTTP ${xhr.status}`));
          }
        }
      });

      xhr.addEventListener('error', () => {
        reject(new Error('Network error'));
      });

      xhr.open('POST', `${API_BASE}/files/upload`);
      const token = this.getToken();
      if (token) {
        xhr.setRequestHeader('Authorization', `Bearer ${token}`);
      }
      xhr.send(formData);
    });
  }

  async uploadVoiceMessage(
    audioBlob: Blob,
    roomId: string,
    duration: number,
    waveform: number[]
  ): Promise<{ success: boolean; message_id?: string; error?: string }> {
    const formData = new FormData();
    formData.append('audio', audioBlob, 'voice.webm');
    formData.append('room_id', roomId);
    formData.append('duration_ms', duration.toString());
    formData.append('waveform', JSON.stringify(waveform));

    const response = await fetch(`${API_BASE}/voice/upload`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.getToken()}`,
      },
      body: formData,
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({ error: 'Unknown error' }));
      throw new Error(error.error || `HTTP ${response.status}`);
    }

    return response.json();
  }

  // Fetch media with auth and return blob URL
  async fetchMediaAsBlob(url: string): Promise<string> {
    const token = this.getToken();
    const response = await fetch(url.startsWith('/') ? url : `${API_BASE}${url}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });

    if (!response.ok) {
      throw new Error(`Failed to fetch media: ${response.status}`);
    }

    const blob = await response.blob();
    return URL.createObjectURL(blob);
  }

  // Voice message URL with token
  getVoiceUrl(messageId: string): string {
    return `${API_BASE}/voice/${messageId}`;
  }
}

export const api = new ApiClient();
