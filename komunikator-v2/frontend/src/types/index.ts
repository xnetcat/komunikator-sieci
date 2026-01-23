// User types
export interface User {
  id: string;
  username: string;
  display_name?: string;
  avatar_url?: string;
  status: PresenceStatus;
  is_online: boolean;
}

export type PresenceStatus = 'online' | 'away' | 'busy' | 'offline';

// Room types
export interface Room {
  id: string;
  name: string;
  room_type: 'direct' | 'group';
  members: string[];
  created_at: string;
  avatar_url?: string;
}

export interface RoomMember {
  user_id: string;
  role: 'admin' | 'member';
}

// Message types
export interface Message {
  id: string;
  room_id: string;
  sender_id: string;
  message_type: MessageType;
  content: string;
  reply_to?: string;
  created_at: string;
  edited_at?: string;
  reactions: MessageReaction[];
  attachments: Attachment[];
  read_by: string[];
  voice_message?: VoiceMessage;
}

export type MessageType = 'text' | 'voice' | 'file' | 'image' | 'video' | 'system';

export interface MessageReaction {
  emoji: string;
  user_id: string;
}

// Attachment types
export interface Attachment {
  id: string;
  filename: string;
  file_size: number;
  mime_type: string;
  url: string;
  thumbnail_url?: string;
}

// File transfer types
export interface FileTransfer {
  id: string;
  file_id: string;
  filename: string;
  total_size: number;
  transferred_bytes: number;
  chunk_size: number;
  total_chunks: number;
  current_chunk: number;
  status: TransferStatus;
}

export type TransferStatus = 'pending' | 'in_progress' | 'completed' | 'failed' | 'cancelled';

// Voice message types
export interface VoiceMessage {
  id: string;
  duration_ms: number;
  waveform: number[];
  file_path: string; // Server-side path, use /api/voice/{message_id} for playback URL
}

// WebSocket message types
export interface WsEnvelope {
  id: string;
  type: WsMessageType;
  ts: string;
  payload: unknown;
}

export type WsMessageType =
  | 'auth'
  | 'auth_response'
  | 'chat_message'
  | 'chat_history'
  | 'message_sent'
  | 'message_delivered'
  | 'message_read'
  | 'typing_start'
  | 'typing_stop'
  | 'presence_update'
  | 'presence_query'
  | 'room_join'
  | 'room_leave'
  | 'room_create'
  | 'room_update'
  | 'room_list'
  | 'room_members'
  | 'file_upload_start'
  | 'file_upload_chunk'
  | 'file_upload_complete'
  | 'file_upload_progress'
  | 'file_upload_error'
  | 'file_download_request'
  | 'voice_message_upload'
  | 'voice_message_ready'
  | 'reaction_add'
  | 'reaction_remove'
  | 'search_request'
  | 'search_results'
  | 'user_profile'
  | 'user_update'
  | 'user_list'
  | 'error'
  | 'ping'
  | 'pong'
  // WebRTC signaling
  | 'webrtc_signal'
  // E2EE key exchange
  | 'key_exchange'
  | 'key_request'
  | 'key_response';

// API response types
export interface AuthResponse {
  success: boolean;
  token?: string;
  user?: User;
  error?: string;
}

export interface RoomsListResponse {
  rooms: Room[];
}

export interface MessagesListResponse {
  messages: Message[];
  has_more: boolean;
}

export interface UsersListResponse {
  users: User[];
}
