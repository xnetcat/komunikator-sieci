/**
 * End-to-End Encryption (E2EE) Service
 *
 * Uses the Web Crypto API to implement:
 * - ECDH key exchange (P-256 curve)
 * - AES-GCM encryption (256-bit)
 * - Key derivation with HKDF
 *
 * Supports both per-peer and per-room encryption.
 */

// Types for encrypted messages
export interface EncryptedMessage {
  encrypted: true;
  ciphertext: string;
  iv: string;
  senderId: string;
}

/**
 * Generate a new ECDH key pair for the current user
 */
export async function generateKeyPair(): Promise<CryptoKeyPair> {
  return await crypto.subtle.generateKey(
    {
      name: 'ECDH',
      namedCurve: 'P-256',
    },
    true, // extractable
    ['deriveKey', 'deriveBits']
  );
}

/**
 * Export a public key to JWK format for sharing
 */
export async function exportPublicKey(publicKey: CryptoKey): Promise<JsonWebKey> {
  return await crypto.subtle.exportKey('jwk', publicKey);
}

/**
 * Import a public key from JWK format
 */
export async function importPublicKey(jwk: JsonWebKey): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    'jwk',
    jwk,
    {
      name: 'ECDH',
      namedCurve: 'P-256',
    },
    true,
    []
  );
}

/**
 * Export a key pair to storable format
 */
export async function exportKeyPair(
  keyPair: CryptoKeyPair
): Promise<{ publicKey: JsonWebKey; privateKey: JsonWebKey }> {
  const [publicKey, privateKey] = await Promise.all([
    crypto.subtle.exportKey('jwk', keyPair.publicKey),
    crypto.subtle.exportKey('jwk', keyPair.privateKey),
  ]);
  return { publicKey, privateKey };
}

/**
 * Import a key pair from stored format
 */
export async function importKeyPair(data: {
  publicKey: JsonWebKey;
  privateKey: JsonWebKey;
}): Promise<CryptoKeyPair> {
  const [publicKey, privateKey] = await Promise.all([
    crypto.subtle.importKey(
      'jwk',
      data.publicKey,
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      []
    ),
    crypto.subtle.importKey(
      'jwk',
      data.privateKey,
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveKey', 'deriveBits']
    ),
  ]);
  return { publicKey, privateKey };
}

/**
 * Derive a shared secret from our private key and their public key
 */
export async function deriveSharedSecret(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
  info?: string
): Promise<CryptoKey> {
  // First derive raw bits using ECDH
  const sharedBits = await crypto.subtle.deriveBits(
    {
      name: 'ECDH',
      public: publicKey,
    },
    privateKey,
    256
  );

  // Import the bits as a raw key for HKDF
  const rawKey = await crypto.subtle.importKey(
    'raw',
    sharedBits,
    { name: 'HKDF' },
    false,
    ['deriveKey']
  );

  // Derive an AES-GCM key using HKDF
  return await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      salt: new Uint8Array(16),
      info: new TextEncoder().encode(info || 'komunikator-e2ee-v1'),
      hash: 'SHA-256',
    },
    rawKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/**
 * Encrypt a message using AES-GCM
 */
export async function encryptMessage(
  message: string,
  key: CryptoKey
): Promise<{ ciphertext: string; iv: string }> {
  const encoder = new TextEncoder();
  const data = encoder.encode(message);

  // Generate a random IV (12 bytes for AES-GCM)
  const iv = crypto.getRandomValues(new Uint8Array(12));

  const ciphertext = await crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
    },
    key,
    data
  );

  return {
    ciphertext: arrayBufferToBase64(ciphertext),
    iv: arrayBufferToBase64(iv),
  };
}

/**
 * Decrypt a message using AES-GCM
 */
export async function decryptMessage(
  ciphertext: string,
  iv: string,
  key: CryptoKey
): Promise<string> {
  const decoder = new TextDecoder();

  const decrypted = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: base64ToArrayBuffer(iv),
    },
    key,
    base64ToArrayBuffer(ciphertext)
  );

  return decoder.decode(decrypted);
}

/**
 * Compute a fingerprint (truncated SHA-256 hash) of a public key
 */
export async function computeFingerprint(publicKey: JsonWebKey): Promise<string> {
  const keyStr = JSON.stringify(publicKey);
  const data = new TextEncoder().encode(keyStr);
  const hash = await crypto.subtle.digest('SHA-256', data);
  const bytes = new Uint8Array(hash);
  // Take first 8 bytes and format as hex groups
  const hex = Array.from(bytes.slice(0, 8))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
  // Format as XXXX-XXXX-XXXX-XXXX
  return hex.match(/.{4}/g)?.join('-').toUpperCase() || hex.toUpperCase();
}

// Helper functions for base64 encoding/decoding
function arrayBufferToBase64(buffer: ArrayBuffer | Uint8Array): string {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToArrayBuffer(base64: string): ArrayBuffer {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer as ArrayBuffer;
}

/**
 * E2EE Manager class for handling per-room encryption
 *
 * Architecture:
 * - Each user has one ECDH key pair
 * - Peers exchange public keys via WebSocket
 * - For direct (1:1) rooms: Use ECDH shared secret
 * - For group rooms: Use first available pairwise secret + roomId context
 */
export class E2EEManager {
  private myKeyPair: CryptoKeyPair | null = null;
  private myUserId: string | null = null;
  private peerKeys: Map<string, JsonWebKey> = new Map(); // peerId -> public key JWK
  private roomKeys: Map<string, CryptoKey> = new Map(); // roomId -> derived room key
  private pairwiseKeys: Map<string, CryptoKey> = new Map(); // peerId -> pairwise key

  /**
   * Initialize the E2EE manager with a key pair
   * If a stored key exists, it will be loaded
   */
  async initialize(userId?: string): Promise<JsonWebKey> {
    if (userId) {
      this.myUserId = userId;
    }

    // Try to load existing key pair from localStorage
    const storedKey = localStorage.getItem('e2ee_keypair');
    if (storedKey) {
      try {
        const keyData = JSON.parse(storedKey);
        this.myKeyPair = await importKeyPair(keyData);
      } catch (e) {
        console.warn('Failed to load stored key pair, generating new one');
        this.myKeyPair = null;
      }
    }

    // Generate new key pair if none exists
    if (!this.myKeyPair) {
      this.myKeyPair = await generateKeyPair();
      const exported = await exportKeyPair(this.myKeyPair);
      localStorage.setItem('e2ee_keypair', JSON.stringify(exported));
    }

    // Load stored peer keys
    const storedPeers = localStorage.getItem('e2ee_peers');
    if (storedPeers) {
      try {
        const peers = JSON.parse(storedPeers);
        this.peerKeys = new Map(Object.entries(peers));
      } catch {
        // Ignore
      }
    }

    return await exportPublicKey(this.myKeyPair.publicKey);
  }

  /**
   * Set the current user ID (needed for room key derivation)
   */
  setUserId(userId: string): void {
    this.myUserId = userId;
  }

  /**
   * Get our public key for sharing
   */
  async getPublicKey(): Promise<JsonWebKey | null> {
    if (!this.myKeyPair) {
      return null;
    }
    return await exportPublicKey(this.myKeyPair.publicKey);
  }

  /**
   * Get our public key fingerprint
   */
  async getFingerprint(): Promise<string | null> {
    const publicKey = await this.getPublicKey();
    if (!publicKey) return null;
    return await computeFingerprint(publicKey);
  }

  /**
   * Store a peer's public key
   */
  async storePeerKey(peerId: string, publicKeyJwk: JsonWebKey): Promise<void> {
    this.peerKeys.set(peerId, publicKeyJwk);
    // Persist to localStorage
    const peers = Object.fromEntries(this.peerKeys);
    localStorage.setItem('e2ee_peers', JSON.stringify(peers));
  }

  /**
   * Get a peer's public key
   */
  getPeerKey(peerId: string): JsonWebKey | undefined {
    return this.peerKeys.get(peerId);
  }

  /**
   * Get a peer's fingerprint
   */
  async getPeerFingerprint(peerId: string): Promise<string | null> {
    const key = this.peerKeys.get(peerId);
    if (!key) return null;
    return await computeFingerprint(key);
  }

  /**
   * Establish a pairwise shared secret with a peer
   */
  async establishPairwiseKey(peerId: string): Promise<void> {
    if (!this.myKeyPair) {
      throw new Error('E2EE not initialized');
    }

    const peerPublicKeyJwk = this.peerKeys.get(peerId);
    if (!peerPublicKeyJwk) {
      throw new Error(`No public key for peer ${peerId}`);
    }

    const peerPublicKey = await importPublicKey(peerPublicKeyJwk);
    const sharedKey = await deriveSharedSecret(
      this.myKeyPair.privateKey,
      peerPublicKey,
      `komunikator-pairwise-${[this.myUserId, peerId].sort().join('-')}`
    );
    this.pairwiseKeys.set(peerId, sharedKey);
  }

  /**
   * Derive a room key for a direct (1:1) room
   */
  async deriveDirectRoomKey(roomId: string, peerId: string): Promise<void> {
    if (!this.pairwiseKeys.has(peerId)) {
      await this.establishPairwiseKey(peerId);
    }

    const pairwiseKey = this.pairwiseKeys.get(peerId);
    if (!pairwiseKey) {
      throw new Error(`Failed to establish pairwise key with ${peerId}`);
    }

    // For direct rooms, we use the pairwise key directly
    this.roomKeys.set(roomId, pairwiseKey);
  }

  /**
   * Derive a room key for a group room
   */
  async deriveGroupRoomKey(roomId: string, memberIds: string[]): Promise<void> {
    if (!this.myKeyPair || !this.myUserId) {
      throw new Error('E2EE not initialized');
    }

    // Filter out our own ID
    const otherMembers = memberIds.filter(id => id !== this.myUserId);

    // Establish pairwise keys with members we have public keys for
    for (const memberId of otherMembers) {
      if (!this.pairwiseKeys.has(memberId) && this.peerKeys.has(memberId)) {
        await this.establishPairwiseKey(memberId);
      }
    }

    // Use the first available pairwise key
    const firstPeerId = otherMembers.find(id => this.pairwiseKeys.has(id));
    if (!firstPeerId) {
      throw new Error('No pairwise keys available for group room');
    }

    const baseKey = this.pairwiseKeys.get(firstPeerId)!;
    this.roomKeys.set(roomId, baseKey);
  }

  /**
   * Check if we have a room key
   */
  hasRoomKey(roomId: string): boolean {
    return this.roomKeys.has(roomId);
  }

  /**
   * Encrypt a message for a room
   */
  async encryptForRoom(roomId: string, plaintext: string): Promise<EncryptedMessage> {
    const key = this.roomKeys.get(roomId);
    if (!key) {
      throw new Error(`No room key for ${roomId}`);
    }

    const { ciphertext, iv } = await encryptMessage(plaintext, key);

    return {
      encrypted: true,
      ciphertext,
      iv,
      senderId: this.myUserId || '',
    };
  }

  /**
   * Decrypt a message from a room
   */
  async decryptFromRoom(roomId: string, message: EncryptedMessage): Promise<string> {
    const key = this.roomKeys.get(roomId);
    if (!key) {
      throw new Error(`No room key for ${roomId}`);
    }

    return await decryptMessage(message.ciphertext, message.iv, key);
  }

  /**
   * Clear a room key
   */
  clearRoomKey(roomId: string): void {
    this.roomKeys.delete(roomId);
  }

  /**
   * Clear all keys (for logout)
   */
  clear(): void {
    this.myKeyPair = null;
    this.myUserId = null;
    this.peerKeys.clear();
    this.roomKeys.clear();
    this.pairwiseKeys.clear();
    localStorage.removeItem('e2ee_keypair');
    localStorage.removeItem('e2ee_peers');
  }

  // Legacy methods for backwards compatibility
  async establishSharedSecret(peerId: string, peerPublicKeyJwk: JsonWebKey): Promise<void> {
    await this.storePeerKey(peerId, peerPublicKeyJwk);
    await this.establishPairwiseKey(peerId);
  }

  hasSharedSecret(peerId: string): boolean {
    return this.pairwiseKeys.has(peerId);
  }

  async encrypt(peerId: string, message: string): Promise<{ ciphertext: string; iv: string }> {
    const key = this.pairwiseKeys.get(peerId);
    if (!key) {
      throw new Error(`No shared secret with peer ${peerId}`);
    }
    return await encryptMessage(message, key);
  }

  async decrypt(peerId: string, ciphertext: string, iv: string): Promise<string> {
    const key = this.pairwiseKeys.get(peerId);
    if (!key) {
      throw new Error(`No shared secret with peer ${peerId}`);
    }
    return await decryptMessage(ciphertext, iv, key);
  }
}

// Singleton instance
export const e2eeManager = new E2EEManager();
