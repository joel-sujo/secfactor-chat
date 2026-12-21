export interface PublicUser {
  username: string;
  authPublicKey: string;
  encPublicKey: string;
  keyFingerprint: string;
  createdAt: string;
  online?: boolean;
}

export interface EncryptedMessagePayload {
  id: string;
  conversationId: string;
  clientMsgId: string;
  senderUsername: string;
  recipientUsername: string;
  ciphertext: string;
  iv: string;
  algorithm: string;
  createdAt: string;
}

export interface DecryptedMessage extends EncryptedMessagePayload {
  plaintext: string;
  decryptionError?: string;
}

export interface ConversationSummary {
  id: string;
  peer: PublicUser;
  createdAt: string;
  lastMessageAt: string | null;
  lastMessage: EncryptedMessagePayload | null;
  unreadCount: number;
}

export interface ChallengeResponse {
  challengeId: string;
  nonce: string;
  username: string;
  expiresAt: string;
}

export interface AuthSessionResponse {
  sessionToken: string;
  user: PublicUser;
  expiresAt: string;
}

export type WsClientEvent =
  | { type: 'auth'; token: string }
  | {
      type: 'message:send';
      conversationId: string;
      clientMsgId: string;
      ciphertext: string;
      iv: string;
      algorithm: string;
    }
  | { type: 'conversation:read'; conversationId: string };

export type WsServerEvent =
  | { type: 'auth:ok'; username: string; onlineUsers: string[] }
  | { type: 'auth:error'; error: string }
  | { type: 'message:new'; message: EncryptedMessagePayload }
  | { type: 'message:ack'; clientMsgId: string; message: EncryptedMessagePayload }
  | { type: 'presence:update'; username: string; online: boolean }
  | { type: 'error'; error: string; clientMsgId?: string };
