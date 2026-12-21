export const PRIVATE_KEY_LENGTH = 10000;
export const KEY_ALPHABET =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
export const USERNAME_REGEX = /^[a-z0-9][a-z0-9_.-]{2,23}$/;
export const HEX_32BYTE_REGEX = /^[0-9a-f]{64}$/;
export const HEX_64BYTE_REGEX = /^[0-9a-f]{128}$/;
export const ENCRYPTION_ALGORITHM = 'X25519-HKDF-SHA256-AES-256-GCM';
export const AUTH_ALGORITHM = 'Ed25519';
export const MAX_MESSAGE_PLAINTEXT_CHARS = 4000;
export const MAX_CIPHERTEXT_B64_CHARS = 16000;
