import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { pbkdf2Async } from '@noble/hashes/pbkdf2.js';
import { sha256, sha512 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import {
  ENCRYPTION_ALGORITHM,
  KEY_ALPHABET,
  PRIVATE_KEY_LENGTH,
} from '../shared/constants';
import {
  buildAuthChallengeMessage,
  buildRegistrationMessage,
  normalizeUsername,
} from '../shared/protocol';

export interface DerivedKeyBundle {
  username: string;
  authPrivateKey: Uint8Array;
  authPublicKey: string;
  encPrivateKey: Uint8Array;
  encPublicKey: string;
  keyFingerprint: string;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (let i = 0; i < bytes.length; i++) {
    acc |= bytes[i];
  }
  return acc === 0;
}

export function generateMasterPrivateKey(): string {
  // KEY_ALPHABET length is 64 (power of 2), so byte & 63 produces zero modulo bias.
  const randomBytes = new Uint8Array(PRIVATE_KEY_LENGTH);
  const chars: string[] = new Array(PRIVATE_KEY_LENGTH);
  const step = 4096;
  for (let offset = 0; offset < PRIVATE_KEY_LENGTH; offset += step) {
    const end = Math.min(offset + step, PRIVATE_KEY_LENGTH);
    const slice = randomBytes.subarray(offset, end);
    crypto.getRandomValues(slice);
    for (let i = 0; i < slice.length; i++) {
      chars[offset + i] = KEY_ALPHABET[slice[i] & 63];
    }
  }
  randomBytes.fill(0);
  return chars.join('');
}

export function normalizePrivateKeyInput(raw: string): string {
  return raw.replace(/\s+/g, '');
}

export function isValidKeyFormat(key: string): boolean {
  if (key.length !== PRIVATE_KEY_LENGTH) return false;
  return /^[A-Za-z0-9_-]+$/.test(key);
}

export async function deriveKeyPairBundle(
  username: string,
  rawPrivateKey: string,
): Promise<DerivedKeyBundle> {
  const usernameLower = normalizeUsername(username);
  const cleanKey = normalizePrivateKeyInput(rawPrivateKey);
  if (cleanKey.length !== PRIVATE_KEY_LENGTH) {
    throw new Error(`Private key must be exactly ${PRIVATE_KEY_LENGTH.toLocaleString()} characters.`);
  }

  // Hash all 10,000 characters first so every single character contributes entropy.
  const keyDigest = sha512(utf8ToBytes(cleanKey));
  const salt = sha256(utf8ToBytes(`keylock-salt-v1:${usernameLower}`));

  let masterSeed: Uint8Array;
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const baseKey = await crypto.subtle.importKey(
      'raw',
      toArrayBuffer(keyDigest),
      'PBKDF2',
      false,
      ['deriveBits'],
    );
    const derivedBits = await crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        hash: 'SHA-512',
        salt: toArrayBuffer(salt),
        iterations: 100000,
      },
      baseKey,
      512,
    );
    masterSeed = new Uint8Array(derivedBits);
  } else {
    masterSeed = await pbkdf2Async(sha512, keyDigest, salt, {
      c: 100000,
      dkLen: 64,
    });
  }

  const authPrivateKey = hkdf(sha256, masterSeed, salt, utf8ToBytes('keylock-ed25519-auth-v1'), 32);
  const encPrivateKey = hkdf(sha256, masterSeed, salt, utf8ToBytes('keylock-x25519-enc-v1'), 32);

  keyDigest.fill(0);
  masterSeed.fill(0);

  const authPublicBytes = ed25519.getPublicKey(authPrivateKey);
  const encPublicBytes = x25519.getPublicKey(encPrivateKey);
  const fingerprintBytes = sha256(concatBytes(authPublicBytes, encPublicBytes));

  return {
    username: usernameLower,
    authPrivateKey,
    authPublicKey: bytesToHex(authPublicBytes),
    encPrivateKey,
    encPublicKey: bytesToHex(encPublicBytes),
    keyFingerprint: bytesToHex(fingerprintBytes),
  };
}

export function zeroKeyBundle(bundle: DerivedKeyBundle | null): void {
  if (!bundle) return;
  bundle.authPrivateKey.fill(0);
  bundle.encPrivateKey.fill(0);
}

export function signRegistrationProof(bundle: DerivedKeyBundle): string {
  const message = buildRegistrationMessage(
    bundle.username,
    bundle.authPublicKey,
    bundle.encPublicKey,
    bundle.keyFingerprint,
  );
  const sig = ed25519.sign(utf8ToBytes(message), bundle.authPrivateKey);
  return bytesToHex(sig);
}

export function signAuthChallenge(
  challengeId: string,
  nonce: string,
  username: string,
  authPrivateKey: Uint8Array,
): string {
  const message = buildAuthChallengeMessage(challengeId, nonce, normalizeUsername(username));
  const sig = ed25519.sign(utf8ToBytes(message), authPrivateKey);
  return bytesToHex(sig);
}

export function computeCombinedSafetyNumber(fingerprintA: string, fingerprintB: string): string {
  const sorted = [fingerprintA.toLowerCase(), fingerprintB.toLowerCase()].sort();
  const digest = sha256(utf8ToBytes(`keylock-safety-v1:${sorted[0]}:${sorted[1]}`));
  const hex = bytesToHex(digest).toUpperCase().slice(0, 48);
  return hex.match(/.{1,4}/g)?.join(' ') ?? hex;
}

async function deriveConversationAesKey(
  myEncPrivateKey: Uint8Array,
  peerEncPublicKeyHex: string,
  conversationId: string,
): Promise<CryptoKey> {
  const peerPubBytes = hexToBytes(peerEncPublicKeyHex);
  const sharedSecret = x25519.getSharedSecret(myEncPrivateKey, peerPubBytes);
  if (isAllZero(sharedSecret)) {
    throw new Error('Invalid peer encryption public key.');
  }
  const convSalt = sha256(utf8ToBytes(conversationId));
  const symmetricBytes = hkdf(
    sha256,
    sharedSecret,
    convSalt,
    utf8ToBytes('keylock-aes-gcm-v1'),
    32,
  );
  sharedSecret.fill(0);

  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(symmetricBytes),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  symmetricBytes.fill(0);
  return key;
}

function buildMessageAad(
  conversationId: string,
  senderUsername: string,
  recipientUsername: string,
  clientMsgId: string,
): ArrayBuffer {
  const text = `keylock-aad-v1|${conversationId}|${normalizeUsername(senderUsername)}|${normalizeUsername(recipientUsername)}|${clientMsgId}`;
  return toArrayBuffer(utf8ToBytes(text));
}

export async function encryptMessageForPeer(params: {
  plaintext: string;
  myEncPrivateKey: Uint8Array;
  peerEncPublicKey: string;
  conversationId: string;
  senderUsername: string;
  recipientUsername: string;
  clientMsgId: string;
}): Promise<{ ciphertext: string; iv: string; algorithm: string }> {
  const aesKey = await deriveConversationAesKey(
    params.myEncPrivateKey,
    params.peerEncPublicKey,
    params.conversationId,
  );
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const aad = buildMessageAad(
    params.conversationId,
    params.senderUsername,
    params.recipientUsername,
    params.clientMsgId,
  );
  const encoded = utf8ToBytes(params.plaintext);
  const encryptedBuffer = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: aad },
    aesKey,
    toArrayBuffer(encoded),
  );
  return {
    ciphertext: bytesToBase64(new Uint8Array(encryptedBuffer)),
    iv: bytesToBase64(iv),
    algorithm: ENCRYPTION_ALGORITHM,
  };
}

export async function decryptMessageFromPeer(params: {
  ciphertext: string;
  iv: string;
  myEncPrivateKey: Uint8Array;
  peerEncPublicKey: string;
  conversationId: string;
  senderUsername: string;
  recipientUsername: string;
  clientMsgId: string;
}): Promise<string> {
  const aesKey = await deriveConversationAesKey(
    params.myEncPrivateKey,
    params.peerEncPublicKey,
    params.conversationId,
  );
  const ivBytes = base64ToBytes(params.iv);
  const cipherBytes = base64ToBytes(params.ciphertext);
  const aad = buildMessageAad(
    params.conversationId,
    params.senderUsername,
    params.recipientUsername,
    params.clientMsgId,
  );
  const decryptedBuffer = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(ivBytes), additionalData: aad },
    aesKey,
    toArrayBuffer(cipherBytes),
  );
  return new TextDecoder().decode(decryptedBuffer);
}

export function downloadKeyFile(username: string, privateKey10k: string): void {
  const safeName = normalizeUsername(username).replace(/[^a-z0-9_.-]/g, '') || 'account';
  const blob = new Blob([privateKey10k], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `${safeName}-keylock-private-key.txt`;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function createClientMsgId(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}
