import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import QRCode from 'qrcode';
import { WebSocket, WebSocketServer } from 'ws';

interface P256PublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
}

interface StoredUser {
  username: string;
  authPublicKey: P256PublicJwk;
  encPublicKey: P256PublicJwk;
  keyFingerprint: string;
  createdAt: string;
}

interface PublicUser extends StoredUser {
  online?: boolean;
}

interface EncryptedMessagePayload {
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

interface StoredConversation {
  id: string;
  participants: [string, string];
  createdAt: string;
  lastMessageAt: string | null;
  lastReadBy: Record<string, string>;
}

interface DataStore {
  users: Record<string, StoredUser>;
  conversations: Record<string, StoredConversation>;
  messages: Record<string, EncryptedMessagePayload[]>;
}

interface ChallengeRecord {
  id: string;
  nonce: string;
  username: string;
  expiresAtMs: number;
}

interface SessionRecord {
  tokenHash: string;
  username: string;
  expiresAtMs: number;
}

interface AuthenticatedRequest extends Request {
  authUsername?: string;
  authTokenHash?: string;
}

type WsClientEvent =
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

type WsServerEvent =
  | { type: 'auth:ok'; username: string; onlineUsers: string[] }
  | { type: 'auth:error'; error: string }
  | { type: 'message:new'; message: EncryptedMessagePayload }
  | { type: 'message:ack'; clientMsgId: string; message: EncryptedMessagePayload }
  | { type: 'presence:update'; username: string; online: boolean }
  | { type: 'error'; error: string; clientMsgId?: string };

const PORT = Number(process.env.PORT) || 3000;
const CHALLENGE_TTL_MS = 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const DATA_DIR = path.resolve(process.cwd(), '.data');
const STORE_PATH = path.resolve(DATA_DIR, 'store-p256.json');
const ENCRYPTION_ALGORITHM = 'ECDH-P256-HKDF-SHA256-AES-256-GCM';

const USERNAME_REGEX = /^[a-z0-9][a-z0-9_.-]{2,23}$/;
const B64U_32_REGEX = /^[A-Za-z0-9_-]{43}$/;
const HEX_SHA256_REGEX = /^[0-9a-f]{64}$/;
const HEX_SIG64_REGEX = /^[0-9a-f]{128}$/;
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;
const CLIENT_MSG_ID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;
const MAX_CIPHERTEXT_B64_CHARS = 16000;

const store: DataStore = loadStore();
const challenges = new Map<string, ChallengeRecord>();
const sessions = new Map<string, SessionRecord>();
const userSockets = new Map<string, Set<WebSocket>>();
const rateBuckets = new Map<string, { count: number; resetAtMs: number }>();

function normalizeUsername(raw: string): string {
  return raw.trim().toLowerCase();
}

function buildConversationId(usernameA: string, usernameB: string): string {
  const [first, second] = [normalizeUsername(usernameA), normalizeUsername(usernameB)].sort();
  return `${first}__${second}`;
}

function computePublicFingerprint(authJwk: P256PublicJwk, encJwk: P256PublicJwk): string {
  const canonical = `keylock-fp-v2:${authJwk.x}:${authJwk.y}:${encJwk.x}:${encJwk.y}`;
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function buildRegistrationMessage(
  username: string,
  authJwk: P256PublicJwk,
  encJwk: P256PublicJwk,
  fingerprint: string,
): string {
  return `keylock-register-v2:${username}:${authJwk.x}:${authJwk.y}:${encJwk.x}:${encJwk.y}:${fingerprint}`;
}

function buildAuthChallengeMessage(challengeId: string, nonce: string, username: string): string {
  return `keylock-auth-v2:${challengeId}:${nonce}:${username}`;
}

function isValidP256PublicJwk(value: unknown): value is P256PublicJwk {
  if (!value || typeof value !== 'object') return false;
  const obj = value as Record<string, unknown>;
  // Never accept private key component "d" on the server.
  if ('d' in obj) return false;
  return (
    obj.kty === 'EC' &&
    obj.crv === 'P-256' &&
    typeof obj.x === 'string' &&
    B64U_32_REGEX.test(obj.x) &&
    typeof obj.y === 'string' &&
    B64U_32_REGEX.test(obj.y)
  );
}

function verifyP256Signature(
  pubJwk: P256PublicJwk,
  message: string,
  signatureHex: string,
): boolean {
  try {
    const keyObj = crypto.createPublicKey({
      key: { kty: 'EC', crv: 'P-256', x: pubJwk.x, y: pubJwk.y },
      format: 'jwk',
    });
    return crypto.verify(
      'sha256',
      Buffer.from(message, 'utf8'),
      { key: keyObj, dsaEncoding: 'ieee-p1363' },
      Buffer.from(signatureHex, 'hex'),
    );
  } catch {
    return false;
  }
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function loadStore(): DataStore {
  try {
    ensureDataDir();
    if (!fs.existsSync(STORE_PATH)) {
      return { users: {}, conversations: {}, messages: {} };
    }
    const raw = fs.readFileSync(STORE_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Partial<DataStore>;
    return {
      users: parsed.users && typeof parsed.users === 'object' ? parsed.users : {},
      conversations:
        parsed.conversations && typeof parsed.conversations === 'object'
          ? parsed.conversations
          : {},
      messages: parsed.messages && typeof parsed.messages === 'object' ? parsed.messages : {},
    };
  } catch {
    return { users: {}, conversations: {}, messages: {} };
  }
}

function persistStore(): void {
  try {
    ensureDataDir();
    const tmpPath = `${STORE_PATH}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(store), { encoding: 'utf8', mode: 0o600 });
    fs.renameSync(tmpPath, STORE_PATH);
  } catch (err) {
    console.error('Failed to persist store:', err instanceof Error ? err.message : 'unknown');
  }
}

function hashToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

function isUserOnline(username: string): boolean {
  const set = userSockets.get(username);
  if (!set) return false;
  for (const ws of set) {
    if (ws.readyState === WebSocket.OPEN) return true;
  }
  return false;
}

function toPublicUser(u: StoredUser): PublicUser {
  return {
    username: u.username,
    authPublicKey: u.authPublicKey,
    encPublicKey: u.encPublicKey,
    keyFingerprint: u.keyFingerprint,
    createdAt: u.createdAt,
    online: isUserOnline(u.username),
  };
}

function buildConversationSummary(conv: StoredConversation, viewerUsername: string) {
  const peerUsername =
    conv.participants[0] === viewerUsername ? conv.participants[1] : conv.participants[0];
  const peer = store.users[peerUsername];
  if (!peer) return null;

  const list = store.messages[conv.id] ?? [];
  const lastMessage = list.length > 0 ? list[list.length - 1] : null;
  const lastRead = conv.lastReadBy?.[viewerUsername] ?? '';
  let unreadCount = 0;
  for (let i = list.length - 1; i >= 0; i--) {
    const msg = list[i];
    if (msg.senderUsername !== viewerUsername && (!lastRead || msg.createdAt > lastRead)) {
      unreadCount++;
    } else if (lastRead && msg.createdAt <= lastRead) {
      break;
    }
  }

  return {
    id: conv.id,
    peer: toPublicUser(peer),
    createdAt: conv.createdAt,
    lastMessageAt: conv.lastMessageAt,
    lastMessage,
    unreadCount,
  };
}

function sendWs(ws: WebSocket, event: WsServerEvent): void {
  if (ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(event));
  }
}

function sendToUser(username: string, event: WsServerEvent): void {
  const sockets = userSockets.get(username);
  if (!sockets) return;
  for (const ws of sockets) {
    sendWs(ws, event);
  }
}

function broadcastPresence(username: string, online: boolean): void {
  const event: WsServerEvent = { type: 'presence:update', username, online };
  for (const [otherUser, sockets] of userSockets.entries()) {
    if (otherUser === username) continue;
    for (const ws of sockets) {
      sendWs(ws, event);
    }
  }
}

function sweepExpired(): void {
  const now = Date.now();
  for (const [id, ch] of challenges.entries()) {
    if (ch.expiresAtMs <= now) challenges.delete(id);
  }
  for (const [hash, sess] of sessions.entries()) {
    if (sess.expiresAtMs <= now) sessions.delete(hash);
  }
  for (const [key, bucket] of rateBuckets.entries()) {
    if (bucket.resetAtMs <= now) rateBuckets.delete(key);
  }
}

setInterval(sweepExpired, 60 * 1000).unref();

function checkRateLimit(req: Request, scope: string, maxRequests: number, windowMs: number): boolean {
  const ip =
    (req.headers['x-forwarded-for'] as string | undefined)?.split(',')[0]?.trim() ||
    req.ip ||
    'local';
  const key = `${scope}:${ip}`;
  const now = Date.now();
  const existing = rateBuckets.get(key);
  if (!existing || existing.resetAtMs <= now) {
    rateBuckets.set(key, { count: 1, resetAtMs: now + windowMs });
    return true;
  }
  if (existing.count >= maxRequests) return false;
  existing.count++;
  return true;
}

function authenticateBearer(token: string | undefined): SessionRecord | null {
  if (!token || typeof token !== 'string' || token.length < 32 || token.length > 256) {
    return null;
  }
  const tokenHash = hashToken(token);
  const sess = sessions.get(tokenHash);
  if (!sess) return null;
  if (sess.expiresAtMs <= Date.now()) {
    sessions.delete(tokenHash);
    return null;
  }
  return sess;
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const sess = authenticateBearer(token);
  if (!sess || !store.users[sess.username]) {
    res.status(401).json({ error: 'Invalid or expired session.' });
    return;
  }
  req.authUsername = sess.username;
  req.authTokenHash = sess.tokenHash;
  next();
}

function storeAndBroadcastEncryptedMessage(params: {
  senderUsername: string;
  conversationId: string;
  clientMsgId: string;
  ciphertext: string;
  iv: string;
  algorithm: string;
}): { ok: true; message: EncryptedMessagePayload } | { ok: false; status: number; error: string } {
  const conv = store.conversations[params.conversationId];
  if (!conv) return { ok: false, status: 404, error: 'Conversation not found.' };
  if (!conv.participants.includes(params.senderUsername)) {
    return { ok: false, status: 403, error: 'Not a participant in this conversation.' };
  }
  if (typeof params.clientMsgId !== 'string' || !CLIENT_MSG_ID_REGEX.test(params.clientMsgId)) {
    return { ok: false, status: 400, error: 'Invalid message identifier.' };
  }
  if (
    typeof params.ciphertext !== 'string' ||
    params.ciphertext.length < 16 ||
    params.ciphertext.length > MAX_CIPHERTEXT_B64_CHARS ||
    !BASE64_REGEX.test(params.ciphertext)
  ) {
    return { ok: false, status: 400, error: 'Invalid encrypted payload.' };
  }
  if (
    typeof params.iv !== 'string' ||
    params.iv.length !== 16 ||
    !BASE64_REGEX.test(params.iv)
  ) {
    return { ok: false, status: 400, error: 'Invalid initialization vector.' };
  }

  const list = store.messages[conv.id] ?? (store.messages[conv.id] = []);
  const existing = list.find(
    (m) => m.clientMsgId === params.clientMsgId && m.senderUsername === params.senderUsername,
  );
  if (existing) {
    return { ok: true, message: existing };
  }

  const recipientUsername =
    conv.participants[0] === params.senderUsername ? conv.participants[1] : conv.participants[0];
  const nowIso = new Date().toISOString();
  const message: EncryptedMessagePayload = {
    id: crypto.randomUUID(),
    conversationId: conv.id,
    clientMsgId: params.clientMsgId,
    senderUsername: params.senderUsername,
    recipientUsername,
    ciphertext: params.ciphertext,
    iv: params.iv,
    algorithm:
      typeof params.algorithm === 'string' && params.algorithm.length <= 64
        ? params.algorithm
        : ENCRYPTION_ALGORITHM,
    createdAt: nowIso,
  };

  list.push(message);
  if (list.length > 5000) list.splice(0, list.length - 5000);
  conv.lastMessageAt = nowIso;
  conv.lastReadBy = conv.lastReadBy || {};
  conv.lastReadBy[params.senderUsername] = nowIso;
  persistStore();

  sendToUser(recipientUsername, { type: 'message:new', message });
  sendToUser(params.senderUsername, { type: 'message:new', message });
  return { ok: true, message };
}

function getOrCreateConversation(userA: string, userB: string): StoredConversation {
  const id = buildConversationId(userA, userB);
  const existing = store.conversations[id];
  if (existing) return existing;
  const [first, second] = [normalizeUsername(userA), normalizeUsername(userB)].sort() as [
    string,
    string,
  ];
  const conv: StoredConversation = {
    id,
    participants: [first, second],
    createdAt: new Date().toISOString(),
    lastMessageAt: null,
    lastReadBy: {},
  };
  store.conversations[id] = conv;
  store.messages[id] = store.messages[id] ?? [];
  persistStore();
  return conv;
}

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

app.use(express.json({ limit: '64kb' }));

app.get('/api/auth/check-username', (req, res) => {
  if (!checkRateLimit(req, 'check-username', 120, 60 * 1000)) {
    res.status(429).json({ error: 'Too many requests. Please slow down.' });
    return;
  }
  const raw = typeof req.query.username === 'string' ? req.query.username : '';
  const username = normalizeUsername(raw);
  if (!USERNAME_REGEX.test(username)) {
    res.json({
      available: false,
      username,
      reason: 'Use 3–24 lowercase letters, numbers, dots, hyphens, or underscores.',
    });
    return;
  }
  const taken = Boolean(store.users[username]);
  res.json({
    available: !taken,
    username,
    reason: taken ? 'This username is already taken.' : undefined,
  });
});

app.post('/api/auth/register', (req, res) => {
  if (!checkRateLimit(req, 'register', 25, 60 * 1000)) {
    res.status(429).json({ error: 'Too many registration attempts. Please try again shortly.' });
    return;
  }
  const body = req.body as Record<string, unknown>;
  const username = typeof body.username === 'string' ? normalizeUsername(body.username) : '';
  const authPublicKey = body.authPublicKey;
  const encPublicKey = body.encPublicKey;
  const keyFingerprint =
    typeof body.keyFingerprint === 'string' ? body.keyFingerprint.trim().toLowerCase() : '';
  const proofSignature =
    typeof body.proofSignature === 'string' ? body.proofSignature.trim().toLowerCase() : '';

  if (!USERNAME_REGEX.test(username)) {
    res.status(400).json({ error: 'Invalid username format.' });
    return;
  }
  if (store.users[username]) {
    res.status(409).json({ error: 'This username is already registered.' });
    return;
  }
  if (
    !isValidP256PublicJwk(authPublicKey) ||
    !isValidP256PublicJwk(encPublicKey) ||
    !HEX_SHA256_REGEX.test(keyFingerprint) ||
    !HEX_SIG64_REGEX.test(proofSignature)
  ) {
    res.status(400).json({ error: 'Invalid public key payload.' });
    return;
  }

  const expectedFp = computePublicFingerprint(authPublicKey, encPublicKey);
  if (expectedFp !== keyFingerprint) {
    res.status(400).json({ error: 'Public key fingerprint mismatch.' });
    return;
  }

  const regMsg = buildRegistrationMessage(username, authPublicKey, encPublicKey, keyFingerprint);
  if (!verifyP256Signature(authPublicKey, regMsg, proofSignature)) {
    res.status(400).json({ error: 'Cryptographic key proof verification failed.' });
    return;
  }

  const user: StoredUser = {
    username,
    authPublicKey: { kty: 'EC', crv: 'P-256', x: authPublicKey.x, y: authPublicKey.y },
    encPublicKey: { kty: 'EC', crv: 'P-256', x: encPublicKey.x, y: encPublicKey.y },
    keyFingerprint,
    createdAt: new Date().toISOString(),
  };
  store.users[username] = user;
  persistStore();

  res.status(201).json({ user: toPublicUser(user) });
});

app.post('/api/auth/challenge', (req, res) => {
  if (!checkRateLimit(req, 'challenge', 40, 60 * 1000)) {
    res.status(429).json({ error: 'Too many sign-in attempts. Please wait a moment.' });
    return;
  }
  const body = req.body as Record<string, unknown>;
  const username = typeof body.username === 'string' ? normalizeUsername(body.username) : '';
  if (!USERNAME_REGEX.test(username) || !store.users[username]) {
    res.status(404).json({ error: 'No account found with that username.' });
    return;
  }
  const challengeId = crypto.randomUUID();
  const nonce = crypto.randomBytes(32).toString('hex');
  const expiresAtMs = Date.now() + CHALLENGE_TTL_MS;
  challenges.set(challengeId, { id: challengeId, nonce, username, expiresAtMs });

  res.json({
    challengeId,
    nonce,
    username,
    expiresAt: new Date(expiresAtMs).toISOString(),
  });
});

app.post('/api/auth/verify', (req, res) => {
  if (!checkRateLimit(req, 'verify', 40, 60 * 1000)) {
    res.status(429).json({ error: 'Too many verification attempts. Please wait a moment.' });
    return;
  }
  const body = req.body as Record<string, unknown>;
  const challengeId = typeof body.challengeId === 'string' ? body.challengeId : '';
  const username = typeof body.username === 'string' ? normalizeUsername(body.username) : '';
  const signature =
    typeof body.signature === 'string' ? body.signature.trim().toLowerCase() : '';

  const challenge = challenges.get(challengeId);
  if (challenge) challenges.delete(challengeId);

  if (
    !challenge ||
    challenge.username !== username ||
    challenge.expiresAtMs <= Date.now() ||
    !HEX_SIG64_REGEX.test(signature)
  ) {
    res.status(401).json({ error: 'Sign-in challenge expired or invalid. Please try again.' });
    return;
  }

  const user = store.users[username];
  if (!user) {
    res.status(401).json({ error: 'Invalid credentials.' });
    return;
  }

  const message = buildAuthChallengeMessage(challenge.id, challenge.nonce, username);
  if (!verifyP256Signature(user.authPublicKey, message, signature)) {
    res.status(401).json({
      error: 'Private key validation failed. Make sure the username and key file match.',
    });
    return;
  }

  const sessionToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashToken(sessionToken);
  const expiresAtMs = Date.now() + SESSION_TTL_MS;
  sessions.set(tokenHash, { tokenHash, username, expiresAtMs });

  res.json({
    sessionToken,
    user: toPublicUser(user),
    expiresAt: new Date(expiresAtMs).toISOString(),
  });
});

app.post('/api/auth/logout', requireAuth, (req: AuthenticatedRequest, res) => {
  if (req.authTokenHash) sessions.delete(req.authTokenHash);
  res.json({ ok: true });
});

app.get('/api/users/search', requireAuth, (req: AuthenticatedRequest, res) => {
  const me = req.authUsername!;
  const q = normalizeUsername(typeof req.query.q === 'string' ? req.query.q : '');
  const matches = Object.values(store.users)
    .filter((u) => u.username !== me && (q.length === 0 || u.username.includes(q)))
    .sort((a, b) => {
      const aRank = a.username === q ? -1 : a.username.startsWith(q) ? 0 : 1;
      const bRank = b.username === q ? -1 : b.username.startsWith(q) ? 0 : 1;
      if (aRank !== bRank) return aRank - bRank;
      return a.username.localeCompare(b.username);
    })
    .slice(0, 20)
    .map(toPublicUser);
  res.json({ users: matches });
});

app.get('/api/conversations', requireAuth, (req: AuthenticatedRequest, res) => {
  const me = req.authUsername!;
  const summaries = Object.values(store.conversations)
    .filter((conv) => conv.participants.includes(me))
    .map((conv) => buildConversationSummary(conv, me))
    .filter((s): s is NonNullable<typeof s> => s !== null)
    .sort((a, b) => (b.lastMessageAt ?? b.createdAt).localeCompare(a.lastMessageAt ?? a.createdAt));
  res.json({ conversations: summaries });
});

app.post('/api/conversations', requireAuth, (req: AuthenticatedRequest, res) => {
  const me = req.authUsername!;
  const body = req.body as Record<string, unknown>;
  const peerUsername =
    typeof body.peerUsername === 'string' ? normalizeUsername(body.peerUsername) : '';
  if (!peerUsername || peerUsername === me) {
    res.status(400).json({ error: 'Select another registered user to start a chat.' });
    return;
  }
  if (!store.users[peerUsername]) {
    res.status(404).json({ error: 'User not found.' });
    return;
  }
  const conv = getOrCreateConversation(me, peerUsername);
  res.status(200).json({ conversation: buildConversationSummary(conv, me) });
});

app.get('/api/conversations/:id/messages', requireAuth, (req: AuthenticatedRequest, res) => {
  const me = req.authUsername!;
  const convId = String(req.params.id ?? '');
  const conv = store.conversations[convId];
  if (!conv) {
    res.status(404).json({ error: 'Conversation not found.' });
    return;
  }
  if (!conv.participants.includes(me)) {
    res.status(403).json({ error: 'Access denied.' });
    return;
  }
  conv.lastReadBy = conv.lastReadBy || {};
  conv.lastReadBy[me] = new Date().toISOString();
  persistStore();
  res.json({ messages: store.messages[convId] ?? [] });
});

app.post('/api/messages', requireAuth, (req: AuthenticatedRequest, res) => {
  const me = req.authUsername!;
  const body = req.body as Record<string, unknown>;
  const result = storeAndBroadcastEncryptedMessage({
    senderUsername: me,
    conversationId: typeof body.conversationId === 'string' ? body.conversationId : '',
    clientMsgId: typeof body.clientMsgId === 'string' ? body.clientMsgId : '',
    ciphertext: typeof body.ciphertext === 'string' ? body.ciphertext : '',
    iv: typeof body.iv === 'string' ? body.iv : '',
    algorithm: typeof body.algorithm === 'string' ? body.algorithm : ENCRYPTION_ALGORITHM,
  });
  if (!result.ok) {
    res.status(result.status).json({ error: result.error });
    return;
  }
  res.status(201).json({ message: result.message });
});

// Serve static files from public directory (e.g. /vendor/qrcode.min.js)
app.use(express.static(path.resolve(process.cwd(), 'public')));

// QR code generation endpoint (returns raw SVG)
app.get('/api/qr-svg', async (req, res) => {
  const text = typeof req.query.text === 'string' ? req.query.text : '';
  if (!text || text.length > 2000) {
    res.status(400).send('<svg xmlns="http://www.w3.org/2000/svg" width="200" height="200"><rect width="200" height="200" fill="#f0f0f0"/><text x="100" y="105" text-anchor="middle" font-size="12" fill="#888">Invalid text</text></svg>');
    return;
  }
  try {
    const svg = await QRCode.toString(text, {
      type: 'svg',
      margin: 2,
      color: { dark: '#000000', light: '#ffffff' },
      errorCorrectionLevel: 'M',
    });
    res.setHeader('Content-Type', 'image/svg+xml');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.send(svg);
  } catch (err) {
    res.status(500).send('<svg xmlns="http://www.w3.org/2000/svg" width="200" height="200"><rect width="200" height="200" fill="#f0f0f0"/><text x="100" y="105" text-anchor="middle" font-size="12" fill="#e00">QR Error</text></svg>');
  }
});

// ICE server configuration endpoint (public STUN + optional env-configured TURN; zero hardcoded secrets).
const DEFAULT_PUBLIC_STUN_URLS = [
  'stun:stun.l.google.com:19302',
  'stun:stun1.l.google.com:19302',
  'stun:stun2.l.google.com:19302',
  'stun:stun.cloudflare.com:3478',
];
app.get('/api/ice-servers', (req, res) => {
  if (!checkRateLimit(req, 'ice-servers', 60, 60 * 1000)) {
    res.status(429).json({ error: 'Too many requests.' });
    return;
  }
  const iceServers: Array<{ urls: string | string[]; username?: string; credential?: string }> = [
    { urls: DEFAULT_PUBLIC_STUN_URLS },
  ];
  const rawTurnUrls = (process.env.TURN_URLS || '')
    .split(',')
    .map((u) => u.trim())
    .filter((u) => /^(turns?):[^\s]+$/i.test(u));
  if (rawTurnUrls.length > 0) {
    const turnEntry: { urls: string[]; username?: string; credential?: string } = {
      urls: rawTurnUrls,
    };
    if (process.env.TURN_USERNAME && process.env.TURN_CREDENTIAL) {
      turnEntry.username = process.env.TURN_USERNAME;
      turnEntry.credential = process.env.TURN_CREDENTIAL;
    }
    iceServers.push(turnEntry);
  }
  res.setHeader('Cache-Control', 'private, max-age=300');
  res.json({ iceServers, wsRelayAvailable: true, maxRelayBytes: 10 * 1024 * 1024 });
});

// Serve the standalone root index.html and public Firebase config directly.
const ROOT_INDEX_PATH = path.resolve(process.cwd(), 'index.html');
const FIREBASE_CONFIG_PATH = path.resolve(process.cwd(), 'firebase-applet-config.json');
app.get('/firebase-applet-config.json', (_req, res) => {
  res.sendFile(FIREBASE_CONFIG_PATH);
});
app.get('/', (_req, res) => {
  res.sendFile(ROOT_INDEX_PATH);
});
app.get('/index.html', (_req, res) => {
  res.sendFile(ROOT_INDEX_PATH);
});
app.get('*', (_req, res) => {
  res.sendFile(ROOT_INDEX_PATH);
});

const server = http.createServer(app);
const wss = new WebSocketServer({ noServer: true });
const mediaWss = new WebSocketServer({ noServer: true, maxPayload: 256 * 1024 });

const MEDIA_RELAY_MAX_ROOMS = 25;
const MEDIA_RELAY_MAX_BYTES = 10 * 1024 * 1024;
const MEDIA_RELAY_TTL_MS = 60 * 1000;
const MEDIA_ROOM_ID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;
const MEDIA_TOKEN_REGEX = /^[A-Za-z0-9_-]{16,80}$/;

interface MediaRelayRoom {
  id: string;
  tokenHash: Buffer;
  sender: WebSocket | null;
  receiver: WebSocket | null;
  bytesRelayed: number;
  timer: NodeJS.Timeout;
  closed: boolean;
}

const mediaRooms = new Map<string, MediaRelayRoom>();
const mediaIpBuckets = new Map<string, { count: number; resetAtMs: number }>();

function checkMediaWsRate(req: http.IncomingMessage): boolean {
  const ip =
    (typeof req.headers['x-forwarded-for'] === 'string'
      ? req.headers['x-forwarded-for'].split(',')[0]?.trim()
      : '') ||
    req.socket.remoteAddress ||
    'local';
  const now = Date.now();
  const existing = mediaIpBuckets.get(ip);
  if (!existing || existing.resetAtMs <= now) {
    mediaIpBuckets.set(ip, { count: 1, resetAtMs: now + 60 * 1000 });
    return true;
  }
  if (existing.count >= 40) return false;
  existing.count++;
  return true;
}

function closeMediaRoom(roomId: string, reason = 'done'): void {
  const room = mediaRooms.get(roomId);
  if (!room || room.closed) return;
  room.closed = true;
  clearTimeout(room.timer);
  mediaRooms.delete(roomId);
  for (const sock of [room.sender, room.receiver]) {
    if (sock && (sock.readyState === WebSocket.OPEN || sock.readyState === WebSocket.CONNECTING)) {
      try {
        sock.close(1000, reason);
      } catch {
        // ignore close error
      }
    }
  }
}

setInterval(() => {
  const now = Date.now();
  for (const [k, v] of mediaIpBuckets.entries()) {
    if (v.resetAtMs <= now) mediaIpBuckets.delete(k);
  }
}, 60 * 1000).unref();

// Ephemeral RAM-only E2EE binary relay: server forwards opaque AES-256-GCM chunks and stores nothing.
mediaWss.on('connection', (ws, req) => {
  let joinedRoomId: string | null = null;
  let joinedRole: 'sender' | 'receiver' | null = null;
  const authTimer = setTimeout(() => {
    if (!joinedRoomId) ws.close(4001, 'Auth timeout');
  }, 10000);

  if (!checkMediaWsRate(req)) {
    clearTimeout(authTimer);
    ws.close(4029, 'Rate limited');
    return;
  }

  ws.on('message', (data, isBinary) => {
    if (!joinedRoomId || !joinedRole) {
      if (isBinary) {
        ws.close(4002, 'Join required');
        return;
      }
      let msg: { type?: string; roomId?: string; token?: string; role?: string };
      try {
        msg = JSON.parse(data.toString('utf8'));
      } catch {
        ws.close(4002, 'Bad join frame');
        return;
      }
      if (
        msg.type !== 'join' ||
        typeof msg.roomId !== 'string' ||
        !MEDIA_ROOM_ID_REGEX.test(msg.roomId) ||
        typeof msg.token !== 'string' ||
        !MEDIA_TOKEN_REGEX.test(msg.token) ||
        (msg.role !== 'sender' && msg.role !== 'receiver')
      ) {
        ws.close(4003, 'Invalid join params');
        return;
      }
      const tokenHash = crypto.createHash('sha256').update(msg.token, 'utf8').digest();
      let room = mediaRooms.get(msg.roomId);
      if (!room) {
        if (mediaRooms.size >= MEDIA_RELAY_MAX_ROOMS) {
          ws.close(4029, 'Relay busy');
          return;
        }
        room = {
          id: msg.roomId,
          tokenHash,
          sender: null,
          receiver: null,
          bytesRelayed: 0,
          closed: false,
          timer: setTimeout(() => closeMediaRoom(msg.roomId!, 'timeout'), MEDIA_RELAY_TTL_MS),
        };
        mediaRooms.set(msg.roomId, room);
      } else if (
        room.tokenHash.length !== tokenHash.length ||
        !crypto.timingSafeEqual(room.tokenHash, tokenHash)
      ) {
        ws.close(4003, 'Unauthorized');
        return;
      }
      if (room[msg.role]) {
        ws.close(4009, 'Role taken');
        return;
      }
      clearTimeout(authTimer);
      joinedRoomId = msg.roomId;
      joinedRole = msg.role;
      room[msg.role] = ws;

      if (room.sender && room.receiver && room.sender.readyState === WebSocket.OPEN && room.receiver.readyState === WebSocket.OPEN) {
        room.sender.send(JSON.stringify({ type: 'ready' }));
        room.receiver.send(JSON.stringify({ type: 'ready' }));
      }
      return;
    }

    const room = mediaRooms.get(joinedRoomId);
    if (!room || room.closed) {
      ws.close(1000, 'Room closed');
      return;
    }
    const peer = joinedRole === 'sender' ? room.receiver : room.sender;
    const size = Buffer.isBuffer(data) ? data.byteLength : Array.isArray(data) ? data.reduce((n, b) => n + b.byteLength, 0) : (data as ArrayBuffer).byteLength;
    if (size > 0) {
      room.bytesRelayed += size;
      if (room.bytesRelayed > MEDIA_RELAY_MAX_BYTES) {
        closeMediaRoom(joinedRoomId, 'limit');
        return;
      }
    }
    if (peer && peer.readyState === WebSocket.OPEN) {
      peer.send(data, { binary: isBinary });
    }
    if (!isBinary) {
      try {
        const ctrl = JSON.parse(data.toString('utf8')) as { type?: string };
        if (ctrl.type === 'done') {
          setTimeout(() => closeMediaRoom(joinedRoomId!, 'done'), 500);
        }
      } catch {
        // ignore non-JSON text frames
      }
    }
  });

  ws.on('close', () => {
    clearTimeout(authTimer);
    if (joinedRoomId) {
      const room = mediaRooms.get(joinedRoomId);
      if (room && !room.closed) {
        if (joinedRole && room[joinedRole] === ws) room[joinedRole] = null;
        if (!room.sender && !room.receiver) {
          closeMediaRoom(joinedRoomId, 'empty');
        } else {
          const other = joinedRole === 'sender' ? room.receiver : room.sender;
          if (other && other.readyState === WebSocket.OPEN) {
            other.send(JSON.stringify({ type: 'peer_closed' }));
          }
          setTimeout(() => closeMediaRoom(joinedRoomId!, 'peer_left'), 1000);
        }
      }
    }
  });
});

server.on('upgrade', (req, socket, head) => {
  try {
    const pathname = new URL(req.url || '/', 'http://localhost').pathname;
    if (pathname === '/ws') {
      wss.handleUpgrade(req, socket, head, (ws) => {
        wss.emit('connection', ws, req);
      });
    } else if (pathname === '/media-ws') {
      mediaWss.handleUpgrade(req, socket, head, (ws) => {
        mediaWss.emit('connection', ws, req);
      });
    } else {
      socket.destroy();
    }
  } catch {
    socket.destroy();
  }
});

wss.on('connection', (ws) => {
  let authedUser: string | null = null;
  const authTimeout = setTimeout(() => {
    if (!authedUser) {
      sendWs(ws, { type: 'auth:error', error: 'Authentication timeout.' });
      ws.close(4001, 'Auth timeout');
    }
  }, 10000);

  ws.on('message', (raw) => {
    let event: WsClientEvent;
    try {
      event = JSON.parse(raw.toString('utf8')) as WsClientEvent;
    } catch {
      sendWs(ws, { type: 'error', error: 'Malformed WebSocket message.' });
      return;
    }

    if (event.type === 'auth') {
      const sess = authenticateBearer(event.token);
      if (!sess || !store.users[sess.username]) {
        sendWs(ws, { type: 'auth:error', error: 'Invalid session token.' });
        ws.close(4003, 'Unauthorized');
        return;
      }
      clearTimeout(authTimeout);
      authedUser = sess.username;
      const wasOnline = isUserOnline(authedUser);
      let set = userSockets.get(authedUser);
      if (!set) {
        set = new Set();
        userSockets.set(authedUser, set);
      }
      set.add(ws);
      const onlineUsers: string[] = [];
      for (const u of userSockets.keys()) {
        if (isUserOnline(u)) onlineUsers.push(u);
      }
      sendWs(ws, { type: 'auth:ok', username: authedUser, onlineUsers });
      if (!wasOnline) broadcastPresence(authedUser, true);
      return;
    }

    if (!authedUser) {
      sendWs(ws, { type: 'auth:error', error: 'Authenticate before sending events.' });
      return;
    }

    if (event.type === 'message:send') {
      const result = storeAndBroadcastEncryptedMessage({
        senderUsername: authedUser,
        conversationId: event.conversationId,
        clientMsgId: event.clientMsgId,
        ciphertext: event.ciphertext,
        iv: event.iv,
        algorithm: event.algorithm,
      });
      if (!result.ok) {
        sendWs(ws, { type: 'error', error: result.error, clientMsgId: event.clientMsgId });
        return;
      }
      sendWs(ws, { type: 'message:ack', clientMsgId: event.clientMsgId, message: result.message });
      return;
    }

    if (event.type === 'conversation:read') {
      const conv = store.conversations[event.conversationId];
      if (conv && conv.participants.includes(authedUser)) {
        conv.lastReadBy = conv.lastReadBy || {};
        conv.lastReadBy[authedUser] = new Date().toISOString();
        persistStore();
      }
    }
  });

  ws.on('close', () => {
    clearTimeout(authTimeout);
    if (!authedUser) return;
    const set = userSockets.get(authedUser);
    if (set) {
      set.delete(ws);
      if (set.size === 0) {
        userSockets.delete(authedUser);
        broadcastPresence(authedUser, false);
      }
    }
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`secfactor-chat server serving root index.html on http://localhost:${PORT}`);
});
