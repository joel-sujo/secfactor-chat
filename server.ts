import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { ed25519 } from '@noble/curves/ed25519.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils.js';
import express, { type NextFunction, type Request, type Response } from 'express';
import { WebSocket, WebSocketServer } from 'ws';
import {
  ENCRYPTION_ALGORITHM,
  HEX_32BYTE_REGEX,
  HEX_64BYTE_REGEX,
  MAX_CIPHERTEXT_B64_CHARS,
  USERNAME_REGEX,
} from './src/shared/constants.ts';
import {
  buildAuthChallengeMessage,
  buildConversationId,
  buildRegistrationMessage,
  normalizeUsername,
} from './src/shared/protocol.ts';
import type {
  ConversationSummary,
  EncryptedMessagePayload,
  PublicUser,
  WsClientEvent,
  WsServerEvent,
} from './src/shared/types.ts';

interface StoredUser {
  username: string;
  authPublicKey: string;
  encPublicKey: string;
  keyFingerprint: string;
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

const PORT = Number(process.env.PORT) || 3000;
const CHALLENGE_TTL_MS = 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
const DATA_DIR = path.resolve(process.cwd(), '.data');
const STORE_PATH = path.resolve(DATA_DIR, 'store.json');
const BASE64_REGEX = /^[A-Za-z0-9+/]+={0,2}$/;
const CLIENT_MSG_ID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;

const store: DataStore = loadStore();
const challenges = new Map<string, ChallengeRecord>();
const sessions = new Map<string, SessionRecord>();
const userSockets = new Map<string, Set<WebSocket>>();
const rateBuckets = new Map<string, { count: number; resetAtMs: number }>();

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

function buildConversationSummary(
  conv: StoredConversation,
  viewerUsername: string,
): ConversationSummary | null {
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
  const ip = (req.headers['x-forwarded-for'] as string | undefined)?.split(',')[0]?.trim() || req.ip || 'local';
  const key = `${scope}:${ip}`;
  const now = Date.now();
  const existing = rateBuckets.get(key);
  if (!existing || existing.resetAtMs <= now) {
    rateBuckets.set(key, { count: 1, resetAtMs: now + windowMs });
    return true;
  }
  if (existing.count >= maxRequests) {
    return false;
  }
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
  if (!conv) {
    return { ok: false, status: 404, error: 'Conversation not found.' };
  }
  if (!conv.participants.includes(params.senderUsername)) {
    return { ok: false, status: 403, error: 'Not a participant in this conversation.' };
  }
  if (
    typeof params.clientMsgId !== 'string' ||
    !CLIENT_MSG_ID_REGEX.test(params.clientMsgId)
  ) {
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
  // Idempotent guard: deduplicate retries by clientMsgId + senderUsername.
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
  if (list.length > 5000) {
    list.splice(0, list.length - 5000);
  }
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

async function startServer(): Promise<void> {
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
    const authPublicKey =
      typeof body.authPublicKey === 'string' ? body.authPublicKey.trim().toLowerCase() : '';
    const encPublicKey =
      typeof body.encPublicKey === 'string' ? body.encPublicKey.trim().toLowerCase() : '';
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
      !HEX_32BYTE_REGEX.test(authPublicKey) ||
      !HEX_32BYTE_REGEX.test(encPublicKey) ||
      !HEX_32BYTE_REGEX.test(keyFingerprint) ||
      !HEX_64BYTE_REGEX.test(proofSignature)
    ) {
      res.status(400).json({ error: 'Invalid public key payload.' });
      return;
    }

    // Verify fingerprint matches concatenation of both public keys.
    const expectedFingerprint = bytesToHex(
      sha256(concatBytes(hexToBytes(authPublicKey), hexToBytes(encPublicKey))),
    );
    if (expectedFingerprint !== keyFingerprint) {
      res.status(400).json({ error: 'Public key fingerprint mismatch.' });
      return;
    }

    // Verify client owns the corresponding Ed25519 private key without ever receiving it.
    const regMessage = buildRegistrationMessage(
      username,
      authPublicKey,
      encPublicKey,
      keyFingerprint,
    );
    let validProof = false;
    try {
      validProof = ed25519.verify(
        hexToBytes(proofSignature),
        utf8ToBytes(regMessage),
        hexToBytes(authPublicKey),
      );
    } catch {
      validProof = false;
    }
    if (!validProof) {
      res.status(400).json({ error: 'Cryptographic key proof verification failed.' });
      return;
    }

    const user: StoredUser = {
      username,
      authPublicKey,
      encPublicKey,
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
    // Always consume challenge immediately to prevent replay attempts.
    if (challenge) {
      challenges.delete(challengeId);
    }

    if (
      !challenge ||
      challenge.username !== username ||
      challenge.expiresAtMs <= Date.now() ||
      !HEX_64BYTE_REGEX.test(signature)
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
    let verified = false;
    try {
      verified = ed25519.verify(
        hexToBytes(signature),
        utf8ToBytes(message),
        hexToBytes(user.authPublicKey),
      );
    } catch {
      verified = false;
    }

    if (!verified) {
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
    if (req.authTokenHash) {
      sessions.delete(req.authTokenHash);
    }
    res.json({ ok: true });
  });

  app.get('/api/users/search', requireAuth, (req: AuthenticatedRequest, res) => {
    const me = req.authUsername!;
    const rawQuery = typeof req.query.q === 'string' ? req.query.q : '';
    const q = normalizeUsername(rawQuery);
    const matches = Object.values(store.users)
      .filter((u) => u.username !== me && (q.length === 0 || u.username.includes(q)))
      .sort((a, b) => {
        const aExact = a.username === q ? -1 : a.username.startsWith(q) ? 0 : 1;
        const bExact = b.username === q ? -1 : b.username.startsWith(q) ? 0 : 1;
        if (aExact !== bExact) return aExact - bExact;
        return a.username.localeCompare(b.username);
      })
      .slice(0, 20)
      .map(toPublicUser);

    res.json({ users: matches });
  });

  app.get('/api/conversations', requireAuth, (req: AuthenticatedRequest, res) => {
    const me = req.authUsername!;
    const summaries: ConversationSummary[] = [];
    for (const conv of Object.values(store.conversations)) {
      if (!conv.participants.includes(me)) continue;
      const summary = buildConversationSummary(conv, me);
      if (summary) summaries.push(summary);
    }
    summaries.sort((a, b) => {
      const aTime = a.lastMessageAt ?? a.createdAt;
      const bTime = b.lastMessageAt ?? b.createdAt;
      return bTime.localeCompare(aTime);
    });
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
    const summary = buildConversationSummary(conv, me);
    res.status(200).json({ conversation: summary });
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

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws' });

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
        if (!wasOnline) {
          broadcastPresence(authedUser, true);
        }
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
          sendWs(ws, {
            type: 'error',
            error: result.error,
            clientMsgId: event.clientMsgId,
          });
          return;
        }
        sendWs(ws, {
          type: 'message:ack',
          clientMsgId: event.clientMsgId,
          message: result.message,
        });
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

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`Keylock server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Fatal server error:', err);
  process.exit(1);
});
