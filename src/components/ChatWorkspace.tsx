import {
  AlertTriangle,
  ArrowLeft,
  Code2,
  Loader2,
  Lock,
  LogOut,
  Search,
  Send,
  ShieldCheck,
  SquarePen,
} from 'lucide-react';
import { type FormEvent, type KeyboardEvent, useCallback, useEffect, useRef, useState } from 'react';
import {
  createOrOpenConversation,
  fetchConversationMessages,
  fetchConversations,
  sendEncryptedMessageRest,
} from '../lib/api';
import {
  type DerivedKeyBundle,
  createClientMsgId,
  decryptMessageFromPeer,
  encryptMessageForPeer,
} from '../lib/crypto';
import { MAX_MESSAGE_PLAINTEXT_CHARS } from '../shared/constants';
import { formatFingerprintShort } from '../shared/protocol';
import type {
  ConversationSummary,
  DecryptedMessage,
  EncryptedMessagePayload,
  PublicUser,
  WsClientEvent,
  WsServerEvent,
} from '../shared/types';
import { Avatar } from './Avatar';
import { NewChatModal } from './NewChatModal';
import { SecurityDrawer } from './SecurityDrawer';

interface ChatWorkspaceProps {
  sessionToken: string;
  user: PublicUser;
  keyBundle: DerivedKeyBundle;
  onSignOut: () => void;
}

function formatMessageTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function formatSidebarTime(iso: string | null): string {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) {
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  }
  return date.toLocaleDateString([], { month: 'short', day: 'numeric' });
}

function formatDateHeading(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  const now = new Date();
  const sameDay =
    date.getFullYear() === now.getFullYear() &&
    date.getMonth() === now.getMonth() &&
    date.getDate() === now.getDate();
  if (sameDay) return 'Today';
  const yesterday = new Date(now);
  yesterday.setDate(now.getDate() - 1);
  const isYesterday =
    date.getFullYear() === yesterday.getFullYear() &&
    date.getMonth() === yesterday.getMonth() &&
    date.getDate() === yesterday.getDate();
  if (isYesterday) return 'Yesterday';
  return date.toLocaleDateString([], { weekday: 'short', month: 'short', day: 'numeric' });
}

export function ChatWorkspace({ sessionToken, user, keyBundle, onSignOut }: ChatWorkspaceProps) {
  const [conversations, setConversations] = useState<ConversationSummary[]>([]);
  const [previews, setPreviews] = useState<Record<string, string>>({});
  const [loadingConversations, setLoadingConversations] = useState(true);
  const [activeConversationId, setActiveConversationId] = useState<string | null>(null);
  const [messages, setMessages] = useState<DecryptedMessage[]>([]);
  const [loadingMessages, setLoadingMessages] = useState(false);
  const [chatFilter, setChatFilter] = useState('');
  const [draft, setDraft] = useState('');
  const [sending, setSending] = useState(false);
  const [sendError, setSendError] = useState('');
  const [newChatOpen, setNewChatOpen] = useState(false);
  const [inspectCiphertext, setInspectCiphertext] = useState(false);
  const [securityOpen, setSecurityOpen] = useState(false);
  const [onlineUsers, setOnlineUsers] = useState<Set<string>>(() => new Set());

  const wsRef = useRef<WebSocket | null>(null);
  const activeConvRef = useRef<string | null>(null);
  const conversationsRef = useRef<ConversationSummary[]>([]);
  const messagesEndRef = useRef<HTMLDivElement | null>(null);
  const composerRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    activeConvRef.current = activeConversationId;
  }, [activeConversationId]);

  useEffect(() => {
    conversationsRef.current = conversations;
  }, [conversations]);

  const activeConversation =
    conversations.find((c) => c.id === activeConversationId) ?? null;

  const decryptOne = useCallback(
    async (msg: EncryptedMessagePayload, peer: PublicUser): Promise<DecryptedMessage> => {
      try {
        const plaintext = await decryptMessageFromPeer({
          ciphertext: msg.ciphertext,
          iv: msg.iv,
          myEncPrivateKey: keyBundle.encPrivateKey,
          peerEncPublicKey: peer.encPublicKey,
          conversationId: msg.conversationId,
          senderUsername: msg.senderUsername,
          recipientUsername: msg.recipientUsername,
          clientMsgId: msg.clientMsgId,
        });
        return { ...msg, plaintext };
      } catch {
        return {
          ...msg,
          plaintext: '',
          decryptionError: 'Unable to verify or decrypt this message with your current key.',
        };
      }
    },
    [keyBundle.encPrivateKey],
  );

  const decryptPreviews = useCallback(
    async (list: ConversationSummary[]) => {
      const next: Record<string, string> = {};
      await Promise.all(
        list.map(async (conv) => {
          if (!conv.lastMessage) return;
          const dec = await decryptOne(conv.lastMessage, conv.peer);
          next[conv.id] = dec.decryptionError ? 'Could not decrypt message' : dec.plaintext;
        }),
      );
      setPreviews((prev) => ({ ...prev, ...next }));
    },
    [decryptOne],
  );

  const loadConversations = useCallback(async () => {
    try {
      const res = await fetchConversations(sessionToken);
      setConversations(res.conversations);
      setOnlineUsers((prev) => {
        const next = new Set(prev);
        for (const c of res.conversations) {
          if (c.peer.online) next.add(c.peer.username);
        }
        return next;
      });
      void decryptPreviews(res.conversations);
    } catch {
      // Quietly keep current state; user can retry via refresh/action.
    } finally {
      setLoadingConversations(false);
    }
  }, [sessionToken, decryptPreviews]);

  useEffect(() => {
    void loadConversations();
  }, [loadConversations]);

  // Load and decrypt messages whenever the active conversation changes.
  useEffect(() => {
    if (!activeConversationId) {
      setMessages([]);
      return;
    }
    const conv = conversationsRef.current.find((c) => c.id === activeConversationId);
    if (!conv) return;

    let cancelled = false;
    setLoadingMessages(true);
    setSendError('');
    fetchConversationMessages(activeConversationId, sessionToken)
      .then(async (res) => {
        const decrypted = await Promise.all(res.messages.map((m) => decryptOne(m, conv.peer)));
        if (cancelled) return;
        setMessages(decrypted);
        setConversations((prev) =>
          prev.map((c) => (c.id === activeConversationId ? { ...c, unreadCount: 0 } : c)),
        );
      })
      .catch((err) => {
        if (!cancelled) {
          setSendError(err instanceof Error ? err.message : 'Failed to load messages.');
        }
      })
      .finally(() => {
        if (!cancelled) setLoadingMessages(false);
      });

    return () => {
      cancelled = true;
    };
  }, [activeConversationId, sessionToken, decryptOne]);

  // Scroll to bottom when messages update.
  useEffect(() => {
    messagesEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [messages.length, activeConversationId]);

  const sendWsEvent = useCallback((event: WsClientEvent): boolean => {
    const ws = wsRef.current;
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify(event));
      return true;
    }
    return false;
  }, []);

  const handleIncomingEncryptedMessage = useCallback(
    async (encrypted: EncryptedMessagePayload) => {
      let conv = conversationsRef.current.find((c) => c.id === encrypted.conversationId);
      if (!conv) {
        await loadConversations();
        conv = conversationsRef.current.find((c) => c.id === encrypted.conversationId);
        if (!conv) return;
      }

      const decrypted = await decryptOne(encrypted, conv.peer);
      const previewText = decrypted.decryptionError
        ? 'Could not decrypt message'
        : decrypted.plaintext;

      setPreviews((prev) => ({ ...prev, [encrypted.conversationId]: previewText }));

      const isActive = activeConvRef.current === encrypted.conversationId;
      if (isActive) {
        setMessages((prev) => {
          if (
            prev.some(
              (m) =>
                m.id === decrypted.id ||
                (m.clientMsgId === decrypted.clientMsgId &&
                  m.senderUsername === decrypted.senderUsername),
            )
          ) {
            return prev;
          }
          return [...prev, decrypted];
        });
        if (encrypted.senderUsername !== user.username) {
          sendWsEvent({ type: 'conversation:read', conversationId: encrypted.conversationId });
        }
      }

      setConversations((prev) => {
        const updated = prev.map((c) => {
          if (c.id !== encrypted.conversationId) return c;
          const unreadCount =
            isActive || encrypted.senderUsername === user.username ? 0 : c.unreadCount + 1;
          return {
            ...c,
            lastMessageAt: encrypted.createdAt,
            lastMessage: encrypted,
            unreadCount,
          };
        });
        return updated.sort((a, b) => {
          const at = a.lastMessageAt ?? a.createdAt;
          const bt = b.lastMessageAt ?? b.createdAt;
          return bt.localeCompare(at);
        });
      });
    },
    [decryptOne, loadConversations, sendWsEvent, user.username],
  );

  // Real-time WebSocket connection with first-frame auth and automatic reconnection.
  useEffect(() => {
    let closedByEffect = false;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    let attempt = 0;

    function connect() {
      if (closedByEffect) return;
      const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const ws = new WebSocket(`${protocol}//${window.location.host}/ws`);
      wsRef.current = ws;

      ws.addEventListener('open', () => {
        attempt = 0;
        ws.send(JSON.stringify({ type: 'auth', token: sessionToken }));
      });

      ws.addEventListener('message', (evt) => {
        let data: WsServerEvent;
        try {
          data = JSON.parse(String(evt.data)) as WsServerEvent;
        } catch {
          return;
        }
        if (data.type === 'auth:ok') {
          setOnlineUsers(new Set(data.onlineUsers));
          void loadConversations();
        } else if (data.type === 'presence:update') {
          setOnlineUsers((prev) => {
            const next = new Set(prev);
            if (data.online) next.add(data.username);
            else next.delete(data.username);
            return next;
          });
        } else if (data.type === 'message:new' || data.type === 'message:ack') {
          void handleIncomingEncryptedMessage(data.message);
        } else if (data.type === 'error') {
          setSendError(data.error);
        }
      });

      ws.addEventListener('close', () => {
        if (wsRef.current === ws) wsRef.current = null;
        if (closedByEffect) return;
        const delay = Math.min(1000 * 2 ** attempt, 12000);
        attempt++;
        reconnectTimer = setTimeout(connect, delay);
      });
    }

    connect();

    return () => {
      closedByEffect = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [sessionToken, loadConversations, handleIncomingEncryptedMessage]);

  async function handleSelectNewChatPeer(peer: PublicUser) {
    setNewChatOpen(false);
    try {
      const res = await createOrOpenConversation(peer.username, sessionToken);
      const conv = res.conversation;
      setConversations((prev) => {
        if (prev.some((c) => c.id === conv.id)) return prev;
        return [conv, ...prev];
      });
      if (conv.lastMessage) {
        const dec = await decryptOne(conv.lastMessage, conv.peer);
        setPreviews((prev) => ({
          ...prev,
          [conv.id]: dec.decryptionError ? 'Could not decrypt message' : dec.plaintext,
        }));
      }
      setActiveConversationId(conv.id);
      setSecurityOpen(false);
      setTimeout(() => composerRef.current?.focus(), 60);
    } catch (err) {
      setSendError(err instanceof Error ? err.message : 'Could not open conversation.');
    }
  }

  async function submitMessage() {
    if (!activeConversation || sending) return;
    const trimmed = draft.trim();
    if (!trimmed) return;
    if (trimmed.length > MAX_MESSAGE_PLAINTEXT_CHARS) {
      setSendError(
        `Messages are limited to ${MAX_MESSAGE_PLAINTEXT_CHARS.toLocaleString()} characters.`,
      );
      return;
    }

    setSending(true);
    setSendError('');
    try {
      const clientMsgId = createClientMsgId();
      const encrypted = await encryptMessageForPeer({
        plaintext: trimmed,
        myEncPrivateKey: keyBundle.encPrivateKey,
        peerEncPublicKey: activeConversation.peer.encPublicKey,
        conversationId: activeConversation.id,
        senderUsername: user.username,
        recipientUsername: activeConversation.peer.username,
        clientMsgId,
      });

      const sentViaWs = sendWsEvent({
        type: 'message:send',
        conversationId: activeConversation.id,
        clientMsgId,
        ciphertext: encrypted.ciphertext,
        iv: encrypted.iv,
        algorithm: encrypted.algorithm,
      });

      if (!sentViaWs) {
        const res = await sendEncryptedMessageRest(
          {
            conversationId: activeConversation.id,
            clientMsgId,
            ciphertext: encrypted.ciphertext,
            iv: encrypted.iv,
            algorithm: encrypted.algorithm,
          },
          sessionToken,
        );
        await handleIncomingEncryptedMessage(res.message);
      }

      setDraft('');
      composerRef.current?.focus();
    } catch (err) {
      setSendError(err instanceof Error ? err.message : 'Failed to encrypt and send message.');
    } finally {
      setSending(false);
    }
  }

  function handleFormSubmit(e: FormEvent) {
    e.preventDefault();
    void submitMessage();
  }

  function handleComposerKeyDown(e: KeyboardEvent<HTMLTextAreaElement>) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      void submitMessage();
    }
  }

  const filteredConversations = conversations.filter((conv) =>
    conv.peer.username.includes(chatFilter.trim().toLowerCase()),
  );

  const peerIsOnline = activeConversation
    ? onlineUsers.has(activeConversation.peer.username)
    : false;

  return (
    <div className="flex h-dvh w-full overflow-hidden bg-[#F7F8F8] text-[#111618]">
      {/* Left Conversation Sidebar */}
      <aside
        className={`flex h-full w-full flex-col border-r border-[#E2E6E8] bg-white md:w-[300px] md:shrink-0 lg:w-[320px] ${
          activeConversation ? 'hidden md:flex' : 'flex'
        }`}
      >
        {/* Sidebar Header */}
        <header className="flex h-16 items-center justify-between border-b border-[#E2E6E8] px-4">
          <div className="flex items-center gap-2">
            <div className="flex h-7 w-7 items-center justify-center rounded-md bg-[#0F5C4D] text-white">
              <Lock className="h-3.5 w-3.5" aria-hidden="true" />
            </div>
            <span className="text-base font-semibold tracking-tight whitespace-nowrap">Keylock</span>
          </div>

          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setNewChatOpen(true)}
              aria-label="New chat"
              title="New chat"
              className="flex h-9 w-9 items-center justify-center rounded-lg text-[#111618] transition-colors hover:bg-[#ECF4F2] hover:text-[#0F5C4D]"
            >
              <SquarePen className="h-[18px] w-[18px]" aria-hidden="true" />
            </button>
          </div>
        </header>

        {/* Search existing chats */}
        <div className="border-b border-[#EEF1F2] p-3">
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-[#6B777C]"
              aria-hidden="true"
            />
            <input
              type="text"
              value={chatFilter}
              onChange={(e) => setChatFilter(e.target.value)}
              placeholder="Filter conversations..."
              className="w-full rounded-lg bg-[#F1F3F4] py-2 pr-3 pl-9 text-sm text-[#111618] placeholder-[#6B777C] transition-colors focus:bg-white focus:outline-none focus:ring-1 focus:ring-[#0F5C4D]"
            />
          </div>
        </div>

        {/* Conversation List */}
        <div className="flex-1 overflow-y-auto px-2 py-2">
          {loadingConversations ? (
            <div className="space-y-1.5 px-1 py-2">
              {[0, 1, 2].map((idx) => (
                <div key={idx} className="flex items-center gap-3 rounded-lg p-2.5">
                  <div className="h-10 w-10 animate-pulse rounded-full bg-[#EAEEEF]" />
                  <div className="flex-1 space-y-2">
                    <div className="h-3.5 w-24 animate-pulse rounded bg-[#EAEEEF]" />
                    <div className="h-3 w-40 animate-pulse rounded bg-[#F1F3F4]" />
                  </div>
                </div>
              ))}
            </div>
          ) : filteredConversations.length === 0 ? (
            <div className="flex flex-col items-center justify-center px-5 py-12 text-center">
              <p className="text-sm font-medium text-[#111618]">
                {chatFilter.trim() ? 'No matching chats' : 'No conversations yet'}
              </p>
              <p className="mt-1 text-xs leading-relaxed text-[#6B777C]">
                {chatFilter.trim()
                  ? 'Try a different username.'
                  : 'Click the new chat icon above to search someone by username.'}
              </p>
              {!chatFilter.trim() && (
                <button
                  type="button"
                  onClick={() => setNewChatOpen(true)}
                  className="mt-4 inline-flex items-center gap-1.5 rounded-lg bg-[#0F5C4D] px-3.5 py-2 text-xs font-medium text-white whitespace-nowrap transition-colors hover:bg-[#0B473B]"
                >
                  <SquarePen className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>New chat</span>
                </button>
              )}
            </div>
          ) : (
            <ul className="space-y-0.5">
              {filteredConversations.map((conv) => {
                const selected = conv.id === activeConversationId;
                const isOnline = onlineUsers.has(conv.peer.username);
                const preview = previews[conv.id];
                return (
                  <li key={conv.id}>
                    <button
                      type="button"
                      onClick={() => {
                        setActiveConversationId(conv.id);
                        setSecurityOpen(false);
                      }}
                      className={`flex w-full items-center gap-3 rounded-lg px-2.5 py-2.5 text-left transition-colors ${
                        selected ? 'bg-[#ECF4F2]' : 'hover:bg-[#F3F5F6]'
                      }`}
                    >
                      <Avatar username={conv.peer.username} size="md" online={isOnline} />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="truncate text-sm font-semibold text-[#111618]">
                            @{conv.peer.username}
                          </span>
                          <span className="shrink-0 text-[11px] text-[#6B777C] tabular-nums">
                            {formatSidebarTime(conv.lastMessageAt)}
                          </span>
                        </div>
                        <div className="mt-0.5 flex items-center justify-between gap-2">
                          <p className="truncate text-xs text-[#525E63]">
                            {preview
                              ? preview
                              : conv.lastMessage
                                ? 'Encrypted message'
                                : 'No messages yet'}
                          </p>
                          {conv.unreadCount > 0 && (
                            <span className="flex h-5 min-w-[20px] shrink-0 items-center justify-center rounded-full bg-[#0F5C4D] px-1.5 text-[11px] font-semibold text-white tabular-nums">
                              {conv.unreadCount}
                            </span>
                          )}
                        </div>
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* Account Footer */}
        <div className="flex items-center justify-between gap-2 border-t border-[#E2E6E8] px-3.5 py-3">
          <div className="flex min-w-0 items-center gap-2.5">
            <Avatar username={user.username} size="sm" />
            <div className="min-w-0">
              <p className="truncate text-xs font-semibold text-[#111618]">@{user.username}</p>
              <p className="truncate font-mono text-[10px] text-[#6B777C] tabular-nums">
                {formatFingerprintShort(user.keyFingerprint)}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onSignOut}
            aria-label="Sign out"
            title="Sign out"
            className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-[#525E63] transition-colors hover:bg-[#FDF2F2] hover:text-[#B91C1C]"
          >
            <LogOut className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      </aside>

      {/* Main Conversation Viewport */}
      <main
        className={`flex h-full min-w-0 flex-1 flex-col bg-[#F7F8F8] ${
          activeConversation ? 'flex' : 'hidden md:flex'
        }`}
      >
        {!activeConversation ? (
          <div className="flex h-full flex-col items-center justify-center px-8 text-center">
            <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-[#ECF4F2] text-[#0F5C4D]">
              <Lock className="h-5 w-5" aria-hidden="true" />
            </div>
            <h1 className="mt-5 text-xl font-semibold tracking-tight text-[#111618]">
              End-to-end encrypted messaging
            </h1>
            <p className="mt-2 max-w-sm text-sm leading-relaxed text-[#525E63]">
              Start a conversation by searching for another user&apos;s unique username. All
              messages are encrypted and decrypted strictly on your device.
            </p>
            <button
              type="button"
              onClick={() => setNewChatOpen(true)}
              className="mt-6 inline-flex items-center gap-2 rounded-lg bg-[#0F5C4D] px-4 py-2.5 text-sm font-medium text-white whitespace-nowrap transition-colors hover:bg-[#0B473B]"
            >
              <SquarePen className="h-4 w-4" aria-hidden="true" />
              <span>Start a new chat</span>
            </button>
          </div>
        ) : (
          <div className="flex h-full min-w-0 flex-1">
            <div className="flex h-full min-w-0 flex-1 flex-col">
              {/* Chat Header */}
              <header className="flex h-16 shrink-0 items-center justify-between gap-3 border-b border-[#E2E6E8] bg-white px-4 sm:px-6">
                <div className="flex min-w-0 items-center gap-3">
                  <button
                    type="button"
                    onClick={() => {
                      setActiveConversationId(null);
                      setSecurityOpen(false);
                    }}
                    aria-label="Back to conversations"
                    className="flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-[#525E63] hover:bg-[#F1F3F4] md:hidden"
                  >
                    <ArrowLeft className="h-4 w-4" aria-hidden="true" />
                  </button>
                  <Avatar
                    username={activeConversation.peer.username}
                    size="md"
                    online={peerIsOnline}
                  />
                  <div className="min-w-0">
                    <p className="truncate text-sm font-semibold text-[#111618]">
                      @{activeConversation.peer.username}
                    </p>
                    <p className="truncate text-xs text-[#525E63]">
                      {peerIsOnline ? 'Online' : 'Offline'} · End-to-end encrypted
                    </p>
                  </div>
                </div>

                <div className="flex shrink-0 items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => setInspectCiphertext((prev) => !prev)}
                    aria-pressed={inspectCiphertext}
                    className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium whitespace-nowrap transition-colors ${
                      inspectCiphertext
                        ? 'bg-[#ECF4F2] text-[#0A4035]'
                        : 'text-[#525E63] hover:bg-[#F1F3F4] hover:text-[#111618]'
                    }`}
                  >
                    <Code2 className="h-4 w-4" aria-hidden="true" />
                    <span className="hidden sm:inline">
                      {inspectCiphertext ? 'Hide ciphertext' : 'Inspect ciphertext'}
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setSecurityOpen((prev) => !prev)}
                    aria-label="Encryption details"
                    title="Encryption details"
                    className={`flex h-9 w-9 items-center justify-center rounded-lg transition-colors ${
                      securityOpen
                        ? 'bg-[#ECF4F2] text-[#0A4035]'
                        : 'text-[#525E63] hover:bg-[#F1F3F4] hover:text-[#111618]'
                    }`}
                  >
                    <ShieldCheck className="h-[18px] w-[18px]" aria-hidden="true" />
                  </button>
                </div>
              </header>

              {/* Messages Stream */}
              <div className="flex-1 overflow-y-auto px-4 py-6 sm:px-6">
                {loadingMessages ? (
                  <div className="flex h-full items-center justify-center">
                    <Loader2 className="h-5 w-5 animate-spin text-[#525E63]" />
                  </div>
                ) : messages.length === 0 ? (
                  <div className="mx-auto flex max-w-md flex-col items-center justify-center py-16 text-center">
                    <div className="flex h-10 w-10 items-center justify-center rounded-full bg-[#ECF4F2] text-[#0F5C4D]">
                      <Lock className="h-4 w-4" aria-hidden="true" />
                    </div>
                    <p className="mt-4 text-sm font-medium text-[#111618]">
                      Encrypted channel with @{activeConversation.peer.username}
                    </p>
                    <p className="mt-1.5 text-xs leading-relaxed text-[#525E63]">
                      Messages sent here are encrypted locally with X25519 key agreement and
                      AES-256-GCM. The server only relays unreadable ciphertext.
                    </p>
                  </div>
                ) : (
                  <div className="mx-auto flex max-w-3xl flex-col gap-3">
                    {messages.map((msg, idx) => {
                      const isMine = msg.senderUsername === user.username;
                      const prevMsg = idx > 0 ? messages[idx - 1] : null;
                      const showDate =
                        !prevMsg ||
                        formatDateHeading(prevMsg.createdAt) !== formatDateHeading(msg.createdAt);

                      return (
                        <div key={msg.id}>
                          {showDate && (
                            <div className="my-4 text-center text-[11px] font-medium text-[#6B777C]">
                              {formatDateHeading(msg.createdAt)}
                            </div>
                          )}
                          <div className={`flex ${isMine ? 'justify-end' : 'justify-start'}`}>
                            <div
                              className={`max-w-[82%] rounded-2xl px-4 py-2.5 sm:max-w-[68%] ${
                                msg.decryptionError
                                  ? 'border border-[#F3CACA] bg-[#FDF2F2] text-[#991B1B]'
                                  : isMine
                                    ? 'rounded-br-md bg-[#0F5C4D] text-white'
                                    : 'rounded-bl-md border border-[#E2E6E8] bg-white text-[#111618]'
                              }`}
                            >
                              {msg.decryptionError ? (
                                <div className="flex items-start gap-2 text-xs">
                                  <AlertTriangle
                                    className="mt-0.5 h-3.5 w-3.5 shrink-0"
                                    aria-hidden="true"
                                  />
                                  <span>{msg.decryptionError}</span>
                                </div>
                              ) : (
                                <p className="whitespace-pre-wrap break-words text-[14px] leading-relaxed">
                                  {msg.plaintext}
                                </p>
                              )}

                              {inspectCiphertext && (
                                <div
                                  className={`mt-2.5 rounded-lg p-2.5 font-mono text-[10px] leading-relaxed ${
                                    isMine
                                      ? 'bg-[#0A4035]/70 text-[#CDE7DF]'
                                      : 'bg-[#F4F6F7] text-[#3E494D]'
                                  }`}
                                >
                                  <p className="font-semibold">
                                    Server ciphertext ({msg.algorithm})
                                  </p>
                                  <p className="mt-1 break-all">{msg.ciphertext}</p>
                                  <p className="mt-1 opacity-80">IV: {msg.iv}</p>
                                </div>
                              )}

                              <div
                                className={`mt-1 flex items-center justify-end gap-1.5 text-[10px] tabular-nums ${
                                  msg.decryptionError
                                    ? 'text-[#991B1B]/80'
                                    : isMine
                                      ? 'text-white/75'
                                      : 'text-[#6B777C]'
                                }`}
                              >
                                <span>{formatMessageTime(msg.createdAt)}</span>
                              </div>
                            </div>
                          </div>
                        </div>
                      );
                    })}
                    <div ref={messagesEndRef} />
                  </div>
                )}
              </div>

              {/* Message Composer */}
              <div className="shrink-0 border-t border-[#E2E6E8] bg-white px-4 py-3 sm:px-6">
                {sendError && (
                  <p role="alert" className="mx-auto mb-2 max-w-3xl text-xs text-[#B91C1C]">
                    {sendError}
                  </p>
                )}
                <form
                  onSubmit={handleFormSubmit}
                  className="mx-auto flex max-w-3xl items-end gap-2.5"
                >
                  <textarea
                    ref={composerRef}
                    rows={1}
                    value={draft}
                    onChange={(e) => setDraft(e.target.value)}
                    onKeyDown={handleComposerKeyDown}
                    maxLength={MAX_MESSAGE_PLAINTEXT_CHARS}
                    placeholder={`Message @${activeConversation.peer.username}...`}
                    className="max-h-32 min-h-[44px] flex-1 resize-none rounded-lg border border-[#D4DADE] bg-[#FAFBFB] px-3.5 py-2.5 text-sm leading-relaxed text-[#111618] placeholder-[#7C888D] transition-colors focus:border-[#0F5C4D] focus:bg-white focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={sending || !draft.trim()}
                    aria-label="Send encrypted message"
                    className="flex h-[44px] w-[44px] shrink-0 items-center justify-center rounded-lg bg-[#0F5C4D] text-white transition-colors hover:bg-[#0B473B] disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {sending ? (
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                    ) : (
                      <Send className="h-4 w-4" aria-hidden="true" />
                    )}
                  </button>
                </form>
              </div>
            </div>

            {/* Security Details Drawer */}
            {securityOpen && (
              <div className="fixed inset-0 z-40 flex justify-end bg-[#111618]/25 lg:static lg:inset-auto lg:z-auto lg:bg-transparent">
                <SecurityDrawer
                  open={securityOpen}
                  me={user}
                  peer={activeConversation.peer}
                  online={peerIsOnline}
                  onClose={() => setSecurityOpen(false)}
                />
              </div>
            )}
          </div>
        )}
      </main>

      <NewChatModal
        open={newChatOpen}
        sessionToken={sessionToken}
        onlineUsers={onlineUsers}
        onClose={() => setNewChatOpen(false)}
        onSelectUser={(peer) => void handleSelectNewChatPeer(peer)}
      />
    </div>
  );
}
