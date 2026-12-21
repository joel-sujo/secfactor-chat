import { Loader2, Search, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { searchUsersByUsername } from '../lib/api';
import { formatFingerprintShort } from '../shared/protocol';
import type { PublicUser } from '../shared/types';
import { Avatar } from './Avatar';

interface NewChatModalProps {
  open: boolean;
  sessionToken: string;
  onlineUsers: Set<string>;
  onClose: () => void;
  onSelectUser: (user: PublicUser) => void;
}

export function NewChatModal({
  open,
  sessionToken,
  onlineUsers,
  onClose,
  onSelectUser,
}: NewChatModalProps) {
  const [query, setQuery] = useState('');
  const [results, setResults] = useState<PublicUser[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!open) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [open, onClose]);

  useEffect(() => {
    if (!open) {
      setQuery('');
      setResults([]);
      setError('');
      return;
    }

    let cancelled = false;
    setLoading(true);
    setError('');
    const timer = setTimeout(() => {
      searchUsersByUsername(query, sessionToken)
        .then((res) => {
          if (!cancelled) setResults(res.users);
        })
        .catch((err) => {
          if (!cancelled) {
            setError(err instanceof Error ? err.message : 'Search failed.');
          }
        })
        .finally(() => {
          if (!cancelled) setLoading(false);
        });
    }, 180);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [open, query, sessionToken]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-[#111618]/40 p-4 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="new-chat-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="w-full max-w-md overflow-hidden rounded-xl border border-[#E2E6E8] bg-white shadow-xl">
        <div className="flex items-center justify-between border-b border-[#E2E6E8] px-5 py-4">
          <h2 id="new-chat-title" className="text-base font-semibold text-[#111618]">
            New encrypted chat
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close modal"
            className="flex h-8 w-8 items-center justify-center rounded-md text-[#525E63] transition-colors hover:bg-[#F1F3F4] hover:text-[#111618]"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <div className="p-5">
          <div className="relative">
            <Search
              className="pointer-events-none absolute top-1/2 left-3.5 h-4 w-4 -translate-y-1/2 text-[#6B777C]"
              aria-hidden="true"
            />
            <input
              type="text"
              autoFocus
              spellCheck={false}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search by unique username..."
              className="w-full rounded-lg border border-[#D4DADE] bg-white py-2.5 pr-9 pl-10 text-sm text-[#111618] placeholder-[#8A969B] transition-colors focus:border-[#0F5C4D] focus:outline-none"
            />
            {loading && (
              <Loader2
                className="absolute top-1/2 right-3 h-4 w-4 -translate-y-1/2 animate-spin text-[#525E63]"
                aria-label="Searching users"
              />
            )}
          </div>

          {error && <p className="mt-3 text-xs text-[#B91C1C]">{error}</p>}

          <div className="mt-4 max-h-72 overflow-y-auto">
            {loading && results.length === 0 ? (
              <div className="space-y-2 py-2">
                {[0, 1, 2].map((idx) => (
                  <div key={idx} className="flex items-center gap-3 rounded-lg px-2 py-2">
                    <div className="h-10 w-10 animate-pulse rounded-full bg-[#EAEEEF]" />
                    <div className="flex-1 space-y-1.5">
                      <div className="h-3.5 w-28 animate-pulse rounded bg-[#EAEEEF]" />
                      <div className="h-3 w-36 animate-pulse rounded bg-[#F1F3F4]" />
                    </div>
                  </div>
                ))}
              </div>
            ) : results.length === 0 ? (
              <div className="py-10 text-center">
                <p className="text-sm font-medium text-[#111618]">
                  {query.trim() ? `No users matching "@${query.trim()}"` : 'No other accounts yet'}
                </p>
                <p className="mt-1 text-xs text-[#6B777C]">
                  {query.trim()
                    ? 'Double-check the exact username spelling.'
                    : 'Open another tab and create a second account to test live encrypted chat.'}
                </p>
              </div>
            ) : (
              <ul className="space-y-1">
                {results.map((user) => {
                  const isOnline = onlineUsers.has(user.username) || Boolean(user.online);
                  return (
                    <li key={user.username}>
                      <button
                        type="button"
                        onClick={() => onSelectUser(user)}
                        className="flex w-full items-center gap-3 rounded-lg px-2.5 py-2.5 text-left transition-colors hover:bg-[#F3F5F6]"
                      >
                        <Avatar username={user.username} size="md" online={isOnline} />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span className="truncate text-sm font-semibold text-[#111618]">
                              @{user.username}
                            </span>
                            {isOnline && (
                              <span className="text-xs text-[#15803D]">Online</span>
                            )}
                          </div>
                          <p className="mt-0.5 truncate font-mono text-[11px] text-[#6B777C] tabular-nums">
                            {formatFingerprintShort(user.keyFingerprint)}
                          </p>
                        </div>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
