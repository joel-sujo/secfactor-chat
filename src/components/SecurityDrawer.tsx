import { Check, Copy, ShieldCheck, X } from 'lucide-react';
import { useState } from 'react';
import { computeCombinedSafetyNumber } from '../lib/crypto';
import { AUTH_ALGORITHM, ENCRYPTION_ALGORITHM } from '../shared/constants';
import { formatFingerprintFull } from '../shared/protocol';
import type { PublicUser } from '../shared/types';
import { Avatar } from './Avatar';

interface SecurityDrawerProps {
  open: boolean;
  me: PublicUser;
  peer: PublicUser;
  online: boolean;
  onClose: () => void;
}

export function SecurityDrawer({ open, me, peer, online, onClose }: SecurityDrawerProps) {
  const [copiedField, setCopiedField] = useState<string | null>(null);

  if (!open) return null;

  const safetyNumber = computeCombinedSafetyNumber(me.keyFingerprint, peer.keyFingerprint);

  async function copyText(label: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedField(label);
      setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // Ignore clipboard denials silently.
    }
  }

  return (
    <aside
      aria-label="Encryption details"
      className="flex h-full w-full flex-col border-l border-[#E2E6E8] bg-white lg:w-[320px] lg:shrink-0"
    >
      <div className="flex h-16 items-center justify-between border-b border-[#E2E6E8] px-5">
        <h3 className="text-sm font-semibold text-[#111618]">Encryption details</h3>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close encryption details"
          className="flex h-8 w-8 items-center justify-center rounded-md text-[#525E63] transition-colors hover:bg-[#F1F3F4] hover:text-[#111618]"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <div className="flex-1 space-y-6 overflow-y-auto p-5">
        <div className="flex items-center gap-3">
          <Avatar username={peer.username} size="lg" online={online} />
          <div className="min-w-0">
            <p className="truncate text-base font-semibold text-[#111618]">@{peer.username}</p>
            <p className="text-xs text-[#525E63]">
              {online ? 'Online' : 'Offline'} · End-to-end encrypted
            </p>
          </div>
        </div>

        <div className="border-t border-[#E2E6E8] pt-5">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-1.5 text-xs font-semibold text-[#111618]">
              <ShieldCheck className="h-4 w-4 text-[#0F5C4D]" aria-hidden="true" />
              <span>Safety number</span>
            </div>
            <button
              type="button"
              onClick={() => void copyText('safety', safetyNumber)}
              className="inline-flex items-center gap-1 text-xs font-medium text-[#0F5C4D] hover:text-[#0B473B]"
            >
              {copiedField === 'safety' ? (
                <>
                  <Check className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copied</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Copy</span>
                </>
              )}
            </button>
          </div>
          <p className="mt-2 text-xs leading-relaxed text-[#525E63]">
            Compare this code with @{peer.username} out of band to confirm both public keys match.
          </p>
          <div className="mt-3 rounded-lg bg-[#F7F8F8] p-3 font-mono text-xs leading-6 tracking-wide text-[#111618] tabular-nums">
            {safetyNumber}
          </div>
        </div>

        <div className="space-y-4 border-t border-[#E2E6E8] pt-5">
          <div>
            <p className="text-xs font-semibold text-[#111618]">Session protocol</p>
            <p className="mt-1 font-mono text-[11px] text-[#525E63]">{ENCRYPTION_ALGORITHM}</p>
            <p className="mt-1 text-xs text-[#6B777C]">Identity verification: {AUTH_ALGORITHM}</p>
          </div>

          <div>
            <div className="flex items-center justify-between">
              <p className="text-xs font-semibold text-[#111618]">Peer public key fingerprint</p>
              <button
                type="button"
                onClick={() => void copyText('peer-fp', peer.keyFingerprint)}
                className="text-xs font-medium text-[#0F5C4D] hover:text-[#0B473B]"
              >
                {copiedField === 'peer-fp' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <p className="mt-1.5 break-all rounded-lg bg-[#F7F8F8] p-2.5 font-mono text-[11px] leading-relaxed text-[#384347] tabular-nums">
              {formatFingerprintFull(peer.keyFingerprint)}
            </p>
          </div>

          <div>
            <div className="flex items-center justify-between">
              <p className="text-xs font-semibold text-[#111618]">Your public key fingerprint</p>
              <button
                type="button"
                onClick={() => void copyText('my-fp', me.keyFingerprint)}
                className="text-xs font-medium text-[#0F5C4D] hover:text-[#0B473B]"
              >
                {copiedField === 'my-fp' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <p className="mt-1.5 break-all rounded-lg bg-[#F7F8F8] p-2.5 font-mono text-[11px] leading-relaxed text-[#384347] tabular-nums">
              {formatFingerprintFull(me.keyFingerprint)}
            </p>
          </div>
        </div>
      </div>
    </aside>
  );
}
