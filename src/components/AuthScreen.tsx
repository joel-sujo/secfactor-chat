import {
  AlertCircle,
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Download,
  Eye,
  EyeOff,
  FileKey2,
  KeyRound,
  Loader2,
  Lock,
  ShieldCheck,
  Upload,
} from 'lucide-react';
import { type ChangeEvent, type DragEvent, type FormEvent, useEffect, useRef, useState } from 'react';
import {
  checkUsernameAvailability,
  registerPublicIdentity,
  requestAuthChallenge,
  verifyAuthChallenge,
} from '../lib/api';
import {
  type DerivedKeyBundle,
  deriveKeyPairBundle,
  downloadKeyFile,
  generateMasterPrivateKey,
  normalizePrivateKeyInput,
  signAuthChallenge,
  signRegistrationProof,
  zeroKeyBundle,
} from '../lib/crypto';
import { PRIVATE_KEY_LENGTH, USERNAME_REGEX } from '../shared/constants';
import { formatFingerprintShort, normalizeUsername } from '../shared/protocol';
import type { PublicUser } from '../shared/types';

export interface AuthenticatedState {
  sessionToken: string;
  user: PublicUser;
  keyBundle: DerivedKeyBundle;
}

interface AuthScreenProps {
  onAuthenticated: (state: AuthenticatedState) => void;
}

type AuthMode = 'register' | 'signin';
type RegisterStep = 'username' | 'key';
type KeyInputMode = 'file' | 'paste';

export function AuthScreen({ onAuthenticated }: AuthScreenProps) {
  const [mode, setMode] = useState<AuthMode>('register');

  // Registration state
  const [registerStep, setRegisterStep] = useState<RegisterStep>('username');
  const [regUsername, setRegUsername] = useState('');
  const [checkingName, setCheckingName] = useState(false);
  const [nameStatus, setNameStatus] = useState<{
    checkedFor: string;
    available: boolean;
    reason?: string;
  } | null>(null);
  const [generatedKey, setGeneratedKey] = useState('');
  const [pendingBundle, setPendingBundle] = useState<DerivedKeyBundle | null>(null);
  const [generatingKey, setGeneratingKey] = useState(false);
  const [showFullKey, setShowFullKey] = useState(false);
  const [downloaded, setDownloaded] = useState(false);
  const [confirmedSaved, setConfirmedSaved] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [registering, setRegistering] = useState(false);
  const [regError, setRegError] = useState('');

  // Sign-in state
  const [signinUsername, setSigninUsername] = useState('');
  const [signinKey, setSigninKey] = useState('');
  const [keyInputMode, setKeyInputMode] = useState<KeyInputMode>('file');
  const [uploadedFileName, setUploadedFileName] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [signingIn, setSigningIn] = useState(false);
  const [signinError, setSigninError] = useState('');
  const [signinNotice, setSigninNotice] = useState('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Debounced live username uniqueness check
  useEffect(() => {
    const normalized = normalizeUsername(regUsername);
    setRegError('');
    if (!normalized) {
      setNameStatus(null);
      setCheckingName(false);
      return;
    }
    if (!USERNAME_REGEX.test(normalized)) {
      setCheckingName(false);
      setNameStatus({
        checkedFor: normalized,
        available: false,
        reason: 'Use 3–24 lowercase letters, numbers, dots, hyphens, or underscores.',
      });
      return;
    }

    let cancelled = false;
    setCheckingName(true);
    const timer = setTimeout(() => {
      checkUsernameAvailability(normalized)
        .then((res) => {
          if (cancelled) return;
          setNameStatus({
            checkedFor: res.username,
            available: res.available,
            reason: res.reason,
          });
        })
        .catch(() => {
          if (cancelled) return;
          setNameStatus({
            checkedFor: normalized,
            available: false,
            reason: 'Could not verify username availability right now.',
          });
        })
        .finally(() => {
          if (!cancelled) setCheckingName(false);
        });
    }, 280);

    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [regUsername]);

  const normalizedRegUsername = normalizeUsername(regUsername);
  const isNameReady =
    !checkingName &&
    nameStatus !== null &&
    nameStatus.checkedFor === normalizedRegUsername &&
    nameStatus.available;

  async function handleGenerateKey(e: FormEvent) {
    e.preventDefault();
    if (!isNameReady) return;
    setRegError('');
    setGeneratingKey(true);
    try {
      const key10k = generateMasterPrivateKey();
      const bundle = await deriveKeyPairBundle(normalizedRegUsername, key10k);
      setGeneratedKey(key10k);
      setPendingBundle(bundle);
      setDownloaded(false);
      setConfirmedSaved(false);
      setShowFullKey(false);
      setRegisterStep('key');
    } catch (err) {
      setRegError(err instanceof Error ? err.message : 'Failed to generate cryptographic key.');
    } finally {
      setGeneratingKey(false);
    }
  }

  function handleDownloadKey() {
    if (!generatedKey || !normalizedRegUsername) return;
    downloadKeyFile(normalizedRegUsername, generatedKey);
    setDownloaded(true);
  }

  async function handleCopyKey() {
    if (!generatedKey) return;
    try {
      await navigator.clipboard.writeText(generatedKey);
      setCopiedKey(true);
      setTimeout(() => setCopiedKey(false), 2000);
    } catch {
      setRegError('Clipboard access was denied. Please download the key file instead.');
    }
  }

  function handleBackToUsername() {
    zeroKeyBundle(pendingBundle);
    setPendingBundle(null);
    setGeneratedKey('');
    setDownloaded(false);
    setConfirmedSaved(false);
    setShowFullKey(false);
    setRegError('');
    setRegisterStep('username');
  }

  async function handleCompleteRegistration() {
    if (!pendingBundle || !downloaded || !confirmedSaved) return;
    setRegError('');
    setRegistering(true);
    try {
      const proofSignature = signRegistrationProof(pendingBundle);
      await registerPublicIdentity({
        username: pendingBundle.username,
        authPublicKey: pendingBundle.authPublicKey,
        encPublicKey: pendingBundle.encPublicKey,
        keyFingerprint: pendingBundle.keyFingerprint,
        proofSignature,
      });

      const createdUsername = pendingBundle.username;
      // Clear private key material from registration state before redirecting to sign-in.
      zeroKeyBundle(pendingBundle);
      setPendingBundle(null);
      setGeneratedKey('');
      setDownloaded(false);
      setConfirmedSaved(false);
      setShowFullKey(false);
      setRegUsername('');
      setRegisterStep('username');

      setSigninUsername(createdUsername);
      setSigninKey('');
      setUploadedFileName('');
      setSigninError('');
      setSigninNotice(
        `Account @${createdUsername} created. Sign in below using your downloaded 10,000-character key file.`,
      );
      setMode('signin');
    } catch (err) {
      setRegError(err instanceof Error ? err.message : 'Registration failed. Please try again.');
    } finally {
      setRegistering(false);
    }
  }

  async function readKeyFile(file: File | undefined) {
    if (!file) return;
    setSigninError('');
    if (file.size > 256 * 1024) {
      setSigninError('This file is too large to be a Keylock private key.');
      return;
    }
    try {
      const text = await file.text();
      const cleaned = normalizePrivateKeyInput(text);
      setSigninKey(cleaned);
      setUploadedFileName(file.name);
      if (cleaned.length !== PRIVATE_KEY_LENGTH) {
        setSigninError(
          `File loaded, but contains ${cleaned.length.toLocaleString()} characters (expected ${PRIVATE_KEY_LENGTH.toLocaleString()}).`,
        );
      }
    } catch {
      setSigninError('Could not read the selected file.');
    }
  }

  function handleFileChange(e: ChangeEvent<HTMLInputElement>) {
    void readKeyFile(e.target.files?.[0]);
    e.target.value = '';
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault();
    setIsDragging(false);
    void readKeyFile(e.dataTransfer.files?.[0]);
  }

  async function handleSignIn(e: FormEvent) {
    e.preventDefault();
    setSigninError('');
    setSigninNotice('');

    const username = normalizeUsername(signinUsername);
    const cleanedKey = normalizePrivateKeyInput(signinKey);

    if (!USERNAME_REGEX.test(username)) {
      setSigninError('Enter a valid username.');
      return;
    }
    if (cleanedKey.length !== PRIVATE_KEY_LENGTH) {
      setSigninError(
        `Private key must be exactly ${PRIVATE_KEY_LENGTH.toLocaleString()} characters (currently ${cleanedKey.length.toLocaleString()}).`,
      );
      return;
    }

    setSigningIn(true);
    let derived: DerivedKeyBundle | null = null;
    try {
      // Step 1: Request fresh random single-use challenge nonce from server.
      const challenge = await requestAuthChallenge(username);

      // Step 2: Derive Ed25519 + X25519 keys locally in browser (private key never leaves device).
      derived = await deriveKeyPairBundle(username, cleanedKey);

      // Step 3: Sign challenge nonce locally with Ed25519 private key.
      const signature = signAuthChallenge(
        challenge.challengeId,
        challenge.nonce,
        username,
        derived.authPrivateKey,
      );

      // Step 4: Server validates signature against stored public key and issues session token.
      const session = await verifyAuthChallenge({
        challengeId: challenge.challengeId,
        username,
        signature,
      });

      // Clear raw 10k key string from input memory immediately after derivation.
      setSigninKey('');
      setUploadedFileName('');
      onAuthenticated({
        sessionToken: session.sessionToken,
        user: session.user,
        keyBundle: derived,
      });
    } catch (err) {
      zeroKeyBundle(derived);
      setSigninError(err instanceof Error ? err.message : 'Sign-in failed. Please try again.');
    } finally {
      setSigningIn(false);
    }
  }

  function switchMode(next: AuthMode) {
    if (next === mode) return;
    if (mode === 'register' && next === 'signin') {
      zeroKeyBundle(pendingBundle);
      setPendingBundle(null);
      setGeneratedKey('');
      setDownloaded(false);
      setConfirmedSaved(false);
      setRegisterStep('username');
    }
    setRegError('');
    setSigninError('');
    setMode(next);
  }

  const cleanedSigninLength = normalizePrivateKeyInput(signinKey).length;
  const keyPreviewStart = generatedKey.slice(0, 128);
  const keyPreviewEnd = generatedKey.slice(-128);

  return (
    <div className="min-h-dvh w-full bg-[#F7F8F8] lg:grid lg:grid-cols-12">
      {/* Editorial Security Overview Panel */}
      <aside className="hidden flex-col justify-between bg-[#0E1F1C] px-12 py-12 text-[#F3F6F5] lg:col-span-5 lg:flex">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#16342F] text-[#7BD4BF]">
              <Lock className="h-4 w-4" aria-hidden="true" />
            </div>
            <span className="text-lg font-semibold tracking-tight whitespace-nowrap">Keylock</span>
          </div>

          <div className="mt-16 max-w-md">
            <h1
              className="text-4xl font-semibold leading-[1.15] tracking-tight text-white"
              style={{ textWrap: 'balance' }}
            >
              Private conversations only your key can unlock.
            </h1>
            <p className="mt-5 text-[15px] leading-relaxed text-[#B6C7C3]">
              Every account is secured by a 10,000-character private key generated on your device.
              The server stores only your public keys and encrypted message ciphertext.
            </p>
          </div>

          {/* Crisp minimalist cryptographic diagram */}
          <div className="mt-12 max-w-md border-t border-[#1E3A35] pt-8">
            <div className="space-y-6">
              <div className="flex items-start gap-4">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-[#16342F] text-[#7BD4BF]">
                  <KeyRound className="h-4 w-4" aria-hidden="true" />
                </div>
                <div>
                  <h2 className="text-sm font-semibold text-white">Local key generation</h2>
                  <p className="mt-1 text-[13px] leading-relaxed text-[#A1B6B1]">
                    Your 10,000-character key derives Ed25519 sign-in and X25519 encryption keys
                    entirely in your browser.
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-4">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-[#16342F] text-[#7BD4BF]">
                  <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                </div>
                <div>
                  <h2 className="text-sm font-semibold text-white">Challenge-response sign-in</h2>
                  <p className="mt-1 text-[13px] leading-relaxed text-[#A1B6B1]">
                    Signing in proves ownership with a cryptographic signature. Your private key is
                    never transmitted to the server.
                  </p>
                </div>
              </div>

              <div className="flex items-start gap-4">
                <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-md bg-[#16342F] text-[#7BD4BF]">
                  <Lock className="h-4 w-4" aria-hidden="true" />
                </div>
                <div>
                  <h2 className="text-sm font-semibold text-white">Zero-knowledge encryption</h2>
                  <p className="mt-1 text-[13px] leading-relaxed text-[#A1B6B1]">
                    Messages are encrypted with AES-256-GCM before leaving your screen. Not even the
                    server can read them.
                  </p>
                </div>
              </div>
            </div>
          </div>
        </div>

        <p className="text-xs text-[#7F9792]">
          X25519 key agreement · Ed25519 authentication · AES-256-GCM message encryption
        </p>
      </aside>

      {/* Main Auth Column */}
      <main className="flex min-h-dvh flex-col justify-center px-6 py-10 sm:px-10 lg:col-span-7 lg:px-16">
        <div className="mx-auto w-full max-w-[460px]">
          {/* Mobile brand mark */}
          <div className="mb-8 flex items-center gap-2.5 lg:hidden">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#0F5C4D] text-white">
              <Lock className="h-4 w-4" aria-hidden="true" />
            </div>
            <span className="text-lg font-semibold tracking-tight text-[#111618]">Keylock</span>
          </div>

          {/* Mode Switcher */}
          <div
            className="mb-8 grid grid-cols-2 gap-1 rounded-lg bg-[#EAEEEF] p-1"
            role="tablist"
            aria-label="Authentication mode"
          >
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'register'}
              onClick={() => switchMode('register')}
              className={`rounded-md px-4 py-2 text-sm font-medium whitespace-nowrap transition-colors ${
                mode === 'register'
                  ? 'bg-white text-[#111618] shadow-xs'
                  : 'text-[#525E63] hover:text-[#111618]'
              }`}
            >
              Create account
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={mode === 'signin'}
              onClick={() => switchMode('signin')}
              className={`rounded-md px-4 py-2 text-sm font-medium whitespace-nowrap transition-colors ${
                mode === 'signin'
                  ? 'bg-white text-[#111618] shadow-xs'
                  : 'text-[#525E63] hover:text-[#111618]'
              }`}
            >
              Sign in
            </button>
          </div>

          {mode === 'register' ? (
            <section className="rounded-xl border border-[#E2E6E8] bg-white p-7 sm:p-8">
              {registerStep === 'username' ? (
                <form onSubmit={handleGenerateKey} noValidate>
                  <h2 className="text-2xl font-semibold tracking-tight text-[#111618]">
                    Claim a unique username
                  </h2>
                  <p className="mt-2 text-sm leading-relaxed text-[#525E63]">
                    No email or password required. Pick a unique handle and generate your private
                    10,000-character cryptographic key.
                  </p>

                  <div className="mt-6">
                    <label
                      htmlFor="reg-username"
                      className="block text-sm font-medium text-[#111618]"
                    >
                      Username
                    </label>
                    <div className="relative mt-2">
                      <span
                        className="pointer-events-none absolute top-1/2 left-3.5 -translate-y-1/2 font-mono text-sm text-[#525E63]"
                        aria-hidden="true"
                      >
                        @
                      </span>
                      <input
                        id="reg-username"
                        type="text"
                        autoComplete="username"
                        autoFocus
                        spellCheck={false}
                        value={regUsername}
                        onChange={(e) => setRegUsername(e.target.value)}
                        placeholder="alex.chen"
                        maxLength={24}
                        className="w-full rounded-lg border border-[#D4DADE] bg-white py-2.5 pr-10 pl-8 text-sm text-[#111618] placeholder-[#8A969B] transition-colors focus:border-[#0F5C4D] focus:outline-none"
                      />
                      {checkingName && (
                        <Loader2
                          className="absolute top-1/2 right-3.5 h-4 w-4 -translate-y-1/2 animate-spin text-[#525E63]"
                          aria-label="Checking availability"
                        />
                      )}
                      {!checkingName && nameStatus?.checkedFor === normalizedRegUsername && (
                        <>
                          {nameStatus.available ? (
                            <CheckCircle2
                              className="absolute top-1/2 right-3.5 h-4 w-4 -translate-y-1/2 text-[#16A34A]"
                              aria-hidden="true"
                            />
                          ) : (
                            <AlertCircle
                              className="absolute top-1/2 right-3.5 h-4 w-4 -translate-y-1/2 text-[#B91C1C]"
                              aria-hidden="true"
                            />
                          )}
                        </>
                      )}
                    </div>

                    <div className="mt-2 min-h-[20px] text-xs">
                      {checkingName ? (
                        <span className="text-[#525E63]">Checking availability...</span>
                      ) : nameStatus?.checkedFor === normalizedRegUsername ? (
                        nameStatus.available ? (
                          <span className="flex items-center gap-1.5 text-[#15803D]">
                            <span>@{nameStatus.checkedFor} is available</span>
                          </span>
                        ) : (
                          <span className="text-[#B91C1C]">{nameStatus.reason}</span>
                        )
                      ) : (
                        <span className="text-[#6B777C]">
                          3–24 characters · letters, numbers, dots, hyphens, underscores
                        </span>
                      )}
                    </div>
                  </div>

                  {regError && (
                    <div
                      role="alert"
                      className="mt-4 flex items-start gap-2 rounded-lg border border-[#F3CACA] bg-[#FDF2F2] px-3.5 py-2.5 text-xs text-[#991B1B]"
                    >
                      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>{regError}</span>
                    </div>
                  )}

                  <button
                    type="submit"
                    disabled={!isNameReady || generatingKey}
                    className="mt-6 flex w-full items-center justify-center gap-2 rounded-lg bg-[#0F5C4D] px-4 py-2.5 text-sm font-medium text-white whitespace-nowrap transition-colors hover:bg-[#0B473B] disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    {generatingKey ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                        <span>Generating 10,000-character key...</span>
                      </>
                    ) : (
                      <>
                        <span>Generate private key</span>
                        <ArrowRight className="h-4 w-4" aria-hidden="true" />
                      </>
                    )}
                  </button>
                </form>
              ) : (
                <div>
                  <button
                    type="button"
                    onClick={handleBackToUsername}
                    className="mb-4 inline-flex items-center gap-1.5 text-xs font-medium text-[#525E63] hover:text-[#111618]"
                  >
                    <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Change username</span>
                  </button>

                  <h2 className="text-2xl font-semibold tracking-tight text-[#111618]">
                    Download your private key
                  </h2>
                  <div className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-[#525E63] tabular-nums">
                    <span>@{normalizedRegUsername}</span>
                    <span aria-hidden="true">·</span>
                    <span>{generatedKey.length.toLocaleString()} characters</span>
                    <span aria-hidden="true">·</span>
                    <span>Generated locally</span>
                  </div>

                  <p className="mt-4 text-sm leading-relaxed text-[#525E63]">
                    This file acts as your permanent private key. Only your public key is sent to
                    the server, so a lost key cannot be recovered.
                  </p>

                  {/* Key preview block */}
                  <div className="mt-5 rounded-lg border border-[#E2E6E8] bg-[#F7F8F8] p-3.5">
                    <div className="flex items-center justify-between gap-2 pb-2">
                      <span className="text-xs font-medium text-[#525E63]">
                        Key preview ({generatedKey.length.toLocaleString()} chars)
                      </span>
                      <div className="flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => setShowFullKey((prev) => !prev)}
                          className="inline-flex items-center gap-1 text-xs font-medium text-[#0F5C4D] hover:text-[#0B473B]"
                        >
                          {showFullKey ? (
                            <>
                              <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Compact</span>
                            </>
                          ) : (
                            <>
                              <Eye className="h-3.5 w-3.5" aria-hidden="true" />
                              <span>Show all</span>
                            </>
                          )}
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleCopyKey()}
                          className="inline-flex items-center gap-1 text-xs font-medium text-[#0F5C4D] hover:text-[#0B473B]"
                        >
                          {copiedKey ? (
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
                    </div>

                    <div className="max-h-32 overflow-y-auto break-all rounded-md bg-white p-2.5 font-mono text-[11px] leading-relaxed text-[#2C3538]">
                      {showFullKey ? (
                        generatedKey
                      ) : (
                        <>
                          <span>{keyPreviewStart}</span>
                          <span className="mx-1.5 text-[#7D8A8F]">
                            … {(generatedKey.length - 256).toLocaleString()} characters hidden …
                          </span>
                          <span>{keyPreviewEnd}</span>
                        </>
                      )}
                    </div>

                    {pendingBundle && (
                      <div className="mt-2.5 flex items-center justify-between text-[11px] text-[#525E63]">
                        <span>Public fingerprint</span>
                        <span className="font-mono font-medium text-[#111618] tabular-nums">
                          {formatFingerprintShort(pendingBundle.keyFingerprint)}
                        </span>
                      </div>
                    )}
                  </div>

                  {/* Mandatory download button */}
                  <button
                    type="button"
                    onClick={handleDownloadKey}
                    className={`mt-5 flex w-full items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-medium whitespace-nowrap transition-colors ${
                      downloaded
                        ? 'border border-[#0F5C4D] bg-[#ECF4F2] text-[#0A4035] hover:bg-[#DFEBE8]'
                        : 'bg-[#0F5C4D] text-white hover:bg-[#0B473B]'
                    }`}
                  >
                    {downloaded ? (
                      <>
                        <Check className="h-4 w-4" aria-hidden="true" />
                        <span>Key file downloaded (download again)</span>
                      </>
                    ) : (
                      <>
                        <Download className="h-4 w-4" aria-hidden="true" />
                        <span>Download key file (.txt)</span>
                      </>
                    )}
                  </button>

                  <label
                    className={`mt-4 flex cursor-pointer items-start gap-2.5 text-xs leading-relaxed ${
                      downloaded ? 'text-[#111618]' : 'cursor-not-allowed text-[#8A969B]'
                    }`}
                  >
                    <input
                      type="checkbox"
                      disabled={!downloaded}
                      checked={confirmedSaved}
                      onChange={(e) => setConfirmedSaved(e.target.checked)}
                      className="mt-0.5 h-4 w-4 rounded border-[#C2CACE] accent-[#0F5C4D]"
                    />
                    <span>
                      I have saved my private key file safely and understand that Keylock cannot
                      recover it.
                    </span>
                  </label>

                  {regError && (
                    <div
                      role="alert"
                      className="mt-4 flex items-start gap-2 rounded-lg border border-[#F3CACA] bg-[#FDF2F2] px-3.5 py-2.5 text-xs text-[#991B1B]"
                    >
                      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                      <span>{regError}</span>
                    </div>
                  )}

                  <button
                    type="button"
                    disabled={!downloaded || !confirmedSaved || registering}
                    onClick={() => void handleCompleteRegistration()}
                    className="mt-5 flex w-full items-center justify-center gap-2 rounded-lg bg-[#111618] px-4 py-2.5 text-sm font-medium text-white whitespace-nowrap transition-colors hover:bg-[#262E31] disabled:cursor-not-allowed disabled:opacity-40"
                  >
                    {registering ? (
                      <>
                        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                        <span>Registering public key...</span>
                      </>
                    ) : (
                      <>
                        <span>Complete registration &amp; sign in</span>
                        <ArrowRight className="h-4 w-4" aria-hidden="true" />
                      </>
                    )}
                  </button>
                </div>
              )}
            </section>
          ) : (
            <section className="rounded-xl border border-[#E2E6E8] bg-white p-7 sm:p-8">
              <form onSubmit={handleSignIn} noValidate>
                <h2 className="text-2xl font-semibold tracking-tight text-[#111618]">
                  Sign in with your key
                </h2>
                <p className="mt-2 text-sm leading-relaxed text-[#525E63]">
                  Your key stays on this device. We verify ownership with a signed one-time
                  challenge.
                </p>

                {signinNotice && (
                  <div className="mt-5 flex items-start gap-2 rounded-lg border border-[#BFE0D7] bg-[#ECF4F2] px-3.5 py-2.5 text-xs leading-relaxed text-[#0A4035]">
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{signinNotice}</span>
                  </div>
                )}

                <div className="mt-6">
                  <label
                    htmlFor="signin-username"
                    className="block text-sm font-medium text-[#111618]"
                  >
                    Username
                  </label>
                  <div className="relative mt-2">
                    <span
                      className="pointer-events-none absolute top-1/2 left-3.5 -translate-y-1/2 font-mono text-sm text-[#525E63]"
                      aria-hidden="true"
                    >
                      @
                    </span>
                    <input
                      id="signin-username"
                      type="text"
                      autoComplete="username"
                      spellCheck={false}
                      value={signinUsername}
                      onChange={(e) => setSigninUsername(e.target.value)}
                      placeholder="alex.chen"
                      maxLength={24}
                      className="w-full rounded-lg border border-[#D4DADE] bg-white py-2.5 pr-3.5 pl-8 text-sm text-[#111618] placeholder-[#8A969B] transition-colors focus:border-[#0F5C4D] focus:outline-none"
                    />
                  </div>
                </div>

                <div className="mt-5">
                  <div className="flex items-center justify-between gap-2">
                    <label
                      htmlFor="signin-key-input"
                      className="text-sm font-medium text-[#111618]"
                    >
                      Private key
                    </label>
                    <div className="flex items-center gap-1 rounded-md bg-[#F1F3F4] p-0.5 text-xs">
                      <button
                        type="button"
                        onClick={() => setKeyInputMode('file')}
                        className={`rounded px-2.5 py-1 font-medium whitespace-nowrap transition-colors ${
                          keyInputMode === 'file'
                            ? 'bg-white text-[#111618] shadow-xs'
                            : 'text-[#525E63] hover:text-[#111618]'
                        }`}
                      >
                        Upload file
                      </button>
                      <button
                        type="button"
                        onClick={() => setKeyInputMode('paste')}
                        className={`rounded px-2.5 py-1 font-medium whitespace-nowrap transition-colors ${
                          keyInputMode === 'paste'
                            ? 'bg-white text-[#111618] shadow-xs'
                            : 'text-[#525E63] hover:text-[#111618]'
                        }`}
                      >
                        Paste key
                      </button>
                    </div>
                  </div>

                  {keyInputMode === 'file' ? (
                    <div
                      onDragOver={(e) => {
                        e.preventDefault();
                        setIsDragging(true);
                      }}
                      onDragLeave={() => setIsDragging(false)}
                      onDrop={handleDrop}
                      onClick={() => fileInputRef.current?.click()}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          fileInputRef.current?.click();
                        }
                      }}
                      className={`mt-2 flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed px-4 py-6 text-center transition-colors ${
                        isDragging
                          ? 'border-[#0F5C4D] bg-[#ECF4F2]'
                          : uploadedFileName && cleanedSigninLength === PRIVATE_KEY_LENGTH
                            ? 'border-[#0F5C4D]/50 bg-[#F3F8F6]'
                            : 'border-[#CBD2D6] bg-[#FAFBFB] hover:border-[#8FA39E]'
                      }`}
                    >
                      <input
                        id="signin-key-input"
                        ref={fileInputRef}
                        type="file"
                        accept=".txt,.key,text/plain"
                        onChange={handleFileChange}
                        className="sr-only"
                      />
                      {uploadedFileName ? (
                        <>
                          <FileKey2
                            className={`h-6 w-6 ${
                              cleanedSigninLength === PRIVATE_KEY_LENGTH
                                ? 'text-[#0F5C4D]'
                                : 'text-[#B91C1C]'
                            }`}
                            aria-hidden="true"
                          />
                          <p className="mt-2 text-sm font-medium text-[#111618]">
                            {uploadedFileName}
                          </p>
                          <p className="mt-0.5 text-xs text-[#525E63] tabular-nums">
                            {cleanedSigninLength.toLocaleString()} /{' '}
                            {PRIVATE_KEY_LENGTH.toLocaleString()} characters · click to replace
                          </p>
                        </>
                      ) : (
                        <>
                          <Upload className="h-5 w-5 text-[#525E63]" aria-hidden="true" />
                          <p className="mt-2 text-sm font-medium text-[#111618]">
                            Choose or drop your key file
                          </p>
                          <p className="mt-0.5 text-xs text-[#6B777C]">
                            Read locally in your browser (.txt or .key)
                          </p>
                        </>
                      )}
                    </div>
                  ) : (
                    <div className="mt-2">
                      <textarea
                        id="signin-key-input"
                        rows={4}
                        spellCheck={false}
                        autoComplete="off"
                        value={signinKey}
                        onChange={(e) => {
                          setSigninKey(e.target.value);
                          setUploadedFileName('');
                        }}
                        placeholder="Paste your 10,000-character private key..."
                        className="w-full resize-none rounded-lg border border-[#D4DADE] bg-white p-3 font-mono text-xs leading-relaxed text-[#111618] placeholder-[#8A969B] transition-colors focus:border-[#0F5C4D] focus:outline-none"
                      />
                      <div className="mt-1.5 flex items-center justify-between text-xs text-[#6B777C] tabular-nums">
                        <span>Never sent to the server</span>
                        <span
                          className={
                            cleanedSigninLength === PRIVATE_KEY_LENGTH
                              ? 'font-medium text-[#15803D]'
                              : ''
                          }
                        >
                          {cleanedSigninLength.toLocaleString()} /{' '}
                          {PRIVATE_KEY_LENGTH.toLocaleString()} chars
                        </span>
                      </div>
                    </div>
                  )}
                </div>

                {signinError && (
                  <div
                    role="alert"
                    className="mt-4 flex items-start gap-2 rounded-lg border border-[#F3CACA] bg-[#FDF2F2] px-3.5 py-2.5 text-xs leading-relaxed text-[#991B1B]"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{signinError}</span>
                  </div>
                )}

                <button
                  type="submit"
                  disabled={signingIn || !signinUsername.trim() || cleanedSigninLength === 0}
                  className="mt-6 flex w-full items-center justify-center gap-2 rounded-lg bg-[#0F5C4D] px-4 py-2.5 text-sm font-medium text-white whitespace-nowrap transition-colors hover:bg-[#0B473B] disabled:cursor-not-allowed disabled:opacity-50"
                >
                  {signingIn ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      <span>Verifying cryptographic signature...</span>
                    </>
                  ) : (
                    <>
                      <Lock className="h-4 w-4" aria-hidden="true" />
                      <span>Sign in</span>
                    </>
                  )}
                </button>
              </form>
            </section>
          )}
        </div>
      </main>
    </div>
  );
}
