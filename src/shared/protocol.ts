export function normalizeUsername(raw: string): string {
  return raw.trim().toLowerCase();
}

export function buildRegistrationMessage(
  usernameLower: string,
  authPublicKey: string,
  encPublicKey: string,
  keyFingerprint: string,
): string {
  return `keylock-register-v1:${usernameLower}:${authPublicKey}:${encPublicKey}:${keyFingerprint}`;
}

export function buildAuthChallengeMessage(
  challengeId: string,
  nonce: string,
  usernameLower: string,
): string {
  return `keylock-auth-v1:${challengeId}:${nonce}:${usernameLower}`;
}

export function buildConversationId(usernameA: string, usernameB: string): string {
  const [first, second] = [normalizeUsername(usernameA), normalizeUsername(usernameB)].sort();
  return `${first}__${second}`;
}

export function formatFingerprintShort(fingerprintHex: string): string {
  const clean = fingerprintHex.replace(/\s+/g, '').toUpperCase().slice(0, 16);
  return clean.match(/.{1,4}/g)?.join(' ') ?? clean;
}

export function formatFingerprintFull(fingerprintHex: string): string {
  const clean = fingerprintHex.replace(/\s+/g, '').toUpperCase().slice(0, 64);
  return clean.match(/.{1,4}/g)?.join(' ') ?? clean;
}
