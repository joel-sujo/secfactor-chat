import type {
  AuthSessionResponse,
  ChallengeResponse,
  ConversationSummary,
  EncryptedMessagePayload,
  PublicUser,
} from '../shared/types';

async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  token?: string,
): Promise<T> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((options.headers as Record<string, string> | undefined) ?? {}),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const response = await fetch(path, {
    ...options,
    headers,
  });
  const data = (await response.json().catch(() => ({}))) as Record<string, unknown>;
  if (!response.ok) {
    const message =
      typeof data.error === 'string' ? data.error : `Request failed (${response.status})`;
    throw new Error(message);
  }
  return data as T;
}

export async function checkUsernameAvailability(
  username: string,
): Promise<{ available: boolean; username: string; reason?: string }> {
  const params = new URLSearchParams({ username });
  return apiRequest(`/api/auth/check-username?${params.toString()}`);
}

export async function registerPublicIdentity(payload: {
  username: string;
  authPublicKey: string;
  encPublicKey: string;
  keyFingerprint: string;
  proofSignature: string;
}): Promise<{ user: PublicUser }> {
  return apiRequest('/api/auth/register', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function requestAuthChallenge(username: string): Promise<ChallengeResponse> {
  return apiRequest('/api/auth/challenge', {
    method: 'POST',
    body: JSON.stringify({ username }),
  });
}

export async function verifyAuthChallenge(payload: {
  challengeId: string;
  username: string;
  signature: string;
}): Promise<AuthSessionResponse> {
  return apiRequest('/api/auth/verify', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function logoutSession(token: string): Promise<void> {
  await apiRequest('/api/auth/logout', { method: 'POST' }, token).catch(() => {});
}

export async function searchUsersByUsername(
  query: string,
  token: string,
): Promise<{ users: PublicUser[] }> {
  const params = new URLSearchParams({ q: query });
  return apiRequest(`/api/users/search?${params.toString()}`, {}, token);
}

export async function fetchConversations(
  token: string,
): Promise<{ conversations: ConversationSummary[] }> {
  return apiRequest('/api/conversations', {}, token);
}

export async function createOrOpenConversation(
  peerUsername: string,
  token: string,
): Promise<{ conversation: ConversationSummary }> {
  return apiRequest(
    '/api/conversations',
    {
      method: 'POST',
      body: JSON.stringify({ peerUsername }),
    },
    token,
  );
}

export async function fetchConversationMessages(
  conversationId: string,
  token: string,
): Promise<{ messages: EncryptedMessagePayload[] }> {
  return apiRequest(
    `/api/conversations/${encodeURIComponent(conversationId)}/messages`,
    {},
    token,
  );
}

export async function sendEncryptedMessageRest(
  payload: {
    conversationId: string;
    clientMsgId: string;
    ciphertext: string;
    iv: string;
    algorithm: string;
  },
  token: string,
): Promise<{ message: EncryptedMessagePayload }> {
  return apiRequest(
    '/api/messages',
    {
      method: 'POST',
      body: JSON.stringify(payload),
    },
    token,
  );
}
