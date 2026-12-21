# Keylock Firestore Security Spec

## Architectural Context

Keylock uses a zero-knowledge, username + 10,000-character private key model directly from a standalone `index.html` (including static hosting on GitHub Pages) with **zero Firebase Auth sign-in**, storing **only public keys and AES-256-GCM ciphertexts** in Firestore.

## Data Invariants

1. **No Private Key Storage**: Neither `/users/{username}` nor any subcollection may contain private key material (`d` inside JWK is rejected via strict `hasOnly(['kty', 'crv', 'x', 'y'])`).
2. **Username Uniqueness & Immutability**: `/users/{username}` cannot be updated or deleted once created; document ID must match `data.username`.
3. **Strict Public Key Shape**: Both `authPublicKey` and `encPublicKey` must be valid NIST P-256 public JWKs with 43-char base64url `x` and `y` coordinates.
4. **Canonical Conversation Pairs**: `/conversations/{convId}` must contain exactly 2 sorted, existing registered usernames (`participants[0] < participants[1]`), and `id` must equal `participants[0] + '__' + participants[1]`.
5. **Ciphertext-Only Append-Only Messages**: `/conversations/{convId}/messages/{msgId}` must reference an existing parent conversation, include only valid base64 `ciphertext` (16..16000 chars) and `iv` (16 chars), and cannot be modified or deleted.
6. **Temporal Integrity**: All `createdAt` and `lastMessageAt` writes must equal `request.time`.
7. **Zero Shadow Fields**: Every collection enforces exact `hasAll` and `hasOnly` key allowlists.

## Adversarial Payloads ("Dirty Dozen")

1. **Private key leak (`d` injected in `authPublicKey`)** → DENIED by `isValidPublicJwk`.
2. **Username takeover (`update` on `/users/alice`)** → DENIED (`allow update: if false`).
3. **Username deletion (`delete` on `/users/alice`)** → DENIED (`allow delete: if false`).
4. **Shadow field on user (`isAdmin: true`)** → DENIED by `hasOnly`.
5. **ID mismatch (`/users/alice` with `username: "bob"`)** → DENIED (`incoming().username == username`).
6. **Oversized junk username ID (500 chars)** → DENIED by `isValidUsername`.
7. **Self-conversation (`['alice', 'alice']`)** → DENIED (`participants[0] < participants[1]`).
8. **Orphan conversation (non-existent peer)** → DENIED by `exists(/users/...)`.
9. **Unsorted duplicate conversation (`bob__alice`)** → DENIED (`participants[0] < participants[1]`).
10. **Message to non-existent conversation** → DENIED by `get(/conversations/...)`.
11. **Message with spoofed non-participant sender** → DENIED (`senderUsername in parent.participants`).
12. **Client-backdated timestamp (`createdAt: 2020-01-01`)** → DENIED (`createdAt == request.time`).

## Known Limitation (To Review Before Broad Production Use)

Because this app uses custom client-side private keys instead of Firebase Authentication (`request.auth == null`), Firestore Security Rules cannot cryptographically verify message sender signatures or restrict reads of public metadata/ciphertexts per user at the database layer. Before sharing broadly for high-sensitivity production use, consider layering Firebase Auth (e.g., anonymous or custom-token auth backed by a challenge-response Cloud Function) on top of the end-to-end encryption.
