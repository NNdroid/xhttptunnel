# v6 per-request encrypted routing capsule

> Status: route-capsule codec, server-side parsing on all v6 endpoints, and client-side per-request URL generation are implemented on the v6 branch. Full CI and H1/H2/H3 verification remain pending. This is a v6-only wire-format change. It does not change the legacy meaning of the existing `s` parameter on non-v6 endpoints.

## 1. Problem statement

The current v6 HTTP envelope places the 16-byte Noise session ID directly in the `s` query parameter as 32 lowercase hexadecimal characters. The same value is repeated on handshake, confirm, Poll, Stream, and Close requests. It is not a traffic key and does not independently authorize a tunnel operation, but it is a stable correlation identifier exposed to CDN, reverse-proxy, and access logs.

Simply replacing it with another stable random session handle does not solve the correlation problem: the observer can still group all requests carrying that handle.

## 2. Proposed design

Keep the query parameter name `s` for the v6 endpoint, but change its v6 value into a fresh, randomized, PSK-encrypted routing capsule for **every HTTP request**.

The capsule decrypts at the origin to the existing 16-byte Noise session ID. The Noise prologue and record layer continue to use that original session ID. No server-side route-token registry is required.

### Capsule wire format

Binary plaintext:
- 16 bytes: Noise session ID.

Binary capsule:
- 1 byte: capsule version, exactly `1`;
- 12 bytes: fresh CSPRNG nonce;
- 32 bytes: AEAD ciphertext of the 16-byte session ID plus 16-byte tag.

Total: 45 bytes. Encode with canonical unpadded Base64URL (60 characters). Reject non-canonical encodings, wrong lengths, zero session IDs, unknown versions, and authentication failures.

### Key derivation and AEAD

For each configured 32-byte PSK, derive an independent routing key:

`K_route = HMAC-SHA256(PSK, "xhttptunnel/v6/route-capsule/key/v1")`

Use the resulting 32-byte key with ChaCha20-Poly1305. This is a domain-separated key; it must never be reused as a Noise traffic key, handshake key, header-name key, or application-data key.

Associated data is the exact, canonical HTTP method and endpoint path, with a fixed domain prefix:

`"xhttptunnel/v6/route-capsule/ad/v1" || 0x00 || METHOD || 0x00 || PATH`

This prevents a capsule copied from one endpoint or method from being accepted by another. Do not bind CDN-to-origin HTTP version, Host, or other hop-specific values that can legitimately differ across a TLS-terminating proxy.

Every request gets a newly generated nonce and a newly sealed capsule, including:
- handshake POST;
- confirm POST;
- each Poll POST, including retries;
- Stream GET and Stream POST independently;
- authenticated Close POST.

The Stream GET and POST must not reuse one URL/capsule.

## 3. Server lookup and key rotation

The origin already has the bounded 1–8-entry PSK keyring. For each incoming v6 request:
1. Parse exactly one canonical `s` query value.
2. Attempt capsule authentication with every configured PSK-derived routing key (do not return early on the first match).
3. Require exactly one successful authentication.
4. Extract the session ID and perform the existing pending/active-session lookup.
5. Continue with the existing Noise/AEAD record authentication. A valid routing capsule alone is never authorization.

The handshake endpoint uses the same process before constructing the Noise prologue. The decrypted session ID is then bound into the Noise transcript exactly as today.

**Rotation constraint:** a PSK used to establish an active v6 session must remain in the server keyring for the lifetime of that session, because subsequent route capsules are protected by a key derived from that PSK. Removing a key early intentionally makes sessions established under it unreachable. The operational rotation procedure must retain old keys until their sessions drain or expire. A future server-side key-retention design may relax this constraint, but must not add an unbounded per-request scan over all active sessions.

No key index or PSK identifier is sent in cleartext.

## 4. Replay and security properties

The capsule nonce randomizes the visible `s` value and prevents a passive observer from correlating requests by a repeated route token. It is **not** a replay-prevention mechanism and must not be treated as a bearer credential.

Replay protection remains the responsibility of the existing authenticated protocol:
- handshake duplicate/pending-session admission;
- Noise key confirmation;
- AEAD record sequence and replay window;
- Stream Open generation/role checks;
- authenticated Close state transition.

A replayed route capsule can only select a session. The request still has to contain a valid, correctly directed, non-replayed Noise AEAD record (or Stream Open record) for that session.

The server must return generic failure statuses for malformed capsules, unknown sessions, and failed record authentication. Do not reveal which keyring entry matched or whether capsule authentication succeeded.

## 5. Visibility and limitations

After this change, a CDN or reverse proxy without the PSK sees:
- the fixed `s` parameter name;
- a 60-character randomized Base64URL ciphertext that changes per request;
- the endpoint path, HTTP method, timing, request size, source/network metadata, and normal HTTP framing fields.

It cannot read the session ID from `s` or group requests by a stable `s` value. This does not hide traffic timing, source IP, endpoint type, or the fact that requests belong to the same client connection at the transport layer. It also does not protect against an observer that has obtained the PSK.

The `s` value is in the URL, not an HTTP header. Encrypting it is a separate control-plane routing improvement; it does not replace the mandatory AEAD protection of all v6 protocol-specific header values and bodies.

## 6. Compatibility and rollout

- This is a v6 hard wire-format change; no plaintext-`s` fallback is permitted on v6 endpoints.
- Legacy endpoints keep their existing `s` semantics.
- Implemented: all v6 endpoint parsers (handshake, confirm, Poll, Stream, Close) decrypt and authenticate the route capsule before session lookup.
- Implemented: client URL generation creates a fresh capsule for each request; Stream GET and POST use distinct capsules, and Poll retries regenerate the capsule while preserving the exact encrypted record.
- Implemented: v6 endpoint parsing rejects raw 32-character hex session IDs, duplicate/extra query parameters, and non-canonical query encodings.
- Remaining: verify the complete H1/H2/H3 request matrix, access-log redaction, keyring rotation behavior, and race/32-bit CI before considering the wire-format change complete.

## 7. Required tests

- Capsule round-trip and canonical Base64URL validation.
- Wrong PSK, tampered ciphertext, nonce tampering, wrong method, wrong path, unknown version, truncated and trailing bytes all fail.
- Two capsules for the same session and endpoint have different values and both decrypt to the same session ID.
- The same capsule cannot be moved between handshake/confirm/Poll/Stream/Close or GET/POST.
- Server keyring rotation accepts a capsule only while its originating PSK remains configured; no key index is leaked.
- Handshake, confirm, Poll, Stream GET/POST, and Close use fresh per-request capsules over H1/H2/H3.
- Exact Poll body retry with a newly sealed routing capsule still reaches the same session and is handled by the existing record replay logic.
- Raw hexadecimal `s` is rejected by every v6 endpoint.
- Access-log test asserts that no raw session ID appears and no `s` value repeats across requests.
