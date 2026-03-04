# OpenClaw Gateway Protocol Reference

Condensed reference for the WebSocket protocol used by `openclaw-webchat-custom`.

## Connection Flow

```
1. Client opens WebSocket to GATEWAY_WS_URL
2. Server sends:  event connect.challenge  { nonce, ts }
3. Client sends:  req connect              (ConnectParams — see below)
4. Server sends:  res hello-ok             { protocol:3, policy, auth.deviceToken }
5. Client persists deviceToken for future reconnects
6. Client sends:  req chat.history         (load previous messages)
7. Normal message exchange begins
```

## Frame Types

| Type | Format | Description |
|------|--------|-------------|
| `req` | `{ type:"req", id, method, params }` | Client request — `id` is a UUID |
| `res` | `{ type:"res", id, ok, payload\|error }` | Server response — matched by `id` |
| `event` | `{ type:"event", event, payload, seq?, stateVersion? }` | Server-initiated event |

## ConnectParams

```json
{
  "type": "req",
  "id": "<uuid>",
  "method": "connect",
  "params": {
    "minProtocol": 3,
    "maxProtocol": 3,
    "client": {
      "id": "webchat",
      "version": "1.0.0",
      "platform": "web",
      "mode": "operator"
    },
    "role": "operator",
    "scopes": ["operator.read", "operator.write"],
    "caps": [],
    "commands": [],
    "permissions": {},
    "auth": { "token": "<gateway_token>" },
    "locale": "en-US",
    "userAgent": "openclaw-webchat-custom/1.0.0",
    "device": {
      "id": "<device_id>",
      "publicKey": "<base64url_ed25519_pubkey>",
      "signature": "<base64url_signature>",
      "signedAt": 1709500000000,
      "nonce": "<nonce_from_challenge>"
    }
  }
}
```

## Device Authentication (v3)

### Keypair

- Algorithm: **Ed25519**
- Library: `@noble/ed25519` v2 (vendored, pure JS)
- Key storage: `localStorage` under `wc_keypair`

### Device ID Derivation

```
device.id = base64url(SHA-256(publicKeyBytes))
```

### Signature Payload (v3)

The signature covers a JSON payload:

```json
{
  "version": 3,
  "deviceId": "<device_id>",
  "publicKey": "<base64url_pubkey>",
  "clientId": "webchat",
  "platform": "web",
  "deviceFamily": "browser",
  "role": "operator",
  "scopes": ["operator.read", "operator.write"],
  "token": "<gateway_token>",
  "nonce": "<challenge_nonce>",
  "signedAt": 1709500000000
}
```

Signed with: `Ed25519.sign(UTF8(JSON.stringify(payload)), privateKey)`

### Constraints

- `scopes` in signed payload **must exactly match** `scopes` in ConnectParams
- `signedAt` must be within **2 minutes** of server clock
- `nonce` must be the exact string from `connect.challenge`
- `device.id` must equal `base64url(SHA-256(publicKey))` — server re-derives and rejects mismatches

## Chat Methods

### Send Message

```json
{
  "type": "req",
  "id": "<uuid>",
  "method": "chat.send",
  "params": {
    "sessionKey": "agent:main:main",
    "message": "Hello!"
  }
}
```

### Send Message with Image

```json
{
  "type": "req",
  "id": "<uuid>",
  "method": "chat.send",
  "params": {
    "sessionKey": "agent:main:main",
    "message": "Look at this",
    "attachments": [{
      "name": "photo.png",
      "content": "<base64_data>",
      "encoding": "base64",
      "mimeType": "image/png"
    }]
  }
}
```

### Load History

```json
{
  "type": "req",
  "id": "<uuid>",
  "method": "chat.history",
  "params": {
    "sessionKey": "agent:main:main",
    "limit": 50
  }
}
```

## Server Events

| Event | Payload | Action |
|-------|---------|--------|
| `connect.challenge` | `{ nonce, ts }` | Sign and send ConnectParams |
| `chat.message` | `{ role, content, timestamp, attachments? }` | Render in UI |
| `chat.typing` | `{ sessionKey }` | Show typing indicator |
| `exec.approval.requested` | `{ ... }` | Show approval UI (Phase 2) |

## Error Codes

| WS Code | Detail | Meaning |
|---------|--------|---------|
| 1008 | `DEVICE_AUTH_NONCE_REQUIRED` | Nonce missing from device params |
| 1008 | `DEVICE_AUTH_NONCE_MISMATCH` | Wrong nonce value |
| 1008 | `DEVICE_AUTH_SIGNATURE_INVALID` | Signature verification failed |
| 1008 | `DEVICE_AUTH_SIGNATURE_EXPIRED` | signedAt older than 2 minutes |
| 1008 | `DEVICE_AUTH_DEVICE_ID_MISMATCH` | device.id doesn't match pubkey fingerprint |
| 1008 | `DEVICE_AUTH_PUBLIC_KEY_INVALID` | Malformed public key |
| 1000 | — | Normal close |

## Reconnect Strategy

Exponential backoff: `[1s, 2s, 4s, 8s, 16s, 30s]` — caps at 30 seconds.
Do not reconnect on code `1000` (intentional close).
