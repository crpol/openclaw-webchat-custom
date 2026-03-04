# Security Considerations

## Gateway Token

The gateway token (`GATEWAY_TOKEN` in `config.js`) grants access to your OpenClaw gateway. It should be treated as a secret.

- **`config.js` is git-ignored** — never commit it to version control
- Set restrictive file permissions: `chmod 640 config.js`
- The token is sent over the WebSocket connection during the handshake — always use **WSS (TLS)** in production
- Rotate the token if it is ever exposed: `openclaw doctor --generate-gateway-token`

## Ed25519 Keypair

The device keypair (private key, public key, and derived device ID) is stored in the browser's `localStorage` under the key `wc_keypair`.

- **Same-origin policy** restricts access to scripts loaded from the same origin
- The private key never leaves the browser — it is only used to sign handshake payloads locally
- Clearing browser data will delete the keypair, requiring a new device pairing on the next connect
- If compromise is suspected, clear `localStorage` and the gateway will generate a new device identity

## Device Token

After successful device pairing, the server issues a `deviceToken` stored in `localStorage` under `wc_device_token`.

- This token allows reconnection without re-pairing
- It is scoped to the specific device identity (public key fingerprint)
- Clear it along with the keypair if rotating device credentials

## Transport Security

- **Always use WSS** — the `GATEWAY_WS_URL` should start with `wss://`
- Deploy behind an HTTPS reverse proxy (Caddy with automatic TLS, or nginx with Let's Encrypt)
- The gateway rejects signatures older than **2 minutes** to prevent replay attacks
- Each handshake uses a unique server-generated nonce

## XSS Prevention

- All markdown output is sanitized before rendering:
  - `<script>`, `<iframe>`, `<object>`, `<embed>`, `<form>`, `<style>`, `<link>`, `<meta>` tags are stripped
  - `on*` event handler attributes are removed
  - `javascript:` URIs in `href` attributes are removed
- User input is escaped when markdown rendering is not available

## Content Security Policy

For additional protection, configure CSP headers in your reverse proxy:

```
Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; connect-src wss://your-domain.com; img-src 'self' data:;
```

Caddy example:

```caddyfile
handle /webchat* {
    header Content-Security-Policy "default-src 'self'; script-src 'self' https://cdn.jsdelivr.net https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; connect-src wss://your-domain.com; img-src 'self' data:;"
    uri strip_prefix /webchat
    root * /var/www/webchat-custom
    file_server
}
```

## Reporting Vulnerabilities

If you discover a security issue, please report it privately at [cesar@crp.gi](mailto:cesar@crp.gi).
