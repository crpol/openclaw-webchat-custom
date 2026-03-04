# OpenClaw WebChat Custom

Lightweight, chat-only web UI for the [OpenClaw](https://openclaw.ai) gateway. A community skill published on [ClawHub](https://clawhub.ai) as an alternative to the full Control UI.

Built by [CRP.gi](https://crp.gi) / Cesar Rosa.

## Features

- **Protocol v3** — Ed25519 device authentication, full handshake
- **Image upload** — JPG, PNG, GIF, WEBP (5 MB limit) with thumbnail preview
- **Auto-reconnect** — Exponential backoff (1s to 30s)
- **Markdown** — Rendered with [marked.js](https://marked.js.org/), syntax highlighting via [highlight.js](https://highlightjs.org/)
- **Themes** — Dark (default) and light, persisted in localStorage
- **Mobile-first** — Responsive layout, touch-friendly
- **Zero build tools** — Vanilla JS, ES6 modules, no npm at runtime
- **Tiny** — Under 50 KB (excluding vendored Ed25519 library)

## Quick Install

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/crp-gi/openclaw-webchat-custom/main/install.sh)
```

The installer will:
1. Detect your gateway token automatically (or prompt you)
2. Ask for your gateway WebSocket URL
3. Copy files to `/var/www/webchat-custom/`
4. Write `config.js` with your credentials

## Manual Install

```bash
git clone https://github.com/crp-gi/openclaw-webchat-custom.git
cd openclaw-webchat-custom

sudo mkdir -p /var/www/webchat-custom
sudo cp template/index.html template/app.js template/config.example.js /var/www/webchat-custom/
sudo cp -r lib/ /var/www/webchat-custom/lib/

# Create config.js with your actual values
sudo cp /var/www/webchat-custom/config.example.js /var/www/webchat-custom/config.js
sudo nano /var/www/webchat-custom/config.js
```

## Reverse Proxy

Add a route to serve the webchat behind your existing HTTPS setup.

**Caddy** — append inside your site block:

```caddyfile
handle /webchat* {
    uri strip_prefix /webchat
    root * /var/www/webchat-custom
    file_server
}
```

**nginx** — see [`examples/nginx.conf`](examples/nginx.conf)

Then reload your proxy:

```bash
sudo systemctl reload caddy   # or nginx
```

## Requirements

- OpenClaw 2026.x+ with a running gateway
- HTTPS reverse proxy (Caddy or nginx)
- Gateway auth token

## File Structure

```
template/
  index.html          Main UI (single file, all CSS inline)
  app.js              WebSocket logic + Ed25519 crypto
  config.js           Your credentials (git-ignored)
  config.example.js   Placeholder (safe to commit)
lib/
  noble-ed25519.js    Vendored Ed25519 library
examples/
  Caddyfile           Caddy reverse proxy config
  nginx.conf          nginx alternative
docs/
  SECURITY.md         Security considerations
  PROTOCOL.md         Protocol reference
```

## Security

- **Gateway token** is stored in `config.js` which is git-ignored and should have restricted file permissions (`640`)
- **Ed25519 keypair** is stored in `localStorage` — the browser's same-origin sandbox protects it
- **All connections** must use WSS (TLS) in production
- **Markdown output** is sanitized to prevent XSS

See [`docs/SECURITY.md`](docs/SECURITY.md) for more details.

## Screenshots

<!-- Add screenshots here after deployment -->

## License

MIT — see [LICENSE](LICENSE)

## Credits

- [noble-ed25519](https://github.com/paulmillr/noble-ed25519) by Paul Miller (MIT)
- [marked.js](https://marked.js.org/) (MIT)
- [highlight.js](https://highlightjs.org/) (BSD-3-Clause)
