---
name: openclaw-webchat-custom
description: Lightweight chat-only web UI for the OpenClaw gateway. Alternative to Control UI. Vanilla JS, no build tools, <50KB, dark/light themes, image upload, auto-reconnect.
version: 1.0.0
author: crp-gi
metadata:
  openclaw:
    requires:
      bins:
        - curl
        - bash
        - python3
    homepage: https://github.com/crp-gi/openclaw-webchat-custom
    emoji: "🦞"
---

# openclaw-webchat-custom

Lightweight, chat-only web interface for your OpenClaw gateway. Built by CRP.gi.

## Install

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/crp-gi/openclaw-webchat-custom/main/install.sh)
```

## Requirements

- OpenClaw 2026.x+, running gateway, HTTPS reverse proxy, gateway auth token

## Features

- WS protocol v3 + Ed25519 device auth
- Image upload (JPG, PNG, GIF, WEBP up to 5 MB)
- Auto-reconnect with exponential backoff
- Markdown rendering + syntax highlighting
- Dark/light theme toggle
- Mobile-responsive layout
- Under 50 KB (excluding vendored Ed25519 library)
