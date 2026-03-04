#!/usr/bin/env bash
set -euo pipefail

INSTALL_DIR="/var/www/webchat-custom"

echo "🦞 OpenClaw WebChat Custom by CRP.gi — Installer"

# 1. Check OpenClaw
if ! command -v openclaw &>/dev/null; then
  echo "❌ OpenClaw not found: https://openclaw.ai"; exit 1
fi

# 2. Find gateway token
GATEWAY_TOKEN=""

# Try openclaw.json
GATEWAY_TOKEN=$(python3 -c "
import json,os
try:
  d=json.load(open(os.path.expanduser('~/.openclaw/openclaw.json')))
  print(d.get('gateway',{}).get('auth',{}).get('token',''))
except: pass
" 2>/dev/null || echo "")

# Try state file
[[ -z "$GATEWAY_TOKEN" ]] && GATEWAY_TOKEN=$(cat ~/.openclaw/gateway.token 2>/dev/null || echo "")

# Try env
[[ -z "$GATEWAY_TOKEN" ]] && GATEWAY_TOKEN="${OPENCLAW_GATEWAY_TOKEN:-}"

# Prompt
if [[ -z "$GATEWAY_TOKEN" ]]; then
  echo "⚠️  Token not found automatically."
  echo "   Find it: browser DevTools → Application → LocalStorage → 'token'"
  echo "   Or run: openclaw doctor --generate-gateway-token"
  read -rp "Paste your gateway token: " GATEWAY_TOKEN
fi

echo "✅ Token: ${GATEWAY_TOKEN:0:8}..."

# 3. Gateway URL
read -rp "Gateway WebSocket URL [wss://localhost:18789]: " GATEWAY_URL
GATEWAY_URL="${GATEWAY_URL:-wss://localhost:18789}"

# 4. Install files
sudo mkdir -p "$INSTALL_DIR"
sudo cp template/index.html template/app.js template/config.example.js "$INSTALL_DIR/"
sudo cp -r lib/ "$INSTALL_DIR/lib/"

# 5. Write config.js
sudo tee "$INSTALL_DIR/config.js" > /dev/null <<CONFIG
export const GATEWAY_TOKEN = '${GATEWAY_TOKEN}';
export const GATEWAY_WS_URL = '${GATEWAY_URL}';
export const SESSION_KEY = 'agent:main:main';
export const APP_VERSION = '1.0.0';
CONFIG
sudo chmod 640 "$INSTALL_DIR/config.js"

echo ""
echo "✅ Installed to $INSTALL_DIR"
echo "📋 Add to your Caddyfile (see examples/Caddyfile) then: sudo systemctl reload caddy"
echo "🦞 Open https://your-domain/webchat"
