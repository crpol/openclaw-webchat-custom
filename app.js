/**
 * OpenClaw WebChat Custom — app.js
 * WebSocket client with Ed25519 device authentication (protocol v3).
 *
 * @module app
 * @author CRP.gi / Cesar Rosa <cesar@crp.gi>
 * @license MIT
 */

import { getPublicKeyAsync, signAsync, utils as edUtils } from './lib/noble-ed25519.js';
import { GATEWAY_WS_URL, SESSION_KEY, APP_VERSION } from './config.js';

// ---------------------------------------------------------------------------
// Gateway token — set at runtime via modal or sessionStorage
// ---------------------------------------------------------------------------

/** @type {string} Gateway authentication token (entered by user) */
let gatewayToken = sessionStorage.getItem('wc_gateway_token') || '';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** @type {string} Client identifier registered in GATEWAY_CLIENT_ID_SET */
const CLIENT_ID = 'webchat';

/** @type {number[]} Reconnect backoff delays in milliseconds */
const BACKOFF = [1000, 2000, 4000, 8000, 16000, 30000];

/** @type {string} localStorage key for the Ed25519 keypair */
const KP_STORAGE_KEY = 'wc_keypair';

/** @type {string} localStorage key for the device token (post-pairing) */
const DEVICE_TOKEN_KEY = 'wc_device_token';

/** @type {number} Maximum image upload size in bytes (5 MB) */
const MAX_IMAGE_SIZE = 5 * 1024 * 1024;

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

/** @type {WebSocket|null} Active WebSocket connection */
let ws = null;

/** @type {number} Current reconnect attempt counter */
let reconnectAttempt = 0;

/** @type {boolean} Whether we are intentionally closing the connection */
let intentionalClose = false;

/** @type {Map<string, {resolve: Function, reject: Function}>} Pending request callbacks */
const pendingRequests = new Map();

/** @type {Object|null} Cached keypair {privateKey, publicKey, deviceId} */
let keypair = null;

// ---------------------------------------------------------------------------
// Streaming state
// ---------------------------------------------------------------------------

/**
 * Tracks active streaming runs.
 * Key: runId, Value: { bubble: HTMLElement, contentDiv: HTMLElement, text: string }
 * @type {Map<string, {bubble: HTMLElement, contentDiv: HTMLElement, text: string}>}
 */
const activeStreams = new Map();

// ---------------------------------------------------------------------------
// Utility — hex / base64url conversion
// ---------------------------------------------------------------------------

/**
 * Convert a Uint8Array to a hex string.
 * @param {Uint8Array} buf - Byte array
 * @returns {string} Hex-encoded string
 */
function bufToHex(buf) {
  return Array.from(buf).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Convert a hex string to a Uint8Array.
 * @param {string} hex - Hex-encoded string
 * @returns {Uint8Array} Byte array
 */
function hexToBuf(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.substring(i, i + 2), 16);
  }
  return bytes;
}

/**
 * Convert a Uint8Array to a base64url-encoded string (no padding).
 * @param {Uint8Array} buf - Byte array
 * @returns {string} Base64url string
 */
function bufToBase64url(buf) {
  return btoa(String.fromCharCode(...buf))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=/g, '');
}

// ---------------------------------------------------------------------------
// Crypto — Ed25519 keypair + device identity
// ---------------------------------------------------------------------------

/**
 * Derive the device ID from the public key.
 * device.id = SHA-256 fingerprint of publicKey bytes, base64url-encoded.
 * @param {Uint8Array} publicKeyBytes - 32-byte Ed25519 public key
 * @returns {Promise<string>} Base64url-encoded device ID
 */
async function deriveDeviceId(publicKeyBytes) {
  const hash = await crypto.subtle.digest('SHA-256', publicKeyBytes);
  return Array.from(new Uint8Array(hash)).map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Load or generate an Ed25519 keypair.
 * Persists in localStorage under {@link KP_STORAGE_KEY}.
 * @returns {Promise<{privateKey: Uint8Array, publicKey: Uint8Array, deviceId: string}>}
 */
async function getOrCreateKeypair() {
  if (keypair) return keypair;

  const stored = localStorage.getItem(KP_STORAGE_KEY);
  if (stored) {
    try {
      const parsed = JSON.parse(stored);
      keypair = {
        privateKey: hexToBuf(parsed.privateKey),
        publicKey: hexToBuf(parsed.publicKey),
        deviceId: parsed.deviceId
      };
      return keypair;
    } catch {
      localStorage.removeItem(KP_STORAGE_KEY);
    }
  }

  const privateKey = edUtils.randomPrivateKey();
  const publicKey = await getPublicKeyAsync(privateKey);
  const deviceId = await deriveDeviceId(publicKey);

  localStorage.setItem(KP_STORAGE_KEY, JSON.stringify({
    privateKey: bufToHex(privateKey),
    publicKey: bufToHex(publicKey),
    deviceId
  }));

  keypair = { privateKey, publicKey, deviceId };
  return keypair;
}

/**
 * Clear stored keypair and force regeneration on next connect.
 */
function clearKeypair() {
  localStorage.removeItem(KP_STORAGE_KEY);
  localStorage.removeItem(DEVICE_TOKEN_KEY);
  keypair = null;
}

// ---------------------------------------------------------------------------
// Crypto — v3 device signature
// ---------------------------------------------------------------------------

/**
 * Build a v3 device signature for the connect handshake.
 *
 * @param {Object} opts
 * @param {Uint8Array} opts.privateKey - Ed25519 private key (32 bytes)
 * @param {Uint8Array} opts.publicKey  - Ed25519 public key (32 bytes)
 * @param {string}     opts.deviceId   - Derived device ID
 * @param {string}     opts.nonce      - Nonce from connect.challenge
 * @param {number}     opts.signedAt   - Date.now() timestamp
 * @returns {Promise<string>} Base64url-encoded Ed25519 signature
 */
async function buildDeviceSignature({ privateKey, publicKey, deviceId, nonce, signedAt }) {
  // v2 pipe-delimited payload (nonce appended for remote clients)
  // format: v2|deviceId|clientId|clientMode|role|scopes|signedAtMs|token|nonce
  const scopes = 'operator.read,operator.write';
  const payload = [
    'v2',
    deviceId,
    CLIENT_ID,
    'webchat',
    'operator',
    scopes,
    String(signedAt),
    gatewayToken,
    nonce
  ].join('|');

  const msgBytes = new TextEncoder().encode(payload);
  const sig = await signAsync(msgBytes, privateKey);
  return bufToBase64url(sig);
}

// ---------------------------------------------------------------------------
// WebSocket — send helpers
// ---------------------------------------------------------------------------

/**
 * Send a JSON-RPC-style request over WebSocket and return a promise for the response.
 *
 * @param {string} method - RPC method name
 * @param {Object} params - Method parameters
 * @returns {Promise<Object>} Resolved with the response payload
 */
function sendRequest(method, params) {
  return new Promise((resolve, reject) => {
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      reject(new Error('WebSocket not connected'));
      return;
    }

    const id = crypto.randomUUID();
    pendingRequests.set(id, { resolve, reject });

    ws.send(JSON.stringify({
      type: 'req',
      id,
      method,
      params
    }));

    // Timeout after 30 seconds
    setTimeout(() => {
      if (pendingRequests.has(id)) {
        pendingRequests.delete(id);
        reject(new Error(`Request ${method} timed out`));
      }
    }, 30000);
  });
}

/**
 * Send a chat message (text and/or image attachment).
 *
 * @param {string} message - Message text
 * @param {Object|null} [attachment] - Optional attachment {name, content, mimeType}
 * @returns {Promise<Object>} Server response payload
 */
async function sendChatMessage(message, attachment = null) {
  const params = { sessionKey: SESSION_KEY, message, deliver: true, idempotencyKey: crypto.randomUUID() };

  if (attachment) {
    params.attachments = [{
      name: attachment.name,
      content: attachment.content,
      encoding: 'base64',
      mimeType: attachment.mimeType
    }];
  }

  return sendRequest('chat.send', params);
}

/**
 * Request chat history from the server.
 *
 * @param {number} [limit=50] - Maximum number of messages to retrieve
 * @returns {Promise<Object>} Server response with message history
 */
async function loadChatHistory(limit = 50) {
  return sendRequest('chat.history', { sessionKey: SESSION_KEY, limit });
}

// ---------------------------------------------------------------------------
// WebSocket — handshake
// ---------------------------------------------------------------------------

/**
 * Handle the connect.challenge event: sign and send ConnectParams.
 *
 * @param {string} nonce - Challenge nonce from the server
 */
async function handleChallenge(nonce) {
  const connectParams = {
    type: 'req',
    id: crypto.randomUUID(),
    method: 'connect',
    params: {
      minProtocol: 3,
      maxProtocol: 3,
      client: {
        id: CLIENT_ID,
        version: APP_VERSION,
        platform: 'web',
        mode: 'webchat'
      },
      role: 'operator',
      scopes: ['operator.read', 'operator.write'],
      caps: [],
      commands: [],
      permissions: {},
      auth: { token: gatewayToken },
      locale: navigator.language || 'en-US',
      userAgent: `openclaw-webchat-custom/${APP_VERSION}`
    }
  };

  // Track the connect request for response handling
  pendingRequests.set(connectParams.id, {
    resolve: (payload) => handleConnectSuccess(payload),
    reject: (err) => handleConnectError(err)
  });

  ws.send(JSON.stringify(connectParams));
}

/**
 * Handle a successful connect (hello-ok) response.
 * Persists the device token and loads chat history.
 *
 * @param {Object} payload - hello-ok response payload
 */
async function handleConnectSuccess(payload) {
  reconnectAttempt = 0;
  updateConnectionStatus('connected');

  // Hide token modal and enable chat input
  hideTokenModal();
  if (messageInput) messageInput.disabled = false;
  if (sendButton) sendButton.disabled = false;
  if (messageInput) messageInput.focus();

  // Persist device token for future reconnects
  if (payload?.auth?.deviceToken) {
    localStorage.setItem(DEVICE_TOKEN_KEY, payload.auth.deviceToken);
  }

  // Load chat history
  try {
    const historyRes = await loadChatHistory();
    if (historyRes?.messages) {
      renderHistory(historyRes.messages);
    }
  } catch (err) {
    console.warn('Failed to load chat history:', err);
  }
}

/**
 * Handle a failed connect response.
 *
 * @param {Object} err - Error object from server
 */
function handleConnectError(err) {
  console.error('Connect failed:', err);
  updateConnectionStatus('error');

  // Show error in modal — token was likely invalid
  const msg = err?.message || err?.code || 'Authentication failed';
  showTokenError(msg);
  showTokenModal();

  // Clear bad token so user must re-enter
  gatewayToken = '';
  sessionStorage.removeItem('wc_gateway_token');

  // Close the failed connection
  if (ws) {
    intentionalClose = true;
    ws.close(4008, 'connect failed');
    ws = null;
  }
}

// ---------------------------------------------------------------------------
// Chat event handler (streaming protocol)
// ---------------------------------------------------------------------------

/**
 * Handle a "chat" event from the gateway.
 *
 * ChatEvent payload shape:
 *   { runId, sessionKey, seq, state, message?, errorMessage?, usage?, stopReason? }
 *
 * States:
 *   - "delta"   → streaming text chunk (accumulate and render live)
 *   - "final"   → complete assistant message (render or finalize stream)
 *   - "aborted" → run was cancelled
 *   - "error"   → run failed
 *
 * @param {Object} payload - ChatEvent from the gateway
 */
function handleChatEvent(payload) {
  const { runId, sessionKey, state, message, errorMessage } = payload;

  // Session filter: only render events for OUR session.
  // Gateway broadcasts to all clients (known issue #32579).
  // Use includes() because gateway prefixes sessionKey as "agent:<agentId>:<key>".
  if (sessionKey && !sessionKey.includes(SESSION_KEY)) {
    return;
  }

  switch (state) {
    case 'delta':
      handleStreamDelta(runId, message);
      break;

    case 'final':
      handleStreamFinal(runId, message);
      break;

    case 'aborted':
      handleStreamAborted(runId);
      break;

    case 'error':
      handleStreamError(runId, errorMessage);
      break;

    default:
      console.debug('Unknown chat event state:', state, payload);
  }
}

/**
 * Handle a streaming delta — accumulate text and update the live bubble.
 *
 * @param {string} runId - Agent run identifier
 * @param {*} message - Delta content from the gateway
 */
function handleStreamDelta(runId, message) {
  if (!chatContainer) return;

  // Extract delta text from the message payload
  const deltaText = extractTextFromMessage(message);
  if (!deltaText) return;

  let stream = activeStreams.get(runId);

  if (!stream) {
    // First delta for this run — hide typing indicator and create streaming bubble
    hideTypingIndicator();
    // Create a new streaming bubble
    const bubble = document.createElement('div');
    bubble.className = 'message message-assistant streaming';
    bubble.dataset.runId = runId;

    const contentDiv = document.createElement('div');
    contentDiv.className = 'message-content';
    bubble.appendChild(contentDiv);

    if (typingIndicator && typingIndicator.parentNode === chatContainer) {
      chatContainer.insertBefore(bubble, typingIndicator);
    } else {
      chatContainer.appendChild(bubble);
    }

    stream = { bubble, contentDiv, text: '' };
    activeStreams.set(runId, stream);
  }

  // Replace text — gateway sends full cumulative text in each delta, not incremental chunks
  stream.text = deltaText;

  // Render with markdown if available
  if (typeof marked !== 'undefined') {
    try {
      stream.contentDiv.innerHTML = sanitizeHTML(marked.parse(stream.text));
    } catch {
      stream.contentDiv.textContent = stream.text;
    }
  } else {
    stream.contentDiv.textContent = stream.text;
  }

  // Syntax highlighting for code blocks
  if (typeof hljs !== 'undefined') {
    stream.contentDiv.querySelectorAll('pre code').forEach(block => {
      hljs.highlightElement(block);
    });
  }

  scrollToBottom();
}

/**
 * Handle a final chat event — finalize or render the complete message.
 *
 * @param {string} runId - Agent run identifier
 * @param {*} message - Complete message from the gateway
 */
function handleStreamFinal(runId, message) {
  hideTypingIndicator();

  const stream = activeStreams.get(runId);

  if (stream) {
    // We already have a streaming bubble — finalize it
    stream.bubble.classList.remove('streaming');

    // If the final message has content, use it (it's the complete version)
    const finalText = extractTextFromMessage(message);
    if (finalText) {
      stream.text = finalText;
      if (typeof marked !== 'undefined') {
        try {
          stream.contentDiv.innerHTML = sanitizeHTML(marked.parse(finalText));
        } catch {
          stream.contentDiv.textContent = finalText;
        }
      } else {
        stream.contentDiv.textContent = finalText;
      }

      if (typeof hljs !== 'undefined') {
        stream.contentDiv.querySelectorAll('pre code').forEach(block => {
          hljs.highlightElement(block);
        });
      }
    }

    // Add timestamp
    const timeEl = document.createElement('span');
    timeEl.className = 'message-time';
    timeEl.textContent = new Date().toLocaleTimeString();
    stream.bubble.appendChild(timeEl);

    activeStreams.delete(runId);
    scrollToBottom();
  } else {
    // No streaming bubble exists — render the final message directly
    // (this can happen if deltas were empty or skipped)
    if (message) {
      renderMessage({
        role: 'assistant',
        content: extractTextFromMessage(message) || '',
        timestamp: new Date().toISOString()
      });
    }
  }
}

/**
 * Handle an aborted run — remove the streaming bubble or show notice.
 *
 * @param {string} runId - Agent run identifier
 */
function handleStreamAborted(runId) {
  hideTypingIndicator();
  const stream = activeStreams.get(runId);
  if (stream) {
    stream.bubble.classList.remove('streaming');
    stream.bubble.classList.add('message-aborted');
    if (!stream.text) {
      stream.contentDiv.textContent = '(response aborted)';
    }
    activeStreams.delete(runId);
  }
}

/**
 * Handle a chat error — show error in the stream bubble or as notification.
 *
 * @param {string} runId - Agent run identifier
 * @param {string} [errorMessage] - Error description from the gateway
 */
function handleStreamError(runId, errorMessage) {
  hideTypingIndicator();
  const stream = activeStreams.get(runId);
  if (stream) {
    stream.bubble.classList.remove('streaming');
    stream.bubble.classList.add('message-error');
    if (!stream.text) {
      stream.contentDiv.textContent = errorMessage || 'An error occurred';
    }
    activeStreams.delete(runId);
  } else {
    showNotification(errorMessage || 'Chat error occurred');
  }
}

/**
 * Extract plain text from various message payload formats.
 * The gateway may send message as:
 *   - A string
 *   - An object with { content: string | Array<{type, text}> }
 *   - An object with { text: string }
 *   - An array of content blocks [{type: "text", text: "..."}]
 *
 * @param {*} message - Message payload in any supported format
 * @returns {string} Extracted text content
 */
function extractTextFromMessage(message) {
  if (!message) return '';

  // String directly
  if (typeof message === 'string') return message;

  // Array of content blocks (Anthropic format)
  if (Array.isArray(message)) {
    return message
      .filter(b => b && b.type === 'text')
      .map(b => b.text || '')
      .join('\n');
  }

  // Object with content field
  if (message.content) {
    if (typeof message.content === 'string') return message.content;
    if (Array.isArray(message.content)) {
      return message.content
        .filter(b => b && b.type === 'text')
        .map(b => b.text || '')
        .join('\n');
    }
  }

  // Object with text or body field
  if (message.text) return message.text;
  if (message.body) return message.body;

  return '';
}

// ---------------------------------------------------------------------------
// WebSocket — message router
// ---------------------------------------------------------------------------

/**
 * Route incoming WebSocket messages to the appropriate handler.
 *
 * @param {MessageEvent} event - WebSocket message event
 */
function handleMessage(event) {
  let msg;
  try {
    msg = JSON.parse(event.data);
  } catch {
    console.warn('Non-JSON message received:', event.data);
    return;
  }

  // Response to a pending request
  if (msg.type === 'res' && msg.id && pendingRequests.has(msg.id)) {
    const { resolve, reject } = pendingRequests.get(msg.id);
    pendingRequests.delete(msg.id);

    if (msg.ok === false || msg.error) {
      reject(msg.error || new Error('Request failed'));
    } else {
      resolve(msg.payload || {});
    }
    return;
  }

  // Server-initiated event
  if (msg.type === 'event') {
    switch (msg.event) {
      case 'connect.challenge':
        handleChallenge(msg.payload.nonce);
        break;

      // *** FIX: Gateway emits "chat" not "chat.message" ***
      // See: src/gateway/server-chat.ts — broadcast("chat", payload)
      // Payload: ChatEvent { runId, sessionKey, seq, state, message, ... }
      case 'chat':
        handleChatEvent(msg.payload);
        break;

      case 'chat.typing':
        showTypingIndicator(msg.payload);
        break;
      case 'exec.approval.requested':
        // Phase 2 — placeholder
        console.info('Approval requested:', msg.payload);
        break;
      default:
        console.debug('Unhandled event:', msg.event, msg.payload);
    }
    return;
  }
}

// ---------------------------------------------------------------------------
// WebSocket — connection management + reconnect
// ---------------------------------------------------------------------------

/**
 * Establish a WebSocket connection with exponential backoff reconnect.
 *
 * @param {number} [attempt=0] - Current reconnect attempt (for backoff calculation)
 */
async function connect(attempt = 0) {
  intentionalClose = false;
  reconnectAttempt = attempt;
  updateConnectionStatus('connecting');

  // Clear any leftover streaming state from previous connection
  activeStreams.clear();

  try {
    const thisWs = new WebSocket(GATEWAY_WS_URL);
    ws = thisWs;

    thisWs.onopen = () => {
      // Wait for connect.challenge from server — don't send anything yet
    };

    thisWs.onclose = (e) => {
      // Only process if this is still the active connection
      // (prevents stale onclose from clearing a new connection's state)
      if (ws !== thisWs) return;

      updateConnectionStatus('disconnected');
      pendingRequests.forEach(({ reject }) => reject(new Error('Connection closed')));
      pendingRequests.clear();
      activeStreams.clear();

      if (!intentionalClose && e.code !== 1000 && gatewayToken) {
        const delay = BACKOFF[Math.min(attempt, BACKOFF.length - 1)];
        setTimeout(() => connect(attempt + 1), delay);
      }
    };

    thisWs.onerror = () => {
      if (ws === thisWs) updateConnectionStatus('error');
    };

    thisWs.onmessage = handleMessage;
  } catch {
    const delay = BACKOFF[Math.min(attempt, BACKOFF.length - 1)];
    setTimeout(() => connect(attempt + 1), delay);
  }
}

/**
 * Gracefully disconnect from the WebSocket server.
 */
function disconnect() {
  intentionalClose = true;
  if (ws) {
    ws.close(1000, 'User disconnect');
    ws = null;
  }
}

// ---------------------------------------------------------------------------
// Error code handling (Section 15)
// ---------------------------------------------------------------------------

/**
 * Map a WebSocket close code + detail to a user-friendly message and action.
 *
 * @param {number} code - WebSocket close code
 * @param {string} reason - Close reason / detail string
 * @returns {{message: string, action: string}} UI message and recovery action
 */
function mapCloseError(code, reason) {
  if (code !== 1008) {
    return { message: 'Connection lost', action: 'reconnect' };
  }

  switch (reason) {
    case 'DEVICE_AUTH_NONCE_REQUIRED':
      return { message: 'Auth error — refreshing', action: 'reconnect' };
    case 'DEVICE_AUTH_NONCE_MISMATCH':
      return { message: 'Auth error — retrying', action: 'reconnect' };
    case 'DEVICE_AUTH_SIGNATURE_INVALID':
      return { message: 'Auth error — regenerating keys', action: 'clear_and_reconnect' };
    case 'DEVICE_AUTH_SIGNATURE_EXPIRED':
      return { message: 'Clock skew — check system time', action: 'show_error' };
    case 'DEVICE_AUTH_DEVICE_ID_MISMATCH':
      return { message: 'Key error — regenerating', action: 'clear_and_reconnect' };
    case 'DEVICE_AUTH_PUBLIC_KEY_INVALID':
      return { message: 'Key format error — regenerating', action: 'clear_and_reconnect' };
    default:
      return { message: `Server rejected: ${reason}`, action: 'reconnect' };
  }
}

// ---------------------------------------------------------------------------
// UI — DOM references (resolved on init)
// ---------------------------------------------------------------------------

/** @type {HTMLElement} */
let chatContainer;
/** @type {HTMLInputElement} */
let messageInput;
/** @type {HTMLButtonElement} */
let sendButton;
/** @type {HTMLElement} */
let statusDot;
/** @type {HTMLElement} */
let typingIndicator;
/** @type {HTMLButtonElement} */
let themeToggle;
/** @type {HTMLButtonElement} */
let attachButton;
/** @type {HTMLInputElement} */
let fileInput;
/** @type {HTMLElement} */
let imagePreview;
/** @type {HTMLElement} */
let previewContainer;

/** @type {{name: string, content: string, mimeType: string}|null} Staged image attachment */
let stagedAttachment = null;

// ---------------------------------------------------------------------------
// UI — connection status
// ---------------------------------------------------------------------------

/**
 * Update the connection status indicator dot.
 *
 * @param {'connected'|'connecting'|'disconnected'|'error'} status
 */
function updateConnectionStatus(status) {
  if (!statusDot) return;
  statusDot.className = 'status-dot status-' + status;
  statusDot.title =
    status === 'connected' ? 'Connected' :
    status === 'connecting' ? 'Connecting...' :
    status === 'error' ? 'Connection error' :
    'Disconnected';
}

// ---------------------------------------------------------------------------
// UI — theme toggle
// ---------------------------------------------------------------------------

/**
 * Toggle between dark and light themes. Persisted in localStorage.
 */
function toggleTheme() {
  const html = document.documentElement;
  const isDark = html.getAttribute('data-theme') === 'dark';
  const newTheme = isDark ? 'light' : 'dark';
  html.setAttribute('data-theme', newTheme);
  localStorage.setItem('wc_theme', newTheme);
  if (themeToggle) {
    themeToggle.textContent = newTheme === 'dark' ? '\u2600\uFE0F' : '\uD83C\uDF19';
    themeToggle.setAttribute('aria-label', `Switch to ${isDark ? 'dark' : 'light'} theme`);
  }
}

/**
 * Apply the saved theme preference on load.
 */
function applySavedTheme() {
  const saved = localStorage.getItem('wc_theme') || 'dark';
  document.documentElement.setAttribute('data-theme', saved);
  if (themeToggle) {
    themeToggle.textContent = saved === 'dark' ? '\u2600\uFE0F' : '\uD83C\uDF19';
  }
}

// ---------------------------------------------------------------------------
// UI — message rendering
// ---------------------------------------------------------------------------

/**
 * Sanitize HTML to prevent XSS — strip dangerous tags and attributes.
 *
 * @param {string} html - Raw HTML string
 * @returns {string} Sanitized HTML
 */
function sanitizeHTML(html) {
  const div = document.createElement('div');
  div.innerHTML = html;

  // Remove dangerous elements
  const dangerous = div.querySelectorAll('script, iframe, object, embed, form, style, link, meta');
  dangerous.forEach(el => el.remove());

  // Remove event handler attributes from all elements
  div.querySelectorAll('*').forEach(el => {
    for (const attr of [...el.attributes]) {
      if (attr.name.startsWith('on') || attr.name === 'srcdoc' || attr.name === 'formaction') {
        el.removeAttribute(attr.name);
      }
      if (attr.name === 'href' && attr.value.trim().toLowerCase().startsWith('javascript:')) {
        el.removeAttribute(attr.name);
      }
    }
  });

  // Make all links open in new tab
  div.querySelectorAll('a[href]').forEach(a => {
    a.setAttribute('target', '_blank');
    a.setAttribute('rel', 'noopener noreferrer');
  });

  return div.innerHTML;
}

/**
 * Render a single chat message in the UI.
 *
 * @param {Object} msg - Message payload from the server
 * @param {string} msg.role - "user" or "assistant"
 * @param {string} msg.content - Message text (may contain markdown)
 * @param {string} [msg.timestamp] - ISO timestamp
 * @param {Array}  [msg.attachments] - File attachments
 */
function renderMessage(msg) {
  if (!chatContainer) return;
  const wc = document.getElementById('welcome-card');
  if (wc) wc.remove();

  // Deduplicate: extract text for comparison
  let newText;
  if (Array.isArray(msg.content)) {
    newText = msg.content.filter(b => b && b.type === 'text').map(b => b.text || '').join('\n').trim();
  } else {
    newText = (msg.content || msg.text || msg.body || '').toString().trim();
  }

  // Check last message of same role — if identical content, skip
  const existingBubbles = chatContainer.querySelectorAll('.message-' + (msg.role || 'assistant'));
  if (existingBubbles.length > 0) {
    const lastBubble = existingBubbles[existingBubbles.length - 1];
    const lastText = (lastBubble.querySelector('.message-content')?.textContent || '').trim();
    if (lastText === newText && newText.length > 0) {
      return; // duplicate, skip
    }
  }

  const bubble = document.createElement('div');
  bubble.className = `message message-${msg.role || 'assistant'}`;

  // Render content with markdown if marked.js is loaded
  let contentHtml;
  let msgText;
  if (Array.isArray(msg.content)) {
    msgText = msg.content.filter(b => b && b.type === 'text').map(b => b.text || '').join('\n') || '';
  } else {
    msgText = msg.content || msg.text || msg.body || '';
  }
  if (typeof marked !== 'undefined' && msgText) {
    try {
      contentHtml = sanitizeHTML(marked.parse(msgText));
    } catch {
      contentHtml = escapeHtml(msgText);
    }
  } else {
    contentHtml = escapeHtml(msgText);
  }

  const contentDiv = document.createElement('div');
  contentDiv.className = 'message-content';

  // Only add text content if there's actual text
  if (msgText) {
    contentDiv.innerHTML = contentHtml;

    // Syntax highlighting
    if (typeof hljs !== 'undefined') {
      contentDiv.querySelectorAll('pre code').forEach(block => {
        hljs.highlightElement(block);
      });
    }
  }

  bubble.appendChild(contentDiv);

  // Timestamp
  if (msg.timestamp) {
    const timeEl = document.createElement('span');
    timeEl.className = 'message-time';
    timeEl.textContent = new Date(msg.timestamp).toLocaleTimeString();
    bubble.appendChild(timeEl);
  }

  // Attachments (image preview)
  if (msg.attachments && msg.attachments.length > 0) {
    msg.attachments.forEach(att => {
      if (att.mimeType && att.mimeType.startsWith('image/')) {
        const img = document.createElement('img');
        img.className = 'message-image';
        img.src = `data:${att.mimeType};base64,${att.content}`;
        img.alt = att.name || 'Image';
        img.loading = 'lazy';
        bubble.appendChild(img);
      }
    });
  }

  // Insert before typing indicator to keep it always at bottom (matches original webchat pattern)
  if (typingIndicator && typingIndicator.parentNode === chatContainer) {
    chatContainer.insertBefore(bubble, typingIndicator);
  } else {
    chatContainer.appendChild(bubble);
  }
  hideTypingIndicator();
  scrollToBottom();
}

/**
 * Render a batch of history messages.
 *
 * @param {Array<Object>} messages - Array of message payloads
 */
function renderHistory(messages) {
  if (!chatContainer) return;
  chatContainer.innerHTML = '';
  if (!messages || messages.length === 0) {
    const wc = document.createElement('div');
    wc.className = 'welcome-card';
    wc.id = 'welcome-card';
    wc.innerHTML = '<div class="welcome-logo"><h2>Nova \u2014 CRP AI Assistant</h2><p>How can I help you today?</p></div><div class="welcome-chips"><span class="chip" data-message="What can you help me with?">\ud83d\udca1 Capabilities</span><span class="chip" data-message="Give me a summary of today\'s tech news">\ud83d\udcf0 Today\'s News</span><span class="chip" data-message="Help me draft a professional email">\u2709\ufe0f Draft Email</span><span class="chip" data-message="Translate the following text to Spanish">\ud83c\udf10 Translate</span></div>';
    chatContainer.appendChild(wc);
    bindChipHandlers();
  }
  messages.forEach(msg => renderMessage(msg));

  // Typing indicator MUST be last child so it stays at bottom
  const ti = document.createElement('div');
  ti.id = 'typing-indicator';
  ti.innerHTML = '<span class="typing-dot"></span><span class="typing-dot"></span><span class="typing-dot"></span>';
  chatContainer.appendChild(ti);
  typingIndicator = ti;
}

/**
 * Escape HTML special characters for safe text rendering.
 *
 * @param {string} text - Raw text
 * @returns {string} HTML-escaped text
 */
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}

/**
 * Scroll the chat container to the bottom.
 */
function scrollToBottom() {
  if (chatContainer) {
    chatContainer.scrollTop = chatContainer.scrollHeight;
  }
}

// ---------------------------------------------------------------------------
// UI — typing indicator
// ---------------------------------------------------------------------------

/**
 * Show the typing indicator.
 *
 * @param {Object} [payload] - Typing event payload
 */
function showTypingIndicator(payload) {
  if (typingIndicator) {
    typingIndicator.classList.add('visible');
    scrollToBottom();
  }
}

/**
 * Hide the typing indicator.
 */
function hideTypingIndicator() {
  if (typingIndicator) {
    typingIndicator.classList.remove('visible');
  }
}

// ---------------------------------------------------------------------------
// UI — image attachment
// ---------------------------------------------------------------------------

/**
 * Handle file selection for image upload.
 * Validates type and size, creates a preview, and stages for sending.
 *
 * @param {Event} event - File input change event
 */
function handleFileSelect(event) {
  const file = event.target.files[0];
  if (!file) return;

  // Validate type
  const validTypes = ['image/jpeg', 'image/png', 'image/gif', 'image/webp'];
  if (!validTypes.includes(file.type)) {
    showNotification('Only JPG, PNG, GIF, and WEBP images are supported.');
    fileInput.value = '';
    return;
  }

  // Validate size
  if (file.size > MAX_IMAGE_SIZE) {
    showNotification('Image must be smaller than 5 MB.');
    fileInput.value = '';
    return;
  }

  const reader = new FileReader();
  reader.onload = (e) => {
    const dataUrl = e.target.result;
    // Strip data URL prefix to get raw base64
    const base64 = dataUrl.split(',')[1];

    stagedAttachment = {
      name: file.name,
      content: base64,
      mimeType: file.type
    };

    // Show preview
    if (previewContainer && imagePreview) {
      imagePreview.src = dataUrl;
      previewContainer.classList.add('visible');
    }
  };
  reader.readAsDataURL(file);
}

/**
 * Clear the staged image attachment and hide the preview.
 */
function clearAttachment() {
  stagedAttachment = null;
  if (fileInput) fileInput.value = '';
  if (previewContainer) previewContainer.classList.remove('visible');
  if (imagePreview) imagePreview.src = '';
}

// ---------------------------------------------------------------------------
// UI — notifications
// ---------------------------------------------------------------------------

/**
 * Show a temporary notification message.
 *
 * @param {string} text - Notification text
 * @param {number} [duration=3000] - Display duration in milliseconds
 */
function showNotification(text, duration = 3000) {
  const existing = document.getElementById('notification');
  if (existing) existing.remove();

  const notif = document.createElement('div');
  notif.id = 'notification';
  notif.className = 'notification';
  notif.textContent = text;
  document.body.appendChild(notif);

  // Trigger reflow for animation
  notif.offsetHeight;
  notif.classList.add('visible');

  setTimeout(() => {
    notif.classList.remove('visible');
    setTimeout(() => notif.remove(), 300);
  }, duration);
}

// ---------------------------------------------------------------------------
// UI — send handler
// ---------------------------------------------------------------------------

/**
 * Handle the send action: read input, send message, update UI.
 */
async function handleSend() {
  const text = messageInput.value.trim();
  if (!text && !stagedAttachment) return;

  const message = text || '';
  const attachment = stagedAttachment;

  // Clear input immediately
  messageInput.value = '';
  clearAttachment();
  messageInput.focus();

  // Render user bubble immediately (optimistic)
  renderMessage({
    role: 'user',
    content: message,
    timestamp: new Date().toISOString(),
    attachments: attachment ? [attachment] : undefined
  });

  // Show typing indicator while waiting for response
  showTypingIndicator();

  try {
    await sendChatMessage(message, attachment);
  } catch (err) {
    hideTypingIndicator();
    showNotification('Failed to send message: ' + err.message);
  }
}

// ---------------------------------------------------------------------------
// Initialization
// ---------------------------------------------------------------------------

/**
 * Initialize the application: bind DOM elements, attach event listeners.
 * Shows token modal if no saved token, otherwise connects automatically.
 */

function bindChipHandlers() {
  document.querySelectorAll('.chip').forEach(chip => {
    chip.addEventListener('click', () => {
      const msg = chip.dataset.message;
      if (msg && messageInput) {
        messageInput.value = msg;
        handleSend();
        const wc = document.getElementById('welcome-card');
        if (wc) wc.remove();
      }
    });
  });
}

function init() {
  // Resolve DOM references
  chatContainer = document.getElementById('chat-messages');
  messageInput = document.getElementById('message-input');
  sendButton = document.getElementById('send-button');
  statusDot = document.getElementById('status-dot');
  typingIndicator = document.getElementById('typing-indicator');
  themeToggle = document.getElementById('theme-toggle');
  attachButton = document.getElementById('attach-button');
  fileInput = document.getElementById('file-input');
  imagePreview = document.getElementById('image-preview');
  previewContainer = document.getElementById('preview-container');

  // Theme
  applySavedTheme();
  if (themeToggle) {
    themeToggle.addEventListener('click', toggleTheme);
  }

  // Send message
  if (sendButton) {
    sendButton.addEventListener('click', handleSend);
  }
  if (messageInput) {
    messageInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) {
        e.preventDefault();
        handleSend();
      }
    });
  }

  // Image attachment
  if (attachButton && fileInput) {
    attachButton.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', handleFileSelect);
  }

  // Clear attachment button
  const clearBtn = document.getElementById('clear-preview');
  if (clearBtn) {
    clearBtn.addEventListener('click', clearAttachment);
  }

  // Token modal
  const tokenModal = document.getElementById('token-modal');
  const tokenInput = document.getElementById('token-input');
  const tokenSubmit = document.getElementById('token-submit');
  const tokenError = document.getElementById('token-error');
  const logoutBtn = document.getElementById('logout-button');

  if (tokenSubmit) {
    tokenSubmit.addEventListener('click', handleTokenSubmit);
  }
  if (tokenInput) {
    tokenInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') handleTokenSubmit();
    });
  }
  if (logoutBtn) {
    logoutBtn.addEventListener('click', handleLogout);
  }

  // Disable input until connected
  if (messageInput) messageInput.disabled = true;
  if (sendButton) sendButton.disabled = true;

  // Check for saved token — auto-connect or show modal
  if (gatewayToken) {
    hideTokenModal();
    connect();
  } else {
    showTokenModal();
  }
}

// ---------------------------------------------------------------------------
// Token modal handlers
// ---------------------------------------------------------------------------

/**
 * Show the gateway token modal.
 */
function showTokenModal() {
  const modal = document.getElementById('token-modal');
  if (modal) {
    modal.classList.add('visible');
    const input = document.getElementById('token-input');
    if (input) {
      input.value = '';
      input.focus();
    }
    hideTokenError();
  }
}

/**
 * Hide the gateway token modal.
 */
function hideTokenModal() {
  const modal = document.getElementById('token-modal');
  if (modal) modal.classList.remove('visible');
}

/**
 * Show an error message in the token modal.
 * @param {string} message - Error message to display
 */
function showTokenError(message) {
  const el = document.getElementById('token-error');
  if (el) {
    el.textContent = message;
    el.style.display = 'block';
  }
}

/**
 * Hide the token modal error message.
 */
function hideTokenError() {
  const el = document.getElementById('token-error');
  if (el) el.style.display = 'none';
}

/**
 * Handle token modal submission: validate, store, and connect.
 */
function handleTokenSubmit() {
  const input = document.getElementById('token-input');
  if (!input) return;

  const token = input.value.trim();
  if (!token) {
    showTokenError('Please enter a gateway token.');
    return;
  }

  hideTokenError();
  gatewayToken = token;
  sessionStorage.setItem('wc_gateway_token', token);
  connect();
}

/**
 * Disconnect and clear stored token — return to login modal.
 */
function handleLogout() {
  gatewayToken = '';
  sessionStorage.removeItem('wc_gateway_token');
  clearKeypair();
  disconnect();

  // Clear chat
  if (chatContainer) chatContainer.innerHTML = '';

  // Show welcome card again
  const welcome = document.getElementById('welcome-card');
  if (welcome) welcome.style.display = '';

  // Disable input
  if (messageInput) messageInput.disabled = true;
  if (sendButton) sendButton.disabled = true;

  showTokenModal();
}

// Boot
document.addEventListener('DOMContentLoaded', init);
