/**
 * OpenClaw WebChat Custom — app.js
 * WebSocket client with Ed25519 device authentication (protocol v3).
 *
 * @module app
 * @author CRP.gi / Cesar Rosa <cesar@crp.gi>
 * @license MIT
 */

import { getPublicKeyAsync, signAsync, utils as edUtils } from '../lib/noble-ed25519.js';
import { GATEWAY_TOKEN, GATEWAY_WS_URL, SESSION_KEY, APP_VERSION } from './config.js';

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
  return bufToBase64url(new Uint8Array(hash));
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
  const payload = JSON.stringify({
    version: 3,
    deviceId,
    publicKey: bufToBase64url(publicKey),
    clientId: CLIENT_ID,
    platform: 'web',
    deviceFamily: 'browser',
    role: 'operator',
    scopes: ['operator.read', 'operator.write'],
    token: GATEWAY_TOKEN,
    nonce,
    signedAt
  });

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
  const params = { sessionKey: SESSION_KEY, message };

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
  const kp = await getOrCreateKeypair();
  const signedAt = Date.now();
  const signature = await buildDeviceSignature({
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    deviceId: kp.deviceId,
    nonce,
    signedAt
  });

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
        mode: 'operator'
      },
      role: 'operator',
      scopes: ['operator.read', 'operator.write'],
      caps: [],
      commands: [],
      permissions: {},
      auth: { token: GATEWAY_TOKEN },
      locale: navigator.language || 'en-US',
      userAgent: `openclaw-webchat-custom/${APP_VERSION}`,
      device: {
        id: kp.deviceId,
        publicKey: bufToBase64url(kp.publicKey),
        signature,
        signedAt,
        nonce
      }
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
      case 'chat.message':
        renderMessage(msg.payload);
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

  try {
    ws = new WebSocket(GATEWAY_WS_URL);

    ws.onopen = () => {
      // Wait for connect.challenge from server — don't send anything yet
    };

    ws.onclose = (e) => {
      updateConnectionStatus('disconnected');
      pendingRequests.forEach(({ reject }) => reject(new Error('Connection closed')));
      pendingRequests.clear();

      if (!intentionalClose && e.code !== 1000) {
        const delay = BACKOFF[Math.min(attempt, BACKOFF.length - 1)];
        setTimeout(() => connect(attempt + 1), delay);
      }
    };

    ws.onerror = () => {
      updateConnectionStatus('error');
    };

    ws.onmessage = handleMessage;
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

  const bubble = document.createElement('div');
  bubble.className = `message message-${msg.role || 'assistant'}`;

  // Render content with markdown if marked.js is loaded
  let contentHtml;
  if (typeof marked !== 'undefined' && msg.content) {
    try {
      contentHtml = sanitizeHTML(marked.parse(msg.content));
    } catch {
      contentHtml = escapeHtml(msg.content || '');
    }
  } else {
    contentHtml = escapeHtml(msg.content || '');
  }

  const contentDiv = document.createElement('div');
  contentDiv.className = 'message-content';
  contentDiv.innerHTML = contentHtml;

  // Syntax highlighting
  if (typeof hljs !== 'undefined') {
    contentDiv.querySelectorAll('pre code').forEach(block => {
      hljs.highlightElement(block);
    });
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

  chatContainer.appendChild(bubble);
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
  messages.forEach(msg => renderMessage(msg));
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

  try {
    await sendChatMessage(message, attachment);
  } catch (err) {
    showNotification('Failed to send message: ' + err.message);
  }
}

// ---------------------------------------------------------------------------
// Initialization
// ---------------------------------------------------------------------------

/**
 * Initialize the application: bind DOM elements, attach event listeners, connect.
 */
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

  // Connect to gateway
  connect();
}

// Boot
document.addEventListener('DOMContentLoaded', init);
