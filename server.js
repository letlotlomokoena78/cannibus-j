const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const envFile = path.join(__dirname, '.env');
if (fs.existsSync(envFile)) {
  for (const line of fs.readFileSync(envFile, 'utf8').split(/\r?\n/)) {
    const match = line.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (match && process.env[match[1]] === undefined) {
      process.env[match[1]] = match[2].replace(/^['"]|['"]$/g, '');
    }
  }
}

const host = process.env.HOST || '127.0.0.1';
const port = Number(process.env.PORT || 8765);
const publicDir = __dirname;
const indexFile = path.join(publicDir, 'index.html');

if (!process.env.ADMIN_PASSWORD) {
  console.error('ADMIN_PASSWORD is required. Copy .env.example to .env and set a strong password.');
  process.exit(1);
}

const sessions = new Map();
const paymentSetup = new Map();
const operationalLogs = [];
const logFile = path.join(__dirname, 'logs.jsonl');
const accountsFile = path.join(__dirname, 'adminAccounts.json');
const uploadsDir = path.join(__dirname, 'uploads');
const startedAt = Date.now();
if (!fs.existsSync(uploadsDir)) fs.mkdirSync(uploadsDir, { recursive: true, mode: 0o750 });
const loginAttempts = new Map();
const accountStore = new Map();

function hashPassword(password) {
  const salt = crypto.randomBytes(32);
  const hash = crypto.pbkdf2Sync(String(password), salt, 210000, 64, 'sha512');
  return { salt: salt.toString('base64'), hash: hash.toString('base64') };
}

function verifyPassword(account, password) {
  const candidate = crypto.pbkdf2Sync(String(password || ''), Buffer.from(account.passwordSalt, 'base64'), 210000, 64, 'sha512');
  const stored = Buffer.from(account.passwordHash, 'base64');
  return stored.length === candidate.length && crypto.timingSafeEqual(candidate, stored);
}

function passwordPolicy(password) {
  const value = String(password || '');
  if (value.length < 12) return 'Password must be at least 12 characters.';
  if (!/[a-z]/.test(value) || !/[A-Z]/.test(value) || !/[0-9]/.test(value)) return 'Password must contain uppercase, lowercase, and a number.';
  return null;
}

function loadAccounts() {
  if (fs.existsSync(accountsFile)) {
    try {
      const stored = JSON.parse(fs.readFileSync(accountsFile, 'utf8'));
      for (const account of stored.accounts || []) accountStore.set(account.id, account);
    } catch (error) {
      logEvent('error', 'authentication', 'Failed to read administrator account file', { code: error.code || 'invalid_json' });
    }
  }
  if (!accountStore.size && process.env.ADMIN_PASSWORD) {
    const credentials = hashPassword(process.env.ADMIN_PASSWORD);
    const owner = {
      id: crypto.randomUUID(),
      name: 'System Owner',
      email: String(process.env.ADMIN_EMAIL || 'admin@local').trim().toLowerCase(),
      role: 'owner',
      active: true,
      passwordSalt: credentials.salt,
      passwordHash: credentials.hash,
      failedAttempts: 0,
      lockedUntil: 0,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
    };
    accountStore.set(owner.id, owner);
    saveAccounts();
  }
}

function saveAccounts() {
  const data = { version: 1, accounts: Array.from(accountStore.values()).map(account => ({ ...account })) };
  fs.writeFileSync(accountsFile, JSON.stringify(data, null, 2), { mode: 0o600 });
}

function publicAccount(account) {
  return { id: account.id, name: account.name, email: account.email, role: account.role, active: account.active, failedAttempts: account.failedAttempts || 0, lockedUntil: account.lockedUntil || 0, createdAt: account.createdAt, updatedAt: account.updatedAt };
}

loadAccounts();

function logEvent(level, category, message, details = {}, requestId = null) {
  const event = {
    id: crypto.randomUUID(),
    timestamp: new Date().toISOString(),
    level,
    category,
    message,
    requestId,
    details,
  };
  operationalLogs.unshift(event);
  if (operationalLogs.length > 5000) operationalLogs.pop();
  fs.appendFile(logFile, JSON.stringify(event) + '\n', error => {
    if (error) console.error('Unable to persist operational log:', error.code || error.message);
  });
  return event;
}

function sendJson(res, status, value, headers = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    ...headers,
  });
  res.end(JSON.stringify(value));
}

function parseCookies(req) {
  const result = {};
  for (const part of (req.headers.cookie || '').split(';')) {
    const [rawName, ...rawValue] = part.trim().split('=');
    if (!rawName) continue;
    result[decodeURIComponent(rawName)] = decodeURIComponent(rawValue.join('='));
  }
  return result;
}

function readJson(req, maxBytes = 64 * 1024) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk;
      if (Buffer.byteLength(body) > maxBytes) {
        reject(new Error('Request too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!body) return resolve({});
      try { resolve(JSON.parse(body)); } catch { reject(new Error('Invalid JSON')); }
    });
  });
}

function requireSession(req, res) {
  const token = parseCookies(req).admin_session;
  const session = token ? sessions.get(token) : null;
  if (!session || session.expiresAt < Date.now() || (session.lastActivityAt && Date.now() - session.lastActivityAt > 30 * 60 * 1000)) {
    if (token) sessions.delete(token);
    sendJson(res, 401, { error: 'Authentication required or session expired' });
    return null;
  }
  const account = accountStore.get(session.accountId);
  if (!account || !account.active) {
    if (token) sessions.delete(token);
    sendJson(res, 403, { error: 'Account is disabled' });
    return null;
  }
  session.lastActivityAt = Date.now();
  return session;
}

function requireRole(req, res, roles) {
  const session = requireSession(req, res);
  if (!session) return null;
  if (!roles.includes(session.role)) {
    sendJson(res, 403, { error: 'Insufficient permissions' });
    return null;
  }
  return session;
}

function validateSameOrigin(req) {
  const hostHeader = req.headers.host;
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    return new URL(origin).host === hostHeader;
  } catch {
    return false;
  }
}

function safeText(value, maxLength = 500) {
  return typeof value === 'string' ? value.trim().slice(0, maxLength) : '';
}

function publicPaymentConfig(provider) {
  const config = paymentSetup.get(provider);
  if (!config) return null;
  return { ...config, privateKey: undefined, apiKey: undefined, secret: undefined };
}

async function handleApi(req, res, pathname) {
  const requestId = req.headers['x-request-id'] || crypto.randomUUID();
  res.setHeader('X-Request-ID', requestId);
  if (!validateSameOrigin(req)) {
    logEvent('warn', 'security', 'Cross-origin API request rejected', { pathname, origin: req.headers.origin || null }, requestId);
    
    return sendJson(res, 403, { error: 'Cross-origin request rejected' });
  }

  if (req.method === 'POST' && pathname === '/api/auth/login') {
    let body;
    try { body = await readJson(req); } catch (error) { return sendJson(res, 400, { error: error.message }); }
    const ip = req.socket.remoteAddress || 'unknown';
    const attempts = loginAttempts.get(ip) || { count: 0, until: 0 };
    if (attempts.until > Date.now()) return sendJson(res, 429, { error: 'Too many attempts. Try again later.' });

    const email = safeText(body.email, 254).toLowerCase();
    const account = Array.from(accountStore.values()).find(item => item.email === email);
    if (!account || !account.active || (account.lockedUntil && account.lockedUntil > Date.now()) || !verifyPassword(account, body.password)) {
      attempts.count += 1;
      if (attempts.count >= 5) attempts.until = Date.now() + 15 * 60 * 1000;
      loginAttempts.set(ip, attempts);
      if (account) {
        account.failedAttempts = (account.failedAttempts || 0) + 1;
        if (account.failedAttempts >= 5) account.lockedUntil = Date.now() + 15 * 60 * 1000;
        account.updatedAt = new Date().toISOString();
        saveAccounts();
      }
      logEvent('warn', 'authentication', 'Administrator login failed', { ip, email }, requestId);
      return sendJson(res, 401, { error: 'Invalid email or password' });
    }

    account.failedAttempts = 0;
    account.lockedUntil = 0;
    account.updatedAt = new Date().toISOString();
    saveAccounts();
    loginAttempts.delete(ip);
    logEvent('info', 'authentication', 'Administrator login succeeded', { ip, email, role: account.role }, requestId);
    const token = crypto.randomBytes(32).toString('base64url');
    sessions.set(token, { accountId: account.id, role: account.role, expiresAt: Date.now() + 60 * 60 * 1000, lastActivityAt: Date.now() });
    res.setHeader('Set-Cookie', `admin_session=${token}; HttpOnly; Path=/; SameSite=Strict${process.env.HTTPS === '1' ? '; Secure' : ''}; Max-Age=3600`);
    return sendJson(res, 200, { authenticated: true, account: publicAccount(account) });
  }

  if (req.method === 'POST' && pathname === '/api/auth/logout') {
    const token = parseCookies(req).admin_session;
    if (token) sessions.delete(token);
    logEvent('info', 'authentication', 'Administrator logged out', {}, requestId);
    res.setHeader('Set-Cookie', 'admin_session=; HttpOnly; Path=/; SameSite=Strict; Max-Age=0');
    return sendJson(res, 200, { authenticated: false });
  }

  if (req.method === 'GET' && pathname === '/api/auth/session') {
    const session = requireSession(req, res);
    if (!session) return;
    const account = accountStore.get(session.accountId);
    return sendJson(res, 200, { authenticated: true, account: publicAccount(account) });
  }

  if (req.method === 'POST' && pathname === '/api/uploads') {
    if (!requireSession(req, res)) return;
    let body;
    try { body = await readJson(req, 16 * 1024 * 1024); } catch (error) { return sendJson(res, 400, { error: error.message }); }

    const allowedTypes = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'video/mp4', 'video/webm']);
    const mimeType = safeText(body.mimeType, 100);
    const kind = ['product', 'campaign'].includes(body.kind) ? body.kind : 'campaign';
    if (!allowedTypes.has(mimeType)) return sendJson(res, 400, { error: 'Unsupported file type.' });
    if (typeof body.data !== 'string') return sendJson(res, 400, { error: 'File data is required.' });

    let fileBuffer;
    try { fileBuffer = Buffer.from(body.data.replace(/^data:[^;]+;base64,/, ''), 'base64'); } catch (error) { return sendJson(res, 400, { error: 'Invalid file data.' }); }
    if (!fileBuffer.length || fileBuffer.length > 10 * 1024 * 1024) return sendJson(res, 413, { error: 'File must be 10 MB or smaller.' });

    let extension;
    if (mimeType === 'image/jpeg') extension = '.jpg';
    if (mimeType === 'image/png') extension = '.png';
    if (mimeType === 'image/webp') extension = '.webp';
    if (mimeType === 'image/gif') extension = '.gif';
    if (mimeType === 'video/mp4') extension = '.mp4';
    if (mimeType === 'video/webm') extension = '.webm';

    const filename = `${kind}-${crypto.randomUUID()}${extension}`;
    fs.writeFileSync(path.join(uploadsDir, filename), fileBuffer, { mode: 0o640 });
    logEvent('info', 'media', 'Upload stored', { kind, filename, mimeType, bytes: fileBuffer.length }, requestId);
    return sendJson(res, 201, { url: `/uploads/${filename}`, mimeType, bytes: fileBuffer.length });
  }

  if (req.method === 'GET' && pathname === '/api/admin/accounts') {
    if (!requireRole(req, res, ['owner', 'admin'])) return;
    const accounts = Array.from(accountStore.values()).sort((a, b) => a.createdAt.localeCompare(b.createdAt)).map(publicAccount);
    return sendJson(res, 200, { accounts });
  }

  if (req.method === 'POST' && pathname === '/api/admin/accounts') {
    const session = requireRole(req, res, ['owner', 'admin']);
    if (!session) return;
    let body;
    try { body = await readJson(req); } catch (error) { return sendJson(res, 400, { error: error.message }); }
    const name = safeText(body.name, 120);
    const email = safeText(body.email, 254).toLowerCase();
    const role = ['owner', 'admin', 'manager', 'viewer'].includes(body.role) ? body.role : 'viewer';
    if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return sendJson(res, 400, { error: 'A valid name and email are required.' });
    if (Array.from(accountStore.values()).some(account => account.email === email)) return sendJson(res, 409, { error: 'An account with this email already exists.' });
    const policyError = passwordPolicy(body.password);
    if (policyError) return sendJson(res, 400, { error: policyError });
    if (role === 'owner' && session.role !== 'owner') return sendJson(res, 403, { error: 'Only the system owner can create owner accounts.' });

    const credentials = hashPassword(body.password);
    const account = { id: crypto.randomUUID(), name, email, role, active: true, passwordSalt: credentials.salt, passwordHash: credentials.hash, failedAttempts: 0, lockedUntil: 0, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
    accountStore.set(account.id, account);
    saveAccounts();
    logEvent('info', 'authentication', 'Administrator account created', { accountId: account.id, email, role, createdBy: session.accountId }, requestId);
    return sendJson(res, 201, { account: publicAccount(account) });
  }

  if (req.method === 'PATCH' && /^\/api\/admin\/accounts\/[^/]+$/.test(pathname)) {
    const session = requireRole(req, res, ['owner', 'admin']);
    if (!session) return;
    const accountId = pathname.split('/').pop();
    const account = accountStore.get(accountId);
    if (!account) return sendJson(res, 404, { error: 'Account not found.' });
    if (account.role === 'owner' && session.role !== 'owner') return sendJson(res, 403, { error: 'Only the owner can modify owner accounts.' });
    let body;
    try { body = await readJson(req); } catch (error) { return sendJson(res, 400, { error: error.message }); }

    if (body.name) account.name = safeText(body.name, 120);
    if (body.role && ['admin', 'manager', 'viewer'].includes(body.role)) account.role = body.role;
    if (typeof body.active === 'boolean') {
      account.active = body.active;
      for (const [token, activeSession] of sessions) if (activeSession.accountId === account.id) sessions.delete(token);
    }
    if (body.password) {
      const policyError = passwordPolicy(body.password);
      if (policyError) return sendJson(res, 400, { error: policyError });
      const credentials = hashPassword(body.password);
      account.passwordSalt = credentials.salt;
      account.passwordHash = credentials.hash;
      account.failedAttempts = 0;
      account.lockedUntil = 0;
    }
    account.updatedAt = new Date().toISOString();
    saveAccounts();
    logEvent('info', 'authentication', 'Administrator account updated', { accountId: account.id, email: account.email, updatedBy: session.accountId }, requestId);
    return sendJson(res, 200, { account: publicAccount(account) });
  }

  if (req.method === 'DELETE' && /^\/api\/admin\/accounts\/[^/]+$/.test(pathname)) {
    const session = requireRole(req, res, ['owner', 'admin']);
    if (!session) return;
    const accountId = pathname.split('/').pop();
    const account = accountStore.get(accountId);
    if (!account) return sendJson(res, 404, { error: 'Account not found.' });
    if (account.role === 'owner') return sendJson(res, 403, { error: 'Owner accounts cannot be deleted.' });
    for (const [token, activeSession] of sessions) if (activeSession.accountId === accountId) sessions.delete(token);
    accountStore.delete(accountId);
    saveAccounts();
    logEvent('info', 'authentication', 'Administrator account deleted', { accountId, email: account.email, deletedBy: session.accountId }, requestId);
    return sendJson(res, 200, { deleted: true });
  }

  if (req.method === 'GET' && pathname === '/api/monitoring/logs') {
    if (!requireSession(req, res)) return;
    const limit = Math.min(Math.max(Number(new URL(req.url, 'http://localhost').searchParams.get('limit') || 200), 1), 500);
    return sendJson(res, 200, { logs: operationalLogs.slice(0, limit), returned: Math.min(limit, operationalLogs.length) });
  }

  if (req.method === 'GET' && pathname === '/api/monitoring/health') {
    if (!requireSession(req, res)) return;
    const uptimeSeconds = Math.floor((Date.now() - startedAt) / 1000);
    const memory = process.memoryUsage();
    const recentErrors = operationalLogs.filter(event => event.level === 'error').slice(0, 20).length;
    return sendJson(res, 200, {
      status: 'healthy',
      uptimeSeconds,
      pid: process.pid,
      activeSessions: sessions.size,
      paymentProvidersConfigured: paymentSetup.size,
      memory: { rssMB: Math.round(memory.rss / 1048576), heapUsedMB: Math.round(memory.heapUsed / 1048576), heapTotalMB: Math.round(memory.heapTotal / 1048576) },
      recentErrors,
      logEntries: operationalLogs.length,
      timestamp: new Date().toISOString(),
    });
  }

  if (req.method === 'GET' && pathname === '/api/payment/config') {
    if (!requireSession(req, res)) return;
    const config = {};
    for (const provider of ['Ozow', 'Capitec Business', 'Stripe', 'PayPal']) {
      const value = publicPaymentConfig(provider);
      if (value) config[provider] = value;
    }
    return sendJson(res, 200, { config });
  }

  if (req.method === 'PUT' && pathname === '/api/payment/config') {
    if (!requireSession(req, res)) return;
    let body;
    try { body = await readJson(req); } catch (error) { return sendJson(res, 400, { error: error.message }); }

    const allowedProviders = new Set(['Ozow', 'Capitec Business', 'Stripe', 'PayPal']);
    const provider = safeText(body.provider, 50);
    if (!allowedProviders.has(provider)) return sendJson(res, 400, { error: 'Unsupported provider' });

    const config = {};
    for (const key of ['merchantId', 'siteCode', 'agreementId', 'accountId', 'apiBaseUrl', 'successUrl', 'cancelUrl', 'callbackUrl', 'webhookUrl', 'environment']) {
      const value = safeText(body[key], key.endsWith('Url') || key === 'apiBaseUrl' ? 1000 : 200);
      if (value) config[key] = value;
    }
    config.environment = ['sandbox', 'live'].includes(config.environment) ? config.environment : 'sandbox';
    paymentSetup.set(provider, config);
    logEvent('info', 'payment', 'Payment provider configuration updated', { provider, environment: config.environment }, requestId);
    return sendJson(res, 200, { saved: true, config: publicPaymentConfig(provider) });
  }

  sendJson(res, 404, { error: 'Not found' });
}

function serveStatic(req, res) {
  const requestPath = decodeURIComponent(new URL(req.url, 'http://localhost').pathname);
  const relativePath = requestPath === '/' ? 'index.html' : requestPath.replace(/^\/+/, '');
  const filePath = path.resolve(publicDir, relativePath);

  if (filePath !== indexFile && !filePath.startsWith(publicDir + path.sep) && !filePath.startsWith(uploadsDir + path.sep)) {
    res.writeHead(403); res.end('Forbidden'); return;
  }

  fs.readFile(filePath, (error, content) => {
    if (error) {
      res.writeHead(error.code === 'ENOENT' ? 404 : 500, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(error.code === 'ENOENT' ? 'Not found' : 'Server error');
      return;
    }
    const extension = path.extname(filePath).toLowerCase();
    const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.jpg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp', '.gif': 'image/gif', '.mp4': 'video/mp4', '.webm': 'video/webm' };
    res.writeHead(200, {
      'Content-Type': types[extension] || 'application/octet-stream',
      'Cache-Control': extension === '.html' ? 'no-cache' : 'public, max-age=3600',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
    });
    res.end(content);
  });
}

const server = http.createServer((req, res) => {
  const started = process.hrtime.bigint();
  const pathname = new URL(req.url, 'http://localhost').pathname;
  const requestId = req.headers['x-request-id'] || crypto.randomUUID();
  res.setHeader('X-Request-ID', requestId);
  res.on('finish', () => {
    if (!pathname.startsWith('/api/monitoring/') && pathname !== '/api/auth/login') {
      const durationMs = Number(process.hrtime.bigint() - started) / 1000000;
      const level = res.statusCode >= 500 ? 'error' : res.statusCode >= 400 ? 'warn' : 'info';
      logEvent(level, 'http', 'HTTP request completed', { method: req.method, pathname, statusCode: res.statusCode, durationMs: Math.round(durationMs * 100) / 100, ip: req.socket.remoteAddress || null }, requestId);
    }
  });
  if (pathname.startsWith('/api/')) {
    handleApi(req, res, pathname).catch(error => sendJson(res, 500, { error: error.message }));
  } else {
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Method not allowed');
    } else {
      serveStatic(req, res);
    }
  }
});

logEvent('info', 'system', 'Operational monitoring initialized', { pid: process.pid, node: process.version });
server.listen(port, host, () => {
  logEvent('info', 'system', 'HTTP server listening', { host, port, pid: process.pid });
  console.log(`Secure Cannibus server listening on http://${host}:${port}`);
});
