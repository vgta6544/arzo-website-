import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';
import 'dotenv/config';

const PORT = Number(process.env.PORT || 3000);
const DEFAULT_ADMIN_EMAIL = 'arsedo@gmail.com';
const DATA_DIR = path.resolve(process.cwd(), '.aura-local-data');
const AUTH_FILE = path.join(DATA_DIR, 'admin-auth.json');
const STORE_FILE = path.join(DATA_DIR, 'store.json');

// Ephemeral in-memory fallback signing secret when SESSION_SECRET env is not set
const SIGNING_SECRET =
  process.env.SESSION_SECRET?.trim() || crypto.randomBytes(32).toString('hex');

interface StoredAdminAuth {
  email: string;
  salt: string;
  hash: string;
  createdAt: string;
}

interface StoredData {
  orders: Array<Record<string, unknown>>;
  subscribers: Array<Record<string, unknown>>;
  messages: Array<Record<string, unknown>>;
  posts: Array<Record<string, unknown>>;
}

function ensureDataDir(): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 });
  }
}

function readAdminAuth(): StoredAdminAuth | null {
  try {
    if (!fs.existsSync(AUTH_FILE)) return null;
    const raw = fs.readFileSync(AUTH_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoredAdminAuth>;
    if (
      typeof parsed.email === 'string' &&
      typeof parsed.salt === 'string' &&
      typeof parsed.hash === 'string'
    ) {
      return parsed as StoredAdminAuth;
    }
    return null;
  } catch {
    return null;
  }
}

function readStoreData(): StoredData {
  try {
    if (!fs.existsSync(STORE_FILE)) {
      return { orders: [], subscribers: [], messages: [], posts: [] };
    }
    const raw = fs.readFileSync(STORE_FILE, 'utf8');
    const parsed = JSON.parse(raw) as Partial<StoredData>;
    return {
      orders: Array.isArray(parsed.orders) ? parsed.orders : [],
      subscribers: Array.isArray(parsed.subscribers) ? parsed.subscribers : [],
      messages: Array.isArray(parsed.messages) ? parsed.messages : [],
      posts: Array.isArray(parsed.posts) ? parsed.posts : [],
    };
  } catch {
    return { orders: [], subscribers: [], messages: [], posts: [] };
  }
}

function writeStoreData(data: StoredData): void {
  ensureDataDir();
  const tmpFile = `${STORE_FILE}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(data, null, 2), { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmpFile, STORE_FILE);
}

function getEnvAdminConfig(): { email: string; password: string } | null {
  const password = process.env.ADMIN_PASSWORD?.trim() || '';
  if (!password) return null;
  const email = (process.env.ADMIN_EMAIL?.trim() || DEFAULT_ADMIN_EMAIL).toLowerCase();
  return { email, password };
}

function isValidEmailFormat(email: string): boolean {
  return email.length >= 5 && email.length <= 160 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function safeDigestEqual(a: string, b: string): boolean {
  const da = crypto.createHash('sha256').update(a).digest();
  const db = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(da, db);
}

function hashPassword(password: string, salt: string): Buffer {
  return crypto.scryptSync(password, salt, 64);
}

function signSessionToken(email: string): string {
  const payload = {
    email,
    role: 'admin',
    exp: Date.now() + 12 * 60 * 60 * 1000,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SIGNING_SECRET)
    .update(payloadB64)
    .digest('base64url');
  return `${payloadB64}.${sig}`;
}

function verifySessionToken(token: string): { email: string } | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payloadB64, sigB64] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SIGNING_SECRET)
    .update(payloadB64)
    .digest('base64url');
  const sigBuf = Buffer.from(sigB64);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8')) as {
      email?: unknown;
      role?: unknown;
      exp?: unknown;
    };
    if (
      parsed.role !== 'admin' ||
      typeof parsed.email !== 'string' ||
      typeof parsed.exp !== 'number' ||
      Date.now() > parsed.exp
    ) {
      return null;
    }
    return { email: parsed.email };
  } catch {
    return null;
  }
}

interface AuthedRequest extends Request {
  adminEmail?: string;
}

function requireAdmin(req: AuthedRequest, res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization || '';
  if (!authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Admin sign-in required.' });
    return;
  }
  const token = authHeader.slice('Bearer '.length).trim();
  const verified = verifySessionToken(token);
  if (!verified) {
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    return;
  }
  req.adminEmail = verified.email;
  next();
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '8mb' }));

  // ---------------------------------------------------------------------------
  // Local Admin Authentication API (Zero Firebase Auth)
  // ---------------------------------------------------------------------------
  app.get('/api/admin/auth/status', (_req: Request, res: Response) => {
    const envCfg = getEnvAdminConfig();
    if (envCfg) {
      res.json({
        configured: true,
        adminEmail: envCfg.email,
        usesEnvSecret: true,
      });
      return;
    }
    const stored = readAdminAuth();
    res.json({
      configured: Boolean(stored),
      adminEmail: stored?.email || DEFAULT_ADMIN_EMAIL,
      usesEnvSecret: false,
    });
  });

  app.post('/api/admin/auth/setup', (req: Request, res: Response) => {
    if (getEnvAdminConfig()) {
      res.status(409).json({
        error: 'Admin credentials are already configured via environment secrets.',
      });
      return;
    }

    const body = (req.body || {}) as { email?: unknown; password?: unknown };
    const cleanEmail = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const rawPassword = typeof body.password === 'string' ? body.password : '';

    if (!isValidEmailFormat(cleanEmail)) {
      res.status(400).json({ error: 'Please enter a valid admin email address.' });
      return;
    }
    if (rawPassword.length < 6 || rawPassword.length > 128) {
      res.status(400).json({ error: 'Password must be between 6 and 128 characters.' });
      return;
    }

    ensureDataDir();
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = hashPassword(rawPassword, salt).toString('hex');
    const payload: StoredAdminAuth = {
      email: cleanEmail,
      salt,
      hash,
      createdAt: new Date().toISOString(),
    };

    try {
      // Exclusive atomic creation: fails with EEXIST if already claimed
      fs.writeFileSync(AUTH_FILE, JSON.stringify(payload, null, 2), {
        encoding: 'utf8',
        mode: 0o600,
        flag: 'wx',
      });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EEXIST') {
        res.status(409).json({
          error: 'Local admin account is already set up. Please sign in instead.',
        });
        return;
      }
      res.status(500).json({ error: 'Could not save admin credentials.' });
      return;
    }

    const token = signSessionToken(cleanEmail);
    res.status(201).json({ token, email: cleanEmail });
  });

  app.post('/api/admin/auth/login', (req: Request, res: Response) => {
    const body = (req.body || {}) as { email?: unknown; password?: unknown };
    const cleanEmail = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
    const rawPassword = typeof body.password === 'string' ? body.password : '';

    if (!isValidEmailFormat(cleanEmail) || !rawPassword) {
      res.status(400).json({ error: 'Please enter both admin email and password.' });
      return;
    }

    const envCfg = getEnvAdminConfig();
    if (envCfg) {
      const emailOk = cleanEmail === envCfg.email;
      const passOk = safeDigestEqual(rawPassword, envCfg.password);
      if (!emailOk || !passOk) {
        res.status(401).json({ error: 'Invalid admin email or password.' });
        return;
      }
      const token = signSessionToken(envCfg.email);
      res.json({ token, email: envCfg.email });
      return;
    }

    const stored = readAdminAuth();
    if (!stored) {
      res.status(409).json({
        error: 'No local admin password has been set up yet. Please create your password first.',
        needsSetup: true,
      });
      return;
    }

    const derived = hashPassword(rawPassword, stored.salt);
    const expected = Buffer.from(stored.hash, 'hex');
    const emailOk = cleanEmail === stored.email;
    const passOk =
      derived.length === expected.length && crypto.timingSafeEqual(derived, expected);

    if (!emailOk || !passOk) {
      res.status(401).json({ error: 'Invalid admin email or password.' });
      return;
    }

    const token = signSessionToken(stored.email);
    res.json({ token, email: stored.email });
  });

  app.get('/api/admin/auth/verify', requireAdmin, (req: AuthedRequest, res: Response) => {
    res.json({ authenticated: true, email: req.adminEmail });
  });

  // ---------------------------------------------------------------------------
  // Storefront Public & Protected Local Store API
  // ---------------------------------------------------------------------------
  app.get('/api/posts', (_req: Request, res: Response) => {
    const store = readStoreData();
    res.json({ posts: store.posts });
  });

  app.post('/api/admin/posts', requireAdmin, (req: AuthedRequest, res: Response) => {
    const body = (req.body || {}) as { post?: Record<string, unknown> };
    const post = body.post;
    if (!post || typeof post !== 'object' || typeof post.id !== 'string' || typeof post.name !== 'string') {
      res.status(400).json({ error: 'Invalid post payload.' });
      return;
    }
    const store = readStoreData();
    const filtered = store.posts.filter((p) => p.id !== post.id);
    store.posts = [post, ...filtered].slice(0, 100);
    writeStoreData(store);
    res.status(201).json({ post });
  });

  app.delete('/api/admin/posts/:id', requireAdmin, (req: AuthedRequest, res: Response) => {
    const targetId = String(req.params.id || '');
    const store = readStoreData();
    store.posts = store.posts.filter((p) => p.id !== targetId);
    writeStoreData(store);
    res.json({ ok: true });
  });

  app.get('/api/admin/data', requireAdmin, (_req: AuthedRequest, res: Response) => {
    const store = readStoreData();
    res.json({
      orders: store.orders,
      subscribers: store.subscribers,
      messages: store.messages,
      posts: store.posts,
    });
  });

  app.post('/api/orders', (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const customerName = typeof body.customerName === 'string' ? body.customerName.trim().slice(0, 120) : '';
    const customerEmail = typeof body.customerEmail === 'string' ? body.customerEmail.trim().toLowerCase().slice(0, 160) : '';
    if (!customerName || !isValidEmailFormat(customerEmail)) {
      res.status(400).json({ error: 'Valid customer name and email are required.' });
      return;
    }
    const order = {
      ...body,
      id: typeof body.id === 'string' ? body.id.slice(0, 80) : `ord-${Date.now()}`,
      customerName,
      customerEmail,
      status: 'pending',
      createdAt: new Date().toISOString(),
    };
    const store = readStoreData();
    store.orders = [order, ...store.orders].slice(0, 300);
    writeStoreData(store);
    res.status(201).json({ order });
  });

  app.post('/api/newsletter', (req: Request, res: Response) => {
    const body = (req.body || {}) as { email?: unknown };
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase().slice(0, 160) : '';
    if (!isValidEmailFormat(email)) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    const store = readStoreData();
    const exists = store.subscribers.some((s) => s.email === email);
    if (!exists) {
      store.subscribers = [
        { id: `sub-${Date.now()}`, email, createdAt: new Date().toISOString() },
        ...store.subscribers,
      ].slice(0, 500);
      writeStoreData(store);
    }
    res.status(201).json({ ok: true });
  });

  app.post('/api/messages', (req: Request, res: Response) => {
    const body = (req.body || {}) as Record<string, unknown>;
    const name = typeof body.name === 'string' ? body.name.trim().slice(0, 120) : '';
    const email = typeof body.email === 'string' ? body.email.trim().toLowerCase().slice(0, 160) : '';
    const subject = typeof body.subject === 'string' ? body.subject.trim().slice(0, 160) : '';
    const msgBody = typeof body.body === 'string' ? body.body.trim().slice(0, 2000) : '';
    if (!name || !isValidEmailFormat(email) || !msgBody) {
      res.status(400).json({ error: 'Please fill out name, valid email, and message.' });
      return;
    }
    const store = readStoreData();
    store.messages = [
      {
        id: `msg-${Date.now()}`,
        name,
        email,
        subject,
        body: msgBody,
        status: 'new',
        createdAt: new Date().toISOString(),
      },
      ...store.messages,
    ].slice(0, 300);
    writeStoreData(store);
    res.status(201).json({ ok: true });
  });

  // ---------------------------------------------------------------------------
  // Frontend Serving (Vite Dev Middleware or Static Production Dist)
  // ---------------------------------------------------------------------------
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('/{*path}', (_req: Request, res: Response) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`ALPHA CARRY boutique server running on http://0.0.0.0:${PORT}`);
  });
}

void startServer();
