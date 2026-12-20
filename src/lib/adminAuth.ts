import type { AuraProduct } from '../types/aura';
import type { NewsletterSubscriber, Order } from '../types/store';

export interface LocalAdminStatus {
  configured: boolean;
  adminEmail: string;
  usesEnvSecret: boolean;
}

// Keep Bearer session token strictly in JS memory (never localStorage/sessionStorage).
let inMemoryToken: string | null = null;
let inMemoryAdminEmail: string | null = null;

export function getInMemoryAdminSession(): {
  token: string | null;
  email: string | null;
} {
  return { token: inMemoryToken, email: inMemoryAdminEmail };
}

export function clearLocalAdminSession(): void {
  inMemoryToken = null;
  inMemoryAdminEmail = null;
}

function authHeaders(): Record<string, string> {
  return inMemoryToken ? { Authorization: `Bearer ${inMemoryToken}` } : {};
}

export async function getLocalAdminStatus(): Promise<LocalAdminStatus> {
  const res = await fetch('/api/admin/auth/status');
  const data = (await res.json()) as Partial<LocalAdminStatus>;
  return {
    configured: Boolean(data.configured),
    adminEmail: typeof data.adminEmail === 'string' ? data.adminEmail : 'arsedo@gmail.com',
    usesEnvSecret: Boolean(data.usesEnvSecret),
  };
}

export async function setupLocalAdmin(
  email: string,
  password: string
): Promise<{ email: string; token: string }> {
  const res = await fetch('/api/admin/auth/setup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const data = (await res.json()) as { token?: string; email?: string; error?: string };
  if (!res.ok || !data.token || !data.email) {
    throw new Error(data.error || 'Could not set up local admin password.');
  }
  inMemoryToken = data.token;
  inMemoryAdminEmail = data.email;
  return { email: data.email, token: data.token };
}

export async function loginLocalAdmin(
  email: string,
  password: string
): Promise<{ email: string; token: string }> {
  const res = await fetch('/api/admin/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const data = (await res.json()) as {
    token?: string;
    email?: string;
    error?: string;
    needsSetup?: boolean;
  };
  if (!res.ok || !data.token || !data.email) {
    const err = new Error(data.error || 'Invalid email or password.') as Error & {
      needsSetup?: boolean;
    };
    err.needsSetup = Boolean(data.needsSetup);
    throw err;
  }
  inMemoryToken = data.token;
  inMemoryAdminEmail = data.email;
  return { email: data.email, token: data.token };
}

export async function fetchLocalAdminRecords(): Promise<{
  orders: Order[];
  subscribers: NewsletterSubscriber[];
  posts: AuraProduct[];
}> {
  const res = await fetch('/api/admin/data', {
    headers: {
      ...authHeaders(),
    },
  });
  if (!res.ok) {
    throw new Error('Could not load admin records.');
  }
  const data = (await res.json()) as {
    orders?: Order[];
    subscribers?: NewsletterSubscriber[];
    posts?: AuraProduct[];
  };
  return {
    orders: Array.isArray(data.orders) ? data.orders : [],
    subscribers: Array.isArray(data.subscribers) ? data.subscribers : [],
    posts: Array.isArray(data.posts) ? data.posts : [],
  };
}

export async function fetchPublicPosts(): Promise<AuraProduct[]> {
  try {
    const res = await fetch('/api/posts');
    if (!res.ok) return [];
    const data = (await res.json()) as { posts?: AuraProduct[] };
    return Array.isArray(data.posts) ? data.posts : [];
  } catch {
    return [];
  }
}

export async function saveServerPost(post: AuraProduct): Promise<void> {
  if (!inMemoryToken) return;
  await fetch('/api/admin/posts', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...authHeaders(),
    },
    body: JSON.stringify({ post }),
  });
}

export async function deleteServerPost(id: string): Promise<void> {
  if (!inMemoryToken) return;
  await fetch(`/api/admin/posts/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: {
      ...authHeaders(),
    },
  });
}
