import { createHash, createHmac, timingSafeEqual } from 'node:crypto';

// Server-side password gate. The password comes from NFAT_PASSWORD; the session cookie
// is an HMAC of a fixed label keyed by the password, so rotating the password signs
// everyone out. Basic auth with the password also works (curl). Failed sign-ins are
// throttled per client: 10 failures in 10 minutes locks that client out.
export const COOKIE = 'nfat_session';
const MAX_AGE = 30 * 86400;

const digest = (v) => createHash('sha256').update(String(v)).digest();
const same = (a, b) => timingSafeEqual(digest(a), digest(b));

export function sessionToken(password) {
  return createHmac('sha256', password).update('nfat-lifecycle-flowchart:v1').digest('hex');
}

function cookies(header) {
  const out = new Map();
  for (const part of (header || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out.set(part.slice(0, i).trim(), part.slice(i + 1).trim());
  }
  return out;
}

export function authorized(headers, password) {
  if (!password) return false;
  const token = cookies(headers.cookie).get(COOKIE);
  if (token && same(token, sessionToken(password))) return true;
  const basic = /^Basic\s+(.+)$/i.exec(headers.authorization || '');
  if (basic) {
    const decoded = Buffer.from(basic[1], 'base64').toString();
    return same(decoded.slice(decoded.indexOf(':') + 1), password);
  }
  return false;
}

export function checkPassword(given, password) {
  return Boolean(password) && same(given, password);
}

export function sessionCookie(password, secure) {
  return `${COOKIE}=${sessionToken(password)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${MAX_AGE}${secure ? '; Secure' : ''}`;
}
export const clearCookie = `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;

/** Failed attempts per client in a 10-minute window; locked out after 10. */
export class Throttle {
  constructor(limit = 10, windowMs = 600_000) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.hits = new Map();
  }
  blocked(key, now = Date.now()) {
    const recent = (this.hits.get(key) || []).filter((t) => now - t < this.windowMs);
    if (recent.length) this.hits.set(key, recent);
    else this.hits.delete(key);
    return recent.length >= this.limit;
  }
  fail(key, now = Date.now()) {
    this.hits.set(key, [...(this.hits.get(key) || []), now]);
  }
}

export function loginPage(error = '') {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>NFAT Lifecycle Diagram</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#060a10;font-family:'Inter','Segoe UI',Arial,sans-serif;color:#e2e8f0}
main{background:#0a1628;border:1px solid #1e3a5f;border-radius:12px;padding:40px;text-align:center;max-width:360px;width:90%;box-sizing:border-box}
h1{font-size:18px;font-weight:700;color:#f8fafc;margin:0 0 6px}p{font-size:12px;color:#64748b;margin:0 0 24px}
input{width:100%;box-sizing:border-box;padding:10px 14px;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#e2e8f0;font:inherit;font-size:14px;margin-bottom:12px}
button{width:100%;padding:10px;border-radius:8px;border:none;background:#3b82f6;color:#fff;font:inherit;font-size:14px;font-weight:600;cursor:pointer}
.err{color:#ef4444;margin:12px 0 0}</style></head>
<body><main><h1>NFAT Lifecycle Diagram</h1><p>Enter the password to continue</p>
<form method="post" action="/login"><input type="password" name="password" placeholder="Password" autocomplete="current-password" aria-label="Password" required autofocus>
<button type="submit">Unlock</button></form>${error ? `<p class="err" role="alert">${error}</p>` : ''}</main></body></html>`;
}
