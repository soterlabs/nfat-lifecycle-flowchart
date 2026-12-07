import http from 'node:http';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { authorized, checkPassword, sessionCookie, clearCookie, loginPage, Throttle } from './login-gate.js';

// Serves the diagram only to signed-in visitors. Nothing else in the repo is served.
// /healthz is open for Railway's health check. With NFAT_PASSWORD unset the site
// stays closed (503) rather than falling back to public.
const INDEX = readFileSync(fileURLToPath(new URL('./index.html', import.meta.url)));
const PAGES = new Set(['/', '/index.html']);

// Railway's edge appends the caller to X-Forwarded-For, so only the rightmost entry is
// trustworthy; anything to its left is whatever the client sent.
export function clientKey(req) {
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean);
  return xff.at(-1) || String(req.headers['x-real-ip'] || '').trim() || req.socket.remoteAddress || '';
}

function readForm(req, limit = 4096) {
  return new Promise((resolve) => {
    let body = '';
    req.setEncoding('utf8');
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > limit) {
        body = '';
        req.destroy();
      }
    });
    req.on('end', () => resolve(new URLSearchParams(body)));
    req.on('error', () => resolve(new URLSearchParams()));
  });
}

export function createApp({ password = process.env.NFAT_PASSWORD || '', throttle = new Throttle() } = {}) {
  return http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', 'http://localhost');
    const send = (status, body, type = 'text/plain; charset=utf-8', headers = {}) => {
      res.writeHead(status, {
        'Content-Type': type,
        'Cache-Control': 'no-store',
        'X-Robots-Tag': 'noindex, nofollow',
        'X-Content-Type-Options': 'nosniff',
        ...headers,
      });
      res.end(req.method === 'HEAD' ? undefined : body);
    };
    const redirect = (to, cookie) => send(303, '', 'text/plain', { Location: to, ...(cookie ? { 'Set-Cookie': cookie } : {}) });

    if (url.pathname === '/healthz') return send(200, 'ok');
    if (!password) return send(503, 'Not configured.');

    if (url.pathname === '/login' && req.method === 'POST') {
      const client = clientKey(req);
      if (throttle.blocked(client)) return send(429, loginPage('Too many attempts. Try again in a few minutes.'), 'text/html; charset=utf-8');
      const form = await readForm(req);
      if (checkPassword(form.get('password') || '', password)) {
        return redirect('/', sessionCookie(password, req.headers['x-forwarded-proto'] === 'https'));
      }
      throttle.fail(client);
      return send(401, loginPage('Incorrect password.'), 'text/html; charset=utf-8');
    }
    if (url.pathname === '/login') return send(200, loginPage(), 'text/html; charset=utf-8');
    if (url.pathname === '/logout') return redirect('/login', clearCookie);

    if (!authorized(req.headers, password)) return redirect('/login');
    if (req.method !== 'GET' && req.method !== 'HEAD') return send(405, 'Method not allowed.', 'text/plain', { Allow: 'GET, HEAD' });
    if (PAGES.has(url.pathname)) return send(200, INDEX, 'text/html; charset=utf-8');
    return send(404, 'Not found.');
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT) || 3000;
  if (!process.env.NFAT_PASSWORD) console.warn('NFAT_PASSWORD is not set: every page answers 503 until it is.');
  createApp().listen(port, () => console.log(`listening on ${port}`));
}
