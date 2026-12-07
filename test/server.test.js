import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createApp, clientKey } from '../server.js';
import { COOKIE, sessionToken, Throttle } from '../login-gate.js';

const PASSWORD = 'test-password';
let server, base;

async function start(opts) {
  const s = createApp(opts);
  await new Promise((r) => s.listen(0, '127.0.0.1', r));
  return [s, `http://127.0.0.1:${s.address().port}`];
}

before(async () => {
  [server, base] = await start({ password: PASSWORD, throttle: new Throttle(3, 60_000) });
});
after(() => server.close());

const get = (path, headers = {}) => fetch(base + path, { headers, redirect: 'manual' });
const login = (password) =>
  fetch(base + '/login', {
    method: 'POST',
    redirect: 'manual',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ password }),
  });
const cookie = `${COOKIE}=${sessionToken(PASSWORD)}`;

test('anonymous visitors are sent to the login page and never get the diagram', async () => {
  for (const path of ['/', '/index.html', '/anything']) {
    const res = await get(path);
    assert.equal(res.status, 303);
    assert.equal(res.headers.get('location'), '/login');
    assert.doesNotMatch(await res.text(), /NFAT Lifecycle — Full Process Diagram/);
  }
});

test('repo files other than the diagram are never served, even when signed in', async () => {
  for (const path of ['/server.js', '/login-gate.js', '/package.json', '/railway.json', '/auth.js', '/.git/config', '/../server.js']) {
    assert.equal((await get(path)).status, 303, path);
    assert.equal((await get(path, { cookie })).status, 404, path);
  }
});

test('the login page carries no password material', async () => {
  const res = await get('/login');
  assert.equal(res.status, 200);
  const html = await res.text();
  assert.match(html, /<form method="post" action="\/login">/);
  assert.doesNotMatch(html, /[0-9a-f]{64}/);
});

test('the diagram no longer ships a client-side gate or password hash', () => {
  const html = readFileSync(new URL('../index.html', import.meta.url), 'utf8');
  assert.doesNotMatch(html, /auth\.js|password-gate|sessionStorage/);
  assert.doesNotMatch(html, /[0-9a-f]{64}/);
});

test('/healthz is open', async () => {
  const res = await get('/healthz');
  assert.equal(res.status, 200);
});

test('correct password sets a session cookie that unlocks the diagram', async () => {
  const res = await login(PASSWORD);
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), '/');
  const set = res.headers.get('set-cookie');
  assert.match(set, new RegExp(`^${COOKIE}=[0-9a-f]{64}; Path=/; HttpOnly; SameSite=Lax`));
  const page = await get('/', { cookie: set.split(';')[0] });
  assert.equal(page.status, 200);
  assert.match(await page.text(), /NFAT Lifecycle — Full Process Diagram/);
});

test('forged cookies and the old sessionStorage flag do not unlock anything', async () => {
  for (const c of [`${COOKIE}=true`, `${COOKIE}=${sessionToken('other')}`, 'nfat-auth=true']) {
    assert.equal((await get('/', { cookie: c })).status, 303, c);
  }
});

test('Basic auth with the password works; a wrong one does not', async () => {
  const ok = await get('/', { authorization: 'Basic ' + Buffer.from(`x:${PASSWORD}`).toString('base64') });
  assert.equal(ok.status, 200);
  const bad = await get('/', { authorization: 'Basic ' + Buffer.from('x:nope').toString('base64') });
  assert.equal(bad.status, 303);
});

test('logout clears the cookie', async () => {
  const res = await get('/logout', { cookie });
  assert.equal(res.status, 303);
  assert.match(res.headers.get('set-cookie'), /Max-Age=0/);
});

test('repeated wrong passwords are throttled', async () => {
  const [s, b] = await start({ password: PASSWORD, throttle: new Throttle(3, 60_000) });
  try {
    const attempt = (pw) =>
      fetch(b + '/login', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ password: pw }),
        redirect: 'manual',
      });
    for (let i = 0; i < 3; i++) assert.equal((await attempt('wrong')).status, 401);
    assert.equal((await attempt('wrong')).status, 429);
    assert.equal((await attempt(PASSWORD)).status, 429);
  } finally {
    s.close();
  }
});

test('a spoofed X-Forwarded-For does not reset the lockout', async () => {
  const [s, b] = await start({ password: PASSWORD, throttle: new Throttle(3, 60_000) });
  try {
    const attempt = (xff, pw = 'wrong') =>
      fetch(b + '/login', {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-forwarded-for': xff },
        body: new URLSearchParams({ password: pw }),
        redirect: 'manual',
      });
    for (let i = 0; i < 3; i++) assert.equal((await attempt('1.1.1.1, 203.0.113.9')).status, 401);
    assert.equal((await attempt('1.1.1.1, 203.0.113.9')).status, 429);
    assert.equal((await attempt('9.9.9.9, 203.0.113.9')).status, 429);
    assert.equal((await attempt('9.9.9.9, 203.0.113.9', PASSWORD)).status, 429);
    assert.equal((await attempt('1.1.1.1, 198.51.100.7')).status, 401);
  } finally {
    s.close();
  }
});

test('client key: rightmost X-Forwarded-For, then X-Real-IP, then the socket peer', () => {
  const req = (headers) => ({ headers, socket: { remoteAddress: '10.0.0.1' } });
  assert.equal(clientKey(req({ 'x-forwarded-for': '1.1.1.1, 203.0.113.9', 'x-real-ip': '198.51.100.1' })), '203.0.113.9');
  assert.equal(clientKey(req({ 'x-forwarded-for': ' , ', 'x-real-ip': '198.51.100.1' })), '198.51.100.1');
  assert.equal(clientKey(req({})), '10.0.0.1');
});

test('with no password configured the site stays closed', async () => {
  const [s, b] = await start({ password: '' });
  try {
    assert.equal((await fetch(b + '/')).status, 503);
    assert.equal((await fetch(b + '/login')).status, 503);
    assert.equal((await fetch(b + '/healthz')).status, 200);
  } finally {
    s.close();
  }
});
