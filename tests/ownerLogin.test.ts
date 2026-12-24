import assert from 'node:assert/strict';
import http from 'node:http';
import test from 'node:test';

process.env.PANEL_DATA_DIR = `/tmp/panel-owner-login-${process.pid}`;
process.env.PANEL_API_ONLY = '1';
process.env.NODE_ENV = 'test';
delete process.env.ADMIN_PASSWORD;
delete process.env.ADMIN_USERNAME;
delete process.env.NETLIFY;
delete process.env.SERVERLESS;

const { app } = await import('../server.ts');

function listen(server: http.Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        reject(new Error('no port'));
        return;
      }
      resolve(addr.port);
    });
  });
}

async function json(
  port: number,
  path: string,
  init?: RequestInit
): Promise<{ status: number; body: Record<string, unknown>; cookie: string }> {
  const res = await fetch(`http://127.0.0.1:${port}${path}`, {
    ...init,
    headers: {
      'content-type': 'application/json',
      'x-requested-with': 'XrayPanel',
      ...(init?.headers || {}),
    },
  });
  const body = (await res.json()) as Record<string, unknown>;
  return { status: res.status, body, cookie: res.headers.get('set-cookie') || '' };
}

test('owner setup persists and the same password logs in', async () => {
  const server = http.createServer(app);
  const port = await listen(server);
  try {
    const before = await json(port, '/api/auth/status');
    assert.equal(before.status, 200);
    assert.equal(before.body.needsSetup, true);

    const username = 'owner';
    const password = 'correct-horse';
    const setup = await json(port, '/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    assert.equal(setup.status, 201, JSON.stringify(setup.body));
    assert.equal(setup.body.authenticated, true);
    assert.equal(setup.body.needsSetup, false);
    assert.equal(setup.body.adminUsername, username);
    assert.match(setup.cookie, /xray_panel_session=/);

    const again = await json(port, '/api/auth/setup', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    assert.equal(again.status, 409);

    const bad = await json(port, '/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password: 'wrong-password' }),
    });
    assert.equal(bad.status, 401);

    const login = await json(port, '/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    assert.equal(login.status, 200, JSON.stringify(login.body));
    assert.equal(login.body.authenticated, true);
    assert.equal(login.body.adminUsername, username);
    assert.match(login.cookie, /xray_panel_session=/);

    const token = String(login.body.token || '');
    const status = await json(port, '/api/auth/status', {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(status.body.authenticated, true);
    assert.equal(status.body.needsSetup, false);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});
