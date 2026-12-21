import assert from 'node:assert/strict';
import test from 'node:test';
import {
  applyRenameTransform,
  generateInviteCode,
  isInviteRedeemable,
} from '../server/store.ts';
import { escapeHtml, renderRedeemPage } from '../server/redeemPage.ts';

test('generateInviteCode produces formatted unique codes with sanitized prefix', () => {
  const code = generateInviteCode('vip_2026!');
  assert.match(code, /^VIP2026-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
  const other = generateInviteCode('vip');
  assert.notEqual(code, other);
});

test('isInviteRedeemable checks enabled, maxUses, and expiresAt', () => {
  const now = new Date('2026-12-21T12:00:00Z');
  assert.deepEqual(
    isInviteRedeemable({ enabled: true, maxUses: 5, usedCount: 2, expiresAt: '2026-12-25' }, now),
    { ok: true }
  );
  assert.deepEqual(
    isInviteRedeemable({ enabled: false, maxUses: 5, usedCount: 0, expiresAt: null }, now),
    { ok: false, reason: 'disabled' }
  );
  assert.deepEqual(
    isInviteRedeemable({ enabled: true, maxUses: 2, usedCount: 2, expiresAt: null }, now),
    { ok: false, reason: 'exhausted' }
  );
  assert.deepEqual(
    isInviteRedeemable({ enabled: true, maxUses: 5, usedCount: 0, expiresAt: '2026-12-20' }, now),
    { ok: false, reason: 'expired' }
  );
});

test('applyRenameTransform handles find/replace, prefix, suffix, and 64-char cap', () => {
  assert.equal(
    applyRenameTransform('DE-Frankfurt | @old_channel', {
      find: '@old_channel',
      replace: '',
      prefix: '[PRO] ',
      suffix: ' ⚡',
      trimSpaces: true,
    }),
    '[PRO] DE-Frankfurt | ⚡'
  );
  const long = applyRenameTransform('A'.repeat(90), { prefix: 'PRE-' });
  assert.equal(long.length, 64);
});

test('renderRedeemPage escapes untrusted HTML strictly', () => {
  assert.equal(escapeHtml('<script>alert(1)</script>'), '&lt;script&gt;alert(1)&lt;/script&gt;');
  const html = renderRedeemPage({
    brandTitle: 'Test<img src=x onerror=alert(1)>',
    code: 'VIP-"><script>x()</script>',
    error: '<script>bad()</script>',
  });
  assert.ok(!html.includes('<script>bad()</script>'));
  assert.ok(!html.includes('<img src=x onerror=alert(1)>'));
  assert.ok(html.includes('&lt;script&gt;bad()&lt;/script&gt;'));
  assert.ok(html.includes('&lt;img src=x onerror=alert(1)&gt;'));
});
