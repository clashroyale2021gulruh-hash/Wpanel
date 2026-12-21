import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  computeNodeFingerprint,
  decodeSubscriptionBody,
  deduplicateNodes,
  validateSubscriptionUrl,
} from '../server/subAggregator.ts';
import { resolveDataDir } from '../server/store.ts';
import { parseManyNodeUris } from '../server/nodeUriParser.ts';

test('validateSubscriptionUrl blocks non-http schemes and private/local hosts', async () => {
  const badUrls = [
    'file:///etc/passwd',
    'javascript:alert(1)',
    'http://localhost/sub',
    'http://127.0.0.1:8080/sub',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/sub',
    'http://192.168.1.1/sub',
    'http://172.16.0.1/sub',
    'http://[::1]/sub',
    'http://internal.local/sub',
    'not-a-url',
  ];

  for (const url of badUrls) {
    const res = await validateSubscriptionUrl(url);
    assert.equal(res.ok, false, `Expected ${url} to be blocked`);
  }

  // Public IPv4 literal avoids DNS lookup in CI/sandbox
  const okRes = await validateSubscriptionUrl('https://1.1.1.1/sub/feed');
  assert.equal(okRes.ok, true);
});

test('decodeSubscriptionBody decodes plaintext and base64 subscription feeds', () => {
  const plain =
    'ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@67.220.67.58:19999#US%201\n' +
    'ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@38.91.100.149:19999#US%202';

  assert.equal(decodeSubscriptionBody(plain), plain);

  const b64 = Buffer.from(plain, 'utf8').toString('base64');
  assert.equal(decodeSubscriptionBody(b64), plain);
});

test('deduplicateNodes removes exact duplicates while keeping distinct hosts', () => {
  const feed = [
    'ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@67.220.67.58:19999#US%20%F0%9F%87%BA%F0%9F%87%B8%20%7C%20%40Raydikalx%20%7C%206EC605',
    'ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@67.220.67.58:19999#US%20Duplicate%20Label',
    'ss://aes-256-gcm:ZRpgaBeGxtENIXgvhpkZBKz9GnWRS2dYcx9O+a2iwN4=@38.91.100.149:19999#hamedp71%3A%3A%F0%9F%87%BA%F0%9F%87%B8',
  ].join('\n');

  const { parsed, errors } = parseManyNodeUris(feed);
  assert.equal(errors.length, 0);
  assert.equal(parsed.length, 3);

  const { unique, duplicatesRemoved } = deduplicateNodes(parsed);
  assert.equal(duplicatesRemoved, 1);
  assert.equal(unique.length, 2);
  assert.notEqual(computeNodeFingerprint(unique[0]), computeNodeFingerprint(unique[1]));
});

test('resolveDataDir switches to tmpdir on Netlify/serverless and respects explicit DATA_DIR', () => {
  assert.equal(resolveDataDir({}), path.resolve(process.cwd(), 'data'));
  assert.equal(resolveDataDir({ NETLIFY: 'true' }), path.join(os.tmpdir(), 'vpn-panel-data'));
  assert.equal(resolveDataDir({ AWS_LAMBDA_FUNCTION_NAME: 'fn' }), path.join(os.tmpdir(), 'vpn-panel-data'));
  assert.equal(resolveDataDir({ NETLIFY: 'true', DATA_DIR: '/custom/panel-data' }), path.resolve('/custom/panel-data'));
});
