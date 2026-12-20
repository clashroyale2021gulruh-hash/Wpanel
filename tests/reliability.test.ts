import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  createEncryptedBackupArchive,
  decryptAndValidateBackup,
  resolveSafeBackupPath,
  rotateBackups,
} from '../server/backups.ts';
import { decryptBackupPayload, encryptBackupPayload, redactSecrets } from '../server/crypto.ts';
import type { BackupRecord } from '../src/types.ts';
import { buildXrayConfig, generateRealityKeypair, generateShortId } from '../server/xrayCore.ts';

function sampleValidXrayConfigJson(): string {
  const kp = generateRealityKeypair();
  const cfg = buildXrayConfig(
    [
      {
        id: 'u1',
        name: 'alice',
        uuid: '11111111-1111-4111-8111-111111111111',
        subToken: 'token-1234567890abcdef',
        enabled: true,
        trafficLimitGb: 50,
        uploadBytes: 0,
        downloadBytes: 0,
        expiresAt: null,
        notes: '',
        ownerAdminId: 'adm-owner',
        allowedServerIds: ['srv-1'],
        protocol: 'vless-reality',
        ssPassword: '',
        hy2Password: '',
        maxDevices: null,
        onHold: false,
        onHoldDays: null,
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
        lastSeenAt: null,
        disabledReason: null,
      },
    ],
    {
      serverAddress: 'vpn.example.com',
      port: 443,
      sni: 'www.microsoft.com',
      serverNames: ['www.microsoft.com'],
      dest: 'www.microsoft.com:443',
      fingerprint: 'chrome',
      flow: 'xtls-rprx-vision',
      networkType: 'tcp',
      publicKey: kp.publicKey,
      privateKey: kp.privateKey,
      shortIds: [generateShortId(8)],
      statsApiPort: 10085,
      statsIntervalSeconds: 180,
      panelPublicUrl: '',
      xrayLogLevel: 'warning',
      subProfileTitle: 'VPN',
      subUpdateIntervalHours: 6,
      subSupportUrl: '',
      subWebPageUrl: '',
      subAnnounceText: '',
      happRoutingPreset: 'balanced-ru',
      happEnableFragment: true,
    }
  );
  return JSON.stringify(cfg, null, 2);
}

test('backup encryption round-trip succeeds and rejects wrong key or tampered payload', () => {
  const secretPayload = JSON.stringify({ hello: 'world', users: [1, 2, 3] });
  const env = encryptBackupPayload(secretPayload, 'unit-test-backup-key-A');
  assert.ok(env.startsWith('enc:bak:v1:'));

  const decrypted = decryptBackupPayload(env, 'unit-test-backup-key-A');
  assert.equal(decrypted, secretPayload);

  assert.throws(() => decryptBackupPayload(env, 'wrong-backup-key-B'));

  const parts = env.split('.');
  const lastChar = parts[2].slice(-1);
  parts[2] = parts[2].slice(0, -1) + (lastChar === 'A' ? 'B' : 'A');
  assert.throws(() => decryptBackupPayload(parts.join('.'), 'unit-test-backup-key-A'));
});

test('backup archive creation, checksum verification, and rotation keep strictly 14 files', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xray-bk-test-'));
  try {
    const validCfg = sampleValidXrayConfigJson();
    const records: BackupRecord[] = [];
    for (let i = 0; i < 18; i++) {
      const { record, filePath } = createEncryptedBackupArchive({
        trigger: 'scheduled',
        dbSnapshot: { schemaVersion: 4, users: [] },
        serverConfigs: { 'srv-1': validCfg },
        backupDir: tmpDir,
        encryptionKeyOverride: 'test-rot-key-123456',
      });
      record.createdAt = new Date(Date.UTC(2026, 0, i + 1, 0, 0, 0)).toISOString();
      assert.ok(fs.existsSync(filePath));
      records.push(record);
    }

    const { kept, deleted } = rotateBackups(records, 14, tmpDir);
    assert.equal(kept.length, 14);
    assert.equal(deleted.length, 4);

    const remainingFiles = fs.readdirSync(tmpDir).filter((f) => f.endsWith('.enc'));
    assert.equal(remainingFiles.length, 14);

    for (const d of deleted) {
      assert.equal(fs.existsSync(path.join(tmpDir, d.fileName)), false);
    }

    const newestPath = resolveSafeBackupPath(kept[0].fileName, tmpDir);
    const check = decryptAndValidateBackup({
      filePath: newestPath,
      expectedSha256: kept[0].sha256,
      encryptionKeyOverride: 'test-rot-key-123456',
    });
    assert.equal(check.valid, true);
    assert.equal(check.errors.length, 0);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('restore validation rejects invalid Xray config and checksum mismatch', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'xray-bk-invalid-'));
  try {
    const { record, filePath } = createEncryptedBackupArchive({
      trigger: 'manual',
      dbSnapshot: { schemaVersion: 4, users: [] },
      serverConfigs: {
        'srv-bad': JSON.stringify({
          inbounds: [{ protocol: 'vless', settings: { clients: [{ id: 'not-a-uuid' }] } }],
          outbounds: [],
        }),
      },
      backupDir: tmpDir,
      encryptionKeyOverride: 'test-val-key-123',
    });

    const badCfgCheck = decryptAndValidateBackup({
      filePath,
      expectedSha256: record.sha256,
      encryptionKeyOverride: 'test-val-key-123',
    });
    assert.equal(badCfgCheck.valid, false);
    assert.ok(badCfgCheck.errors.length > 0);

    const badShaCheck = decryptAndValidateBackup({
      filePath,
      expectedSha256: 'deadbeef'.repeat(8),
      encryptionKeyOverride: 'test-val-key-123',
    });
    assert.equal(badShaCheck.valid, false);
    assert.match(badShaCheck.errors[0], /checksum/i);

    assert.throws(() => resolveSafeBackupPath('../secret.enc', tmpDir));
    assert.throws(() => resolveSafeBackupPath('archive.json', tmpDir));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('redactSecrets strips passwords, privateKey fields, and encrypted blobs', () => {
  const sample =
    'Error reading {"privateKey":"my-x25519-priv","password":"super-secret-password"} enc:bak:v1:iv.tag.data';
  const clean = redactSecrets(sample);
  assert.equal(clean.includes('my-x25519-priv'), false);
  assert.equal(clean.includes('super-secret-password'), false);
  assert.equal(clean.includes('enc:bak:v1:'), false);
});
