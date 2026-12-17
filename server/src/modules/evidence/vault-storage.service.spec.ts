import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { BadRequestException } from '@nestjs/common';
import type { ConfigService } from '@nestjs/config';
import type { EncryptionService } from '../../common';
import { VaultStorageService } from './vault-storage.service';

describe('VaultStorageService Security & Path Traversal Prevention', () => {
  let tmpRoot: string;
  let storageService: VaultStorageService;

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'safesignal-vault-test-'));
    process.env.EVIDENCE_VAULT_DIR = tmpRoot;

    const configService = {
      get: jest.fn().mockReturnValue(undefined),
    } as unknown as ConfigService;

    const encryptionService = {
      encryptBuffer: jest.fn((b: Buffer) => b),
      decryptBuffer: jest.fn((b: Buffer) => b),
      isVaultEncrypted: jest.fn(() => false),
    } as unknown as EncryptionService;

    storageService = new VaultStorageService(configService, encryptionService);
  });

  afterEach(() => {
    delete process.env.EVIDENCE_VAULT_DIR;
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('rejects relative path traversal sequences instead of stripping them', () => {
    const traversalInputs = [
      '../../../../etc/passwd',
      '../secret.txt',
      'incident-1/../../etc/passwd',
      'incident-1/./../secret.txt',
      '..\\..\\windows\\system32\\config',
      '%2e%2e/%2e%2e/etc/passwd',
      '/etc/passwd',
      'incident-1/file.png\0.jpg',
      '.',
      '..',
    ];

    for (const input of traversalInputs) {
      expect(() => storageService.resolveAndValidatePath(input)).toThrow(
        BadRequestException,
      );
    }
  });

  it('rejects invalid incidentId values in generateVaultKey', () => {
    expect(() => storageService.generateVaultKey('../etc', '.png')).toThrow(
      BadRequestException,
    );
    expect(() =>
      storageService.generateVaultKey('incident/../../etc', '.png'),
    ).toThrow(BadRequestException);
    expect(() => storageService.generateVaultKey('', '.png')).toThrow(
      BadRequestException,
    );
  });

  it('rejects symlinks that point outside the vault root', () => {
    const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'outside-vault-'));
    const outsideFile = path.join(outsideDir, 'secret.txt');
    fs.writeFileSync(outsideFile, 'top-secret');

    const incidentDir = path.join(tmpRoot, 'incident-123');
    fs.mkdirSync(incidentDir, { recursive: true });
    const symlinkPath = path.join(incidentDir, 'escape.txt');

    try {
      fs.symlinkSync(outsideFile, symlinkPath);
      expect(() =>
        storageService.resolveAndValidatePath('incident-123/escape.txt'),
      ).toThrow(BadRequestException);
    } finally {
      fs.rmSync(outsideDir, { recursive: true, force: true });
    }
  });

  it('resolves valid relative vault keys strictly inside the vault root', () => {
    const key = storageService.generateVaultKey('incident-123', '.png');
    const resolved = storageService.resolveAndValidatePath(key);
    expect(resolved.startsWith(fs.realpathSync(tmpRoot))).toBe(true);
  });
});
