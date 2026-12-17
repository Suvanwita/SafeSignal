import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { INestApplication } from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { AbuseCategory, Severity } from '@prisma/client';
import request from 'supertest';
import { AppModule } from '../src/app.module';
import { createGlobalValidationPipe } from '../src/common';
import { validateEnv } from '../src/config';
import { AuthService } from '../src/modules/auth/auth.service';
import { EvidenceService } from '../src/modules/evidence/evidence.service';
import { MAX_EVIDENCE_FILE_SIZE_BYTES } from '../src/modules/evidence/vault-file-validator';
import { PrismaService } from '../src/prisma/prisma.service';

const rootEnvPath = path.resolve(__dirname, '../../.env');
if (!process.env.DATABASE_URL && fs.existsSync(rootEnvPath)) {
  process.loadEnvFile(rootEnvPath);
}

describe('Security Regression Suite (Integration)', () => {
  let app: INestApplication;
  let prisma: PrismaService;
  let authService: AuthService;
  let evidenceService: EvidenceService;
  const createdUserIds: string[] = [];

  beforeAll(async () => {
    const moduleRef = await Test.createTestingModule({
      imports: [AppModule],
    }).compile();

    const nestApp = moduleRef.createNestApplication();
    nestApp.setGlobalPrefix('api/v1');
    nestApp.useGlobalPipes(createGlobalValidationPipe());
    nestApp.enableCors({
      origin: (requestOrigin, callback) => {
        if (!requestOrigin) return callback(null, true);
        if (requestOrigin === 'http://localhost:3000') {
          return callback(null, true);
        }
        return callback(null, false);
      },
      credentials: true,
    });

    await nestApp.init();
    app = nestApp;
    prisma = app.get(PrismaService);
    authService = app.get(AuthService);
    evidenceService = app.get(EvidenceService);
  });

  afterEach(async () => {
    if (createdUserIds.length > 0) {
      await prisma.user.deleteMany({
        where: { id: { in: createdUserIds } },
      });
      createdUserIds.length = 0;
    }
  });

  afterAll(async () => {
    await app.close();
  });

  async function registerUser(prefix = 'sec'): Promise<{
    userId: string;
    accessToken: string;
  }> {
    const email = `${prefix}-${randomUUID()}@safesignal.org`;
    const res = await authService.register({
      email,
      password: 'StrongPassword123!',
      displayName: `User ${prefix}`,
    });
    createdUserIds.push(res.user.id);
    return {
      userId: res.user.id,
      accessToken: res.accessToken,
    };
  }

  it('never leaks evidence storageKey in GET /incidents/:id detail responses', async () => {
    const alice = await registerUser('alice-key-mask');

    const incRes = await request(app.getHttpServer())
      .post('/api/v1/incidents')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        title: 'Storage Key Masking Case',
        category: AbuseCategory.HARASSMENT,
        severity: Severity.HIGH,
      })
      .expect(201);
    const incidentId = incRes.body.data.id;

    await request(app.getHttpServer())
      .post('/api/v1/evidence/upload')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .field('incidentId', incidentId)
      .attach('file', Buffer.from('Secret evidence log', 'utf-8'), 'log.txt')
      .expect(201);

    const detailRes = await request(app.getHttpServer())
      .get(`/api/v1/incidents/${incidentId}`)
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .expect(200);

    expect(detailRes.body.data.evidence).toHaveLength(1);
    expect(detailRes.body.data.evidence[0].storageKey).toBeNull();
  });

  it('enforces persistent single-use download token replay protection across cache clears and redacts token in error metadata', async () => {
    const alice = await registerUser('alice-token-persist');

    const incRes = await request(app.getHttpServer())
      .post('/api/v1/incidents')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        title: 'Persistent Token Replay Test',
        category: AbuseCategory.THREATS,
        severity: Severity.HIGH,
      })
      .expect(201);

    const uploadRes = await request(app.getHttpServer())
      .post('/api/v1/evidence/upload')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .field('incidentId', incRes.body.data.id)
      .attach('file', Buffer.from('Sensitive file', 'utf-8'), 'note.txt')
      .expect(201);
    const evidenceId = uploadRes.body.data.id;

    const tokenRes = await request(app.getHttpServer())
      .post(`/api/v1/evidence/${evidenceId}/download-token`)
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .expect(201);
    const downloadToken = tokenRes.body.data.token as string;

    // First download succeeds
    await request(app.getHttpServer())
      .get(`/api/v1/evidence/${evidenceId}/download?token=${encodeURIComponent(downloadToken)}`)
      .expect(200);

    // Simulate process restart clearing the in-memory consumedDownloadTokens map
    (
      evidenceService as unknown as { consumedDownloadTokens: Map<string, number> }
    ).consumedDownloadTokens.clear();

    // Replay must still be blocked by persistent audit log check, and ?token= must be redacted in meta.path
    const replayRes = await request(app.getHttpServer())
      .get(`/api/v1/evidence/${evidenceId}/download?token=${encodeURIComponent(downloadToken)}`)
      .expect(401);

    expect(replayRes.body.error.code).toBe('DOWNLOAD_TOKEN_ALREADY_USED');
    expect(replayRes.body.meta.path).not.toContain(downloadToken);
    expect(replayRes.body.meta.path).toContain('token=%5BREDACTED%5D');
  });

  it('rejects evidence downloads for deactivated users even with a valid download token', async () => {
    const alice = await registerUser('alice-deactivated');

    const incRes = await request(app.getHttpServer())
      .post('/api/v1/incidents')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        title: 'Deactivated User Token Case',
        category: AbuseCategory.STALKING,
        severity: Severity.MEDIUM,
      })
      .expect(201);

    const uploadRes = await request(app.getHttpServer())
      .post('/api/v1/evidence/upload')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .field('incidentId', incRes.body.data.id)
      .attach('file', Buffer.from('Evidence content', 'utf-8'), 'evidence.txt')
      .expect(201);
    const evidenceId = uploadRes.body.data.id;

    const tokenRes = await request(app.getHttpServer())
      .post(`/api/v1/evidence/${evidenceId}/download-token`)
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .expect(201);
    const downloadToken = tokenRes.body.data.token as string;

    await prisma.user.update({
      where: { id: alice.userId },
      data: { isActive: false },
    });

    await request(app.getHttpServer())
      .get(`/api/v1/evidence/${evidenceId}/download?token=${encodeURIComponent(downloadToken)}`)
      .expect(401);
  });

  it('returns 413 FILE_TOO_LARGE instead of 500 when Multer file size limit is exceeded', async () => {
    const alice = await registerUser('alice-oversized');

    const incRes = await request(app.getHttpServer())
      .post('/api/v1/incidents')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        title: 'Oversized Upload Case',
        category: AbuseCategory.OTHER,
        severity: Severity.LOW,
      })
      .expect(201);

    const oversizedBuffer = Buffer.alloc(MAX_EVIDENCE_FILE_SIZE_BYTES + 1024, 0x41);
    const uploadRes = await request(app.getHttpServer())
      .post('/api/v1/evidence/upload')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .field('incidentId', incRes.body.data.id)
      .attach('file', oversizedBuffer, 'huge.txt')
      .expect(413);

    expect(['FILE_TOO_LARGE', 'PAYLOAD_TOO_LARGE']).toContain(
      uploadRes.body.error.code,
    );
  });

  it('enforces DTO validation on Safety Intelligence analyze-incident/report and Privacy endpoints', async () => {
    const alice = await registerUser('alice-validation');

    const incRes = await request(app.getHttpServer())
      .post('/api/v1/incidents')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        title: 'Validation Regression Incident',
        category: AbuseCategory.HARASSMENT,
      })
      .expect(201);
    const incidentId = incRes.body.data.id;

    // 1. Regression for erased Partial<AnalyzeSafetyTextDto>: unknown fields & invalid types must return 400
    await request(app.getHttpServer())
      .post(`/api/v1/intelligence/safety/analyze-incident/${incidentId}`)
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        unexpectedField: 'should-be-rejected',
        customThreatKeywords: [12345],
      })
      .expect(400);

    // 2. Regression for Privacy Scan non-UUID incidentId returning 400 instead of 500
    await request(app.getHttpServer())
      .post('/api/v1/privacy/scan')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        text: 'Email: test@example.org',
        incidentId: 'not-a-valid-uuid',
      })
      .expect(400);

    // 3. Regression for Privacy Redact customCategoryPlaceholders validation
    await request(app.getHttpServer())
      .post('/api/v1/privacy/redact')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        text: 'Email: test@example.org',
        customCategoryPlaceholders: {
          INVALID_CATEGORY: '[X]',
        },
      })
      .expect(400);

    await request(app.getHttpServer())
      .post('/api/v1/privacy/redact')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        text: 'Email: test@example.org',
        customCategoryPlaceholders: {
          EMAIL: 'x'.repeat(100),
        },
      })
      .expect(400);
  });

  it('rejects disallowed CORS origins cleanly without 500 and validates CORS/JWT env rules', async () => {
    const res = await request(app.getHttpServer())
      .get('/api/v1/health')
      .set('Origin', 'https://evil.attacker.example')
      .expect(200);

    expect(res.headers['access-control-allow-origin']).toBeUndefined();

    expect(() =>
      validateEnv({
        DATABASE_URL: 'postgresql://user:pass@localhost:5432/db',
        JWT_SECRET: 'too-short-secret',
        EVIDENCE_ENCRYPTION_KEY: '0123456789abcdef'.repeat(4),
        CORS_ORIGIN: 'http://localhost:3000',
      }),
    ).toThrow('at least 32 characters');

    expect(() =>
      validateEnv({
        DATABASE_URL: 'postgresql://user:pass@localhost:5432/db',
        JWT_SECRET: 'a-strong-secret-with-more-than-32-chars',
        EVIDENCE_ENCRYPTION_KEY: 'ab'.repeat(32),
        CORS_ORIGIN: 'http://localhost:3000',
      }),
    ).toThrow('repeated byte');

    expect(() =>
      validateEnv({
        DATABASE_URL: 'postgresql://user:pass@localhost:5432/db',
        JWT_SECRET: 'a-strong-secret-with-more-than-32-chars',
        EVIDENCE_ENCRYPTION_KEY: '0123456789abcdef'.repeat(4),
        CORS_ORIGIN: 'http://localhost:3000, *',
      }),
    ).toThrow('wildcard "*"');
  });

  it('blocks cross-user IDOR across evidence audit, pdf report, timeline, and evidence attachment', async () => {
    const alice = await registerUser('alice-idor');
    const mallory = await registerUser('mallory-idor');

    const incRes = await request(app.getHttpServer())
      .post('/api/v1/incidents')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .send({
        title: 'Alice Confidential Case',
        category: AbuseCategory.EXTORTION,
        severity: Severity.CRITICAL,
      })
      .expect(201);
    const aliceIncidentId = incRes.body.data.id;

    const uploadRes = await request(app.getHttpServer())
      .post('/api/v1/evidence/upload')
      .set('Authorization', `Bearer ${alice.accessToken}`)
      .field('incidentId', aliceIncidentId)
      .attach('file', Buffer.from('Confidential extortion note', 'utf-8'), 'extort.txt')
      .expect(201);
    const aliceEvidenceId = uploadRes.body.data.id;

    await request(app.getHttpServer())
      .get(`/api/v1/evidence/${aliceEvidenceId}/audit`)
      .set('Authorization', `Bearer ${mallory.accessToken}`)
      .expect(403);

    await request(app.getHttpServer())
      .get(`/api/v1/incidents/${aliceIncidentId}/report/pdf`)
      .set('Authorization', `Bearer ${mallory.accessToken}`)
      .expect(403);

    await request(app.getHttpServer())
      .get(`/api/v1/incidents/${aliceIncidentId}/timeline`)
      .set('Authorization', `Bearer ${mallory.accessToken}`)
      .expect(403);

    await request(app.getHttpServer())
      .post(`/api/v1/incidents/${aliceIncidentId}/evidence`)
      .set('Authorization', `Bearer ${mallory.accessToken}`)
      .send({ title: 'Mallory injected evidence' })
      .expect(403);
  });
});
