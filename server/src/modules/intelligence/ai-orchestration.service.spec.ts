import { ForbiddenException } from '@nestjs/common';
import type { ConfigService } from '@nestjs/config';
import { AnalysisType, Platform } from '@prisma/client';
import type { PrismaService } from '../../prisma/prisma.service';
import type { EvidenceService } from '../evidence/evidence.service';
import type { PrivacyService } from '../privacy/privacy.service';
import { AiEngineClient } from './ai-engine.client';
import { AiOrchestrationService } from './ai-orchestration.service';
import { AiProfileSimilarityClient } from './ai-similarity.client';

describe('AiEngineClient & AiOrchestrationService', () => {
  const userId = '11111111-1111-4111-a111-111111111111';
  const otherUserId = '22222222-2222-4222-a222-222222222222';
  const incidentId = '33333333-3333-4333-a333-333333333333';
  const evidenceId = '44444444-4444-4444-a444-444444444444';

  const originalFetch = global.fetch;

  afterEach(() => {
    global.fetch = originalFetch;
    jest.restoreAllMocks();
  });

  describe('AiEngineClient', () => {
    const configMock = {
      get: jest.fn((key: string) => {
        if (key === 'app.aiEngineUrl') return 'http://127.0.0.1:8000';
        if (key === 'app.aiEngineInternalSecret') return 'internal-secret-value-123456';
        if (key === 'app.aiEngineTimeoutMs') return 2500;
        return undefined;
      }),
    } as unknown as ConfigService;

    it('sends X-Internal-Auth header and validates valid FastAPI abuse payload', async () => {
      const fetchMock = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          is_abusive: true,
          primary_category: 'INSULTS',
          severity: 'HIGH',
          confidence: 0.88,
          labels: [],
          indicators: [],
          detected_indicators: ['Insults'],
          explanations: ['Flagged insults indicator'],
          matched_cues: ['worthless'],
          chunks_evaluated: 1,
          truncated: false,
          original_length: 20,
          evaluated_length: 20,
          inference_backend: 'transformers:unitary/toxic-bert',
          processing_time_ms: 12.5,
          disclaimer: 'Advisory only.',
          model_limitations: 'Context-sensitive.',
        }),
      });
      global.fetch = fetchMock as unknown as typeof fetch;

      const client = new AiEngineClient(configMock);
      const res = await client.analyzeAbuse({ text: 'You are worthless' });

      expect(res?.is_abusive).toBe(true);
      expect(fetchMock).toHaveBeenCalledWith(
        'http://127.0.0.1:8000/analyze/abuse',
        expect.objectContaining({
          method: 'POST',
          headers: expect.objectContaining({
            'X-Internal-Auth': 'internal-secret-value-123456',
            'X-Internal-Service': 'safesignal-server',
          }),
        }),
      );
    });

    it('rejects invalid outgoing response shape and falls back gracefully on network error', async () => {
      global.fetch = jest.fn().mockResolvedValue({
        ok: true,
        json: async () => ({ unexpected: 'malformed-schema' }),
      }) as unknown as typeof fetch;

      const client = new AiEngineClient(configMock);
      expect(await client.analyzeThreat({ text: 'I will hurt you' })).toBeNull();

      global.fetch = jest
        .fn()
        .mockRejectedValue(new Error('ECONNREFUSED')) as unknown as typeof fetch;
      expect(await client.analyzeAbuse({ text: 'test' })).toBeNull();
    });
  });

  describe('AiOrchestrationService', () => {
    let prisma: {
      incident: { findUnique: jest.Mock };
      evidence: { findUnique: jest.Mock };
      officialAccount: { findMany: jest.Mock };
      analysis: { create: jest.Mock; findMany: jest.Mock };
    };
    let aiClient: jest.Mocked<AiEngineClient>;
    let simClient: jest.Mocked<AiProfileSimilarityClient>;
    let evidenceService: jest.Mocked<EvidenceService>;
    let privacyService: jest.Mocked<PrivacyService>;
    let service: AiOrchestrationService;

    beforeEach(() => {
      prisma = {
        incident: { findUnique: jest.fn() },
        evidence: { findUnique: jest.fn() },
        officialAccount: { findMany: jest.fn() },
        analysis: {
          create: jest.fn().mockImplementation(async ({ data }) => ({
            id: 'analysis-uuid-1',
            ...data,
            createdAt: new Date('2026-12-17T22:00:00Z'),
          })),
          findMany: jest.fn().mockResolvedValue([]),
        },
      };

      aiClient = {
        analyzeAbuse: jest.fn().mockResolvedValue(null),
        analyzeThreat: jest.fn().mockResolvedValue(null),
        analyzeOcr: jest.fn().mockResolvedValue(null),
        analyzePrivacy: jest.fn().mockResolvedValue(null),
      } as unknown as jest.Mocked<AiEngineClient>;

      simClient = {
        analyzeProfileSimilarity: jest.fn().mockResolvedValue(null),
      } as unknown as jest.Mocked<AiProfileSimilarityClient>;

      evidenceService = {
        analyzeContentForUser: jest.fn(),
      } as unknown as jest.Mocked<EvidenceService>;

      privacyService = {
        analyzeIntelligent: jest.fn(),
      } as unknown as jest.Mocked<PrivacyService>;

      service = new AiOrchestrationService(
        prisma as unknown as PrismaService,
        aiClient,
        simClient,
        evidenceService,
        privacyService,
      );
    });

    it('falls back cleanly when AI engine is unavailable and stores linked Analysis record', async () => {
      prisma.incident.findUnique.mockResolvedValue({ id: incidentId, userId });
      prisma.evidence.findUnique.mockResolvedValue({ id: evidenceId, userId });

      const res = await service.analyzeThreat(userId, {
        text: 'I will kill you tonight unless you pay!',
        incidentId,
        evidenceId,
      });

      expect(res.analysisId).toBe('analysis-uuid-1');
      expect(res.analysisSource).toBe('LOCAL_FALLBACK');
      expect(res.threatDetected).toBe(true);
      expect(prisma.analysis.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            userId,
            incidentId,
            evidenceId,
            type: AnalysisType.RISK_SCORING,
          }),
        }),
      );
    });

    it('rejects linking analysis to an incident or evidence owned by another user', async () => {
      prisma.incident.findUnique.mockResolvedValue({
        id: incidentId,
        userId: otherUserId,
      });

      await expect(
        service.analyzeAbuse(userId, {
          text: 'Insulting text',
          incidentId,
        }),
      ).rejects.toThrow(ForbiddenException);
    });

    it('persists profile similarity and retrieves user-scoped analysis history', async () => {
      prisma.officialAccount.findMany.mockResolvedValue([
        {
          id: 'off-1',
          userId,
          platform: Platform.X,
          handle: 'safesignal_hq',
          displayName: 'SafeSignal Official',
          profileUrl: 'https://x.com/safesignal_hq',
          verified: false,
          isPrimary: true,
          notes: 'Official updates',
          createdAt: new Date(),
          updatedAt: new Date(),
        },
      ]);

      const simRes = await service.analyzeProfileSimilarity(userId, {
        platform: Platform.X,
        username: 'safes1gnal_hq',
        displayName: 'SafeSignal Official',
      });

      expect(simRes.analysisId).toBe('analysis-uuid-1');
      expect(simRes.level).toBe('HIGH_SIMILARITY');

      prisma.analysis.findMany.mockResolvedValueOnce([
        {
          id: 'analysis-uuid-1',
          type: AnalysisType.SIMILARITY_CHECK,
          incidentId: null,
          evidenceId: null,
          officialAccountId: 'off-1',
          suspiciousProfileId: null,
          summary: 'High similarity',
          confidence: 0.85,
          result: { module: 'PROFILE_SIMILARITY' },
          createdAt: new Date('2026-12-17T22:00:00Z'),
        },
      ]);

      const history = await service.getAnalysisHistory(userId, {
        type: AnalysisType.SIMILARITY_CHECK,
      });
      expect(history).toHaveLength(1);
      expect(history[0].type).toBe(AnalysisType.SIMILARITY_CHECK);
    });
  });
});
