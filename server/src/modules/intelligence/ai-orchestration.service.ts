import { BadRequestException, Injectable, Optional } from '@nestjs/common';
import { AnalysisType, Prisma } from '@prisma/client';
import { assertOwnedResource } from '../../common';
import { PrismaService } from '../../prisma/prisma.service';
import { EvidenceService } from '../evidence/evidence.service';
import { PrivacyService } from '../privacy/privacy.service';
import { AiEngineClient } from './ai-engine.client';
import { AiProfileSimilarityClient } from './ai-similarity.client';
import type {
  AiAnalysisHistoryItem,
  AnalyzeAiAbuseDto,
  AnalyzeAiOcrDto,
  AnalyzeAiPrivacyDto,
  AnalyzeAiProfileSimilarityDto,
  AnalyzeAiThreatDto,
  ListAiHistoryQueryDto,
} from './dto/ai-orchestration.dto';
import { SafetyRuleEngine } from './safety-engine/safety-rule-engine';
import { analyzeSuspiciousProfileAgainstOfficialAccounts } from './similarity-analyzer';

@Injectable()
export class AiOrchestrationService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly aiEngineClient: AiEngineClient,
    private readonly aiSimilarityClient: AiProfileSimilarityClient,
    @Optional() private readonly evidenceService?: EvidenceService,
    @Optional() private readonly privacyService?: PrivacyService,
  ) {}

  private async verifyLinks(
    userId: string,
    incidentId?: string,
    evidenceId?: string,
  ): Promise<void> {
    if (incidentId) {
      const incident = await this.prisma.incident.findUnique({
        where: { id: incidentId },
        select: { id: true, userId: true },
      });
      assertOwnedResource(incident, userId, 'Incident');
    }
    if (evidenceId) {
      const evidence = await this.prisma.evidence.findUnique({
        where: { id: evidenceId },
        select: { id: true, userId: true },
      });
      assertOwnedResource(evidence, userId, 'Evidence');
    }
  }

  async analyzeAbuse(
    userId: string,
    dto: AnalyzeAiAbuseDto,
  ): Promise<Record<string, unknown>> {
    await this.verifyLinks(userId, dto.incidentId, dto.evidenceId);

    const aiRes = await this.aiEngineClient.analyzeAbuse({
      text: dto.text,
      threshold: dto.threshold,
      custom_keywords: dto.customKeywords,
    });

    const analysisSource = aiRes ? 'AI_ENGINE' : 'LOCAL_FALLBACK';
    let payload: Record<string, unknown>;
    let summary: string;
    let confidence: number;

    if (aiRes) {
      summary = `Abuse indicator check: ${aiRes.primary_category} (${aiRes.severity}; confidence ${aiRes.confidence.toFixed(2)}).`;
      confidence = aiRes.confidence;
      payload = {
        analysisSource,
        module: 'ABUSE',
        isAbusive: aiRes.is_abusive,
        primaryCategory: aiRes.primary_category,
        severity: aiRes.severity,
        confidence: aiRes.confidence,
        detectedIndicators: aiRes.detected_indicators,
        indicators: aiRes.indicators,
        explanations: aiRes.explanations,
        matchedCues: aiRes.matched_cues,
        inferenceBackend: aiRes.inference_backend,
        disclaimer: aiRes.disclaimer,
        modelLimitations: aiRes.model_limitations,
        contextNote: aiRes.context_note ?? null,
      };
    } else {
      const fallback = SafetyRuleEngine.analyze(dto.text, {
        customAbuseKeywords: dto.customKeywords,
      });
      const abuseSignals = fallback.indicators.filter(
        (i) => i.category === 'ABUSIVE_LANGUAGE' || i.category === 'HARASSMENT',
      );
      confidence = Number((fallback.overallScore / 100).toFixed(4));
      summary = `Local fallback abuse check: ${fallback.riskLevel} risk (${abuseSignals.length} indicator(s)).`;
      payload = {
        analysisSource,
        module: 'ABUSE',
        isAbusive: abuseSignals.length > 0,
        primaryCategory: fallback.category,
        severity: fallback.riskLevel,
        confidence,
        detectedIndicators: abuseSignals.map((i) => i.title),
        indicators: abuseSignals,
        explanations: fallback.explanations,
        matchedCues: abuseSignals.flatMap((i) => i.matchedTerms),
        inferenceBackend: 'ts-safety-rule-engine-fallback',
        disclaimer: fallback.disclaimer,
      };
    }

    const saved = await this.prisma.analysis.create({
      data: {
        userId,
        incidentId: dto.incidentId ?? null,
        evidenceId: dto.evidenceId ?? null,
        type: AnalysisType.CONTENT_CLASSIFICATION,
        summary,
        confidence,
        result: payload as Prisma.InputJsonValue,
      },
    });

    return {
      analysisId: saved.id,
      incidentId: saved.incidentId,
      evidenceId: saved.evidenceId,
      createdAt: saved.createdAt.toISOString(),
      ...payload,
    };
  }

  async analyzeThreat(
    userId: string,
    dto: AnalyzeAiThreatDto,
  ): Promise<Record<string, unknown>> {
    await this.verifyLinks(userId, dto.incidentId, dto.evidenceId);

    const aiRes = await this.aiEngineClient.analyzeThreat({
      text: dto.text,
      threshold: dto.threshold,
    });

    const analysisSource = aiRes ? 'AI_ENGINE' : 'LOCAL_FALLBACK';
    let payload: Record<string, unknown>;
    let summary: string;
    let confidence: number;

    if (aiRes) {
      summary = `Threat-language analysis: ${aiRes.risk_level} risk (${aiRes.context_classification}; top=${aiRes.top_threat_type}).`;
      confidence = aiRes.overall_score;
      payload = {
        analysisSource,
        module: 'THREAT',
        threatDetected: aiRes.threat_detected,
        riskLevel: aiRes.risk_level,
        overallScore: aiRes.overall_score,
        topThreatType: aiRes.top_threat_type,
        contextClassification: aiRes.context_classification,
        negationDetected: aiRes.negation_detected,
        detectedIndicators: aiRes.detected_indicators,
        indicators: aiRes.indicators,
        relevantSpans: aiRes.relevant_spans,
        explanation: aiRes.explanation,
        explanations: aiRes.explanations,
        suggestedSafetyActions: aiRes.suggested_safety_actions,
        urgentAssistanceNotice: aiRes.urgent_assistance_notice,
        inferenceBackend: aiRes.inference_backend,
        disclaimer: aiRes.disclaimer,
      };
    } else {
      const fallback = SafetyRuleEngine.analyze(dto.text);
      const threatSignals = fallback.indicators.filter(
        (i) => i.category === 'THREATS',
      );
      confidence = Number((fallback.overallScore / 100).toFixed(4));
      summary = `Local fallback threat check: ${fallback.riskLevel} risk (${threatSignals.length} cue(s)).`;
      payload = {
        analysisSource,
        module: 'THREAT',
        threatDetected: threatSignals.length > 0,
        riskLevel: fallback.riskLevel,
        overallScore: confidence,
        topThreatType: threatSignals[0]?.title ?? 'none',
        contextClassification: threatSignals.length > 0 ? 'explicit_threat' : 'benign',
        negationDetected: false,
        detectedIndicators: threatSignals.map((i) => i.title),
        indicators: threatSignals,
        relevantSpans: [],
        explanation: fallback.summary,
        explanations: fallback.explanations,
        suggestedSafetyActions: fallback.suggestedActions,
        urgentAssistanceNotice:
          'Automated threat analysis is probabilistic. For urgent real-world danger, contact emergency services immediately.',
        inferenceBackend: 'ts-safety-rule-engine-fallback',
        disclaimer: fallback.disclaimer,
      };
    }

    const saved = await this.prisma.analysis.create({
      data: {
        userId,
        incidentId: dto.incidentId ?? null,
        evidenceId: dto.evidenceId ?? null,
        type: AnalysisType.RISK_SCORING,
        summary,
        confidence,
        result: payload as Prisma.InputJsonValue,
      },
    });

    return {
      analysisId: saved.id,
      incidentId: saved.incidentId,
      evidenceId: saved.evidenceId,
      createdAt: saved.createdAt.toISOString(),
      ...payload,
    };
  }

  async analyzeProfileSimilarity(
    userId: string,
    dto: AnalyzeAiProfileSimilarityDto,
  ): Promise<Record<string, unknown>> {
    await this.verifyLinks(userId, dto.incidentId, undefined);

    const officialAccounts = await this.prisma.officialAccount.findMany({
      where: { userId },
      orderBy: [{ isPrimary: 'desc' }, { createdAt: 'desc' }],
    });

    const aiResult = await this.aiSimilarityClient.analyzeProfileSimilarity(
      {
        platform: dto.platform,
        username: dto.username,
        displayName: dto.displayName ?? null,
        profileUrl: dto.profileUrl ?? null,
        bio: dto.bio ?? null,
        profileImageBase64: dto.profileImageBase64 ?? null,
      },
      officialAccounts,
    );

    const result =
      aiResult ??
      analyzeSuspiciousProfileAgainstOfficialAccounts(
        {
          platform: dto.platform,
          username: dto.username,
          displayName: dto.displayName ?? null,
          profileUrl: dto.profileUrl ?? null,
          bio: dto.bio ?? null,
        },
        officialAccounts,
      );

    const saved = await this.prisma.analysis.create({
      data: {
        userId,
        incidentId: dto.incidentId ?? null,
        officialAccountId: result.matchedOfficialAccountId,
        type: AnalysisType.SIMILARITY_CHECK,
        summary: result.summary,
        confidence: Number((result.overallScore / 100).toFixed(4)),
        result: {
          module: 'PROFILE_SIMILARITY',
          ...result,
        } as unknown as Prisma.InputJsonValue,
      },
    });

    return {
      analysisId: saved.id,
      incidentId: saved.incidentId,
      createdAt: saved.createdAt.toISOString(),
      module: 'PROFILE_SIMILARITY',
      ...result,
    };
  }

  async analyzeOcr(
    userId: string,
    dto: AnalyzeAiOcrDto,
  ): Promise<Record<string, unknown>> {
    await this.verifyLinks(userId, dto.incidentId, dto.evidenceId);

    if (!dto.evidenceId && !dto.fileBase64) {
      throw new BadRequestException({
        code: 'VALIDATION_ERROR',
        message: 'Provide either an evidenceId or fileBase64 payload for OCR.',
      });
    }

    let resultPayload: Record<string, unknown>;
    let summary: string;

    if (dto.evidenceId) {
      if (!this.evidenceService) {
        throw new BadRequestException({
          code: 'EVIDENCE_SERVICE_UNAVAILABLE',
          message: 'Evidence content extraction service is unavailable.',
        });
      }
      const extracted = await this.evidenceService.analyzeContentForUser(
        userId,
        dto.evidenceId,
        {
          preprocessMode: dto.preprocessMode,
          minConfidence: dto.minConfidence,
        },
      );
      summary = `OCR/document extraction (${extracted.processingMetadata.detectedFormat}): ${extracted.wordCount} word(s), ${extracted.regionCount} region(s).`;
      resultPayload = {
        module: 'OCR',
        analysisSource:
          extracted.inferenceBackend === 'local-evidence-fallback'
            ? 'LOCAL_FALLBACK'
            : 'AI_ENGINE',
        ...extracted,
      };
    } else {
      const aiRes = await this.aiEngineClient.analyzeOcr({
        file_base64: dto.fileBase64!,
        filename: dto.filename,
        preprocess_mode: dto.preprocessMode,
        min_confidence: dto.minConfidence,
      });

      if (!aiRes) {
        throw new BadRequestException({
          code: 'AI_ENGINE_UNAVAILABLE',
          message:
            'Image OCR service is temporarily unavailable for raw file payloads. Store the file in Evidence Vault or retry once the AI engine is reachable.',
        });
      }

      summary = `OCR/document extraction (${aiRes.processing_metadata.detected_format}): ${aiRes.word_count} word(s), ${aiRes.region_count} region(s).`;
      resultPayload = {
        module: 'OCR',
        analysisSource: 'AI_ENGINE',
        fullText: aiRes.full_text,
        lineCount: aiRes.line_count,
        wordCount: aiRes.word_count,
        regionCount: aiRes.region_count,
        averageConfidence: aiRes.average_confidence,
        textRegions: aiRes.text_regions,
        processingMetadata: aiRes.processing_metadata,
        isUntrustedContent: true,
        securityNotice: aiRes.security_notice,
        inferenceBackend: aiRes.inference_backend,
      };
    }

    const saved = await this.prisma.analysis.create({
      data: {
        userId,
        incidentId: dto.incidentId ?? null,
        evidenceId: dto.evidenceId ?? null,
        type: AnalysisType.METADATA_EXTRACTION,
        summary,
        confidence:
          typeof resultPayload.averageConfidence === 'number'
            ? resultPayload.averageConfidence
            : null,
        result: resultPayload as Prisma.InputJsonValue,
      },
    });

    return {
      analysisId: saved.id,
      incidentId: saved.incidentId,
      evidenceId: saved.evidenceId,
      createdAt: saved.createdAt.toISOString(),
      ...resultPayload,
    };
  }

  async analyzePrivacy(
    userId: string,
    dto: AnalyzeAiPrivacyDto,
  ): Promise<Record<string, unknown>> {
    await this.verifyLinks(userId, dto.incidentId, dto.evidenceId);

    if (!this.privacyService) {
      throw new BadRequestException({
        code: 'PRIVACY_SERVICE_UNAVAILABLE',
        message: 'Privacy analysis service is unavailable.',
      });
    }

    const privacyRes = await this.privacyService.analyzeIntelligent(
      {
        text: dto.text,
        evidenceId: dto.evidenceId,
        imageBase64: dto.imageBase64,
        customIdentifiers: dto.customIdentifiers,
        strategy: dto.strategy,
        excludedEntityIds: dto.excludedEntityIds,
      },
      userId,
    );

    const summary = `Privacy PII scan: ${privacyRes.totalEntities} sensitive entity(ies) detected (${privacyRes.redactionCount} redaction(s) selected).`;
    // Persist redaction summary & sanitized output only (avoid storing raw unredacted personal identifiers in summary logs)
    const persistedPayload = {
      module: 'PRIVACY',
      analysisSource:
        privacyRes.inferenceBackend === 'ts-in-memory-fallback'
          ? 'LOCAL_FALLBACK'
          : 'AI_ENGINE',
      hasPii: privacyRes.hasPii,
      totalEntities: privacyRes.totalEntities,
      entityCounts: privacyRes.entityCounts,
      categoryCounts: privacyRes.categoryCounts,
      redactedText: privacyRes.redactedText,
      redactionCount: privacyRes.redactionCount,
      appliedStrategy: privacyRes.appliedStrategy,
      sourceKind: privacyRes.sourceKind,
      originalEvidenceModified: privacyRes.originalEvidenceModified,
      externalApiUsed: privacyRes.externalApiUsed,
      imperfectionNotice: privacyRes.imperfectionNotice,
      inferenceBackend: privacyRes.inferenceBackend,
    };

    const saved = await this.prisma.analysis.create({
      data: {
        userId,
        incidentId: dto.incidentId ?? null,
        evidenceId: dto.evidenceId ?? null,
        type: AnalysisType.SUMMARY,
        summary,
        confidence: privacyRes.hasPii ? 0.85 : 0.1,
        result: persistedPayload as Prisma.InputJsonValue,
      },
    });

    return {
      analysisId: saved.id,
      incidentId: saved.incidentId,
      evidenceId: saved.evidenceId,
      createdAt: saved.createdAt.toISOString(),
      ...privacyRes,
    };
  }

  async getAnalysisHistory(
    userId: string,
    query: ListAiHistoryQueryDto,
  ): Promise<AiAnalysisHistoryItem[]> {
    const records = await this.prisma.analysis.findMany({
      where: {
        userId,
        ...(query.incidentId ? { incidentId: query.incidentId } : {}),
        ...(query.evidenceId ? { evidenceId: query.evidenceId } : {}),
        ...(query.type ? { type: query.type } : {}),
      },
      orderBy: { createdAt: 'desc' },
      take: 100,
    });

    return records.map((rec) => ({
      id: rec.id,
      type: rec.type,
      incidentId: rec.incidentId,
      evidenceId: rec.evidenceId,
      officialAccountId: rec.officialAccountId,
      suspiciousProfileId: rec.suspiciousProfileId,
      summary: rec.summary,
      confidence: rec.confidence,
      result: rec.result,
      createdAt: rec.createdAt.toISOString(),
    }));
  }
}
