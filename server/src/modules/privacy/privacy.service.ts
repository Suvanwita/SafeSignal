import {
  BadRequestException,
  Injectable,
  Logger,
  Optional,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Prisma } from '@prisma/client';
import { assertOwnedResource } from '../../common';
import { PrismaService } from '../../prisma/prisma.service';
import { EvidenceService } from '../evidence/evidence.service';
import type {
  AnalyzePrivacyDto,
  IntelligentPrivacyEntity,
  IntelligentPrivacyResponse,
} from './dto/intelligent-privacy.dto';
import { RedactSensitiveTextResponseDto } from './dto/redact-text-response.dto';
import { RedactSensitiveTextDto } from './dto/redact-text.dto';
import { ScanSensitiveTextResponseDto } from './dto/scan-text-response.dto';
import { ScanSensitiveTextDto } from './dto/scan-text.dto';
import {
  RedactionStrategy,
  SensitiveCategory,
} from './dto/sensitive-category.enum';
import { redactSensitiveData } from './sensitive-detector/redactor';
import { scanSensitiveData } from './sensitive-detector/sensitive-data-detector';

@Injectable()
export class PrivacyService {
  private readonly logger = new Logger(PrivacyService.name);

  constructor(
    private readonly prisma: PrismaService,
    @Optional() private readonly evidenceService?: EvidenceService,
    @Optional() private readonly configService?: ConfigService,
  ) {}

  /**
   * Scans text content for sensitive personal data (emails, Indian phones, international phones, addresses).
   * If incidentId and userId are provided, records a PRIVACY_SCAN_COMPLETED timeline event.
   *
   * Note: Pure in-memory processing. Text content is NEVER sent to external APIs or stored in DB tables.
   */
  async scanText(
    dto: ScanSensitiveTextDto,
    userId?: string,
  ): Promise<ScanSensitiveTextResponseDto> {
    const startTime = performance.now();

    const matches = scanSensitiveData(dto.text, {
      categories: dto.categories,
      minConfidence: dto.minConfidence,
    });

    const categoryBreakdown: Record<SensitiveCategory, number> = {
      [SensitiveCategory.EMAIL]: 0,
      [SensitiveCategory.PHONE_INDIAN]: 0,
      [SensitiveCategory.PHONE_INTERNATIONAL]: 0,
      [SensitiveCategory.ADDRESS]: 0,
    };

    for (const match of matches) {
      categoryBreakdown[match.category] =
        (categoryBreakdown[match.category] || 0) + 1;
    }

    const executionTimeMs =
      Math.round((performance.now() - startTime) * 100) / 100;

    // Log timeline event if incidentId is provided and user is authenticated
    if (dto.incidentId && userId) {
      const incident = await this.prisma.incident.findUnique({
        where: { id: dto.incidentId },
      });
      assertOwnedResource(incident, userId, 'Incident');

      const detectedSummary = Object.entries(categoryBreakdown)
        .filter(([_, count]) => count > 0)
        .map(([cat, count]) => `${cat}: ${count}`)
        .join(', ');

      const now = new Date();

      await this.prisma.timelineEvent.create({
        data: {
          userId,
          incidentId: dto.incidentId,
          eventType: 'PRIVACY_SCAN_COMPLETED',
          title:
            matches.length > 0
              ? `Privacy scan completed (${matches.length} sensitive items detected)`
              : `Privacy scan completed (Clean - no sensitive PII found)`,
          description:
            matches.length > 0
              ? `Detected sensitive information: ${detectedSummary}.`
              : `Deterministic scan evaluated ${dto.text.length} characters. No personal data detected.`,
          metadata: {
            totalDetections: matches.length,
            categoryBreakdown,
            scannedLength: dto.text.length,
            hasSensitiveData: matches.length > 0,
            executionTimeMs,
          } as Prisma.InputJsonValue,
          occurredAt: now,
        },
      });
    }

    return {
      hasSensitiveData: matches.length > 0,
      totalDetections: matches.length,
      detections: matches.map((m) => ({
        category: m.category,
        detectionType: m.detectionType,
        text: m.text,
        start: m.start,
        end: m.end,
        confidence: m.confidence,
        explanation: m.explanation,
      })),
      categoryBreakdown,
      scannedLength: dto.text.length,
      executionTimeMs,
    };
  }

  /**
   * Scans all textual content within an incident case (title, description, abuse reports, evidence)
   * for sensitive personal information and records a PRIVACY_SCAN_COMPLETED timeline event.
   */
  async scanIncidentForUser(
    userId: string,
    incidentId: string,
  ): Promise<ScanSensitiveTextResponseDto> {
    const incident = await this.prisma.incident.findUnique({
      where: { id: incidentId },
      include: {
        abuseReports: {
          select: { title: true, description: true, platform: true },
        },
        evidence: {
          select: { title: true, description: true },
        },
      },
    });

    assertOwnedResource(incident, userId, 'Incident');

    const sections: string[] = [`Incident Case: ${incident.title}`];
    if (incident.description) {
      sections.push(`Description: ${incident.description}`);
    }
    for (const r of incident.abuseReports) {
      sections.push(`Report (${r.platform}): ${r.title}\n${r.description}`);
    }
    for (const e of incident.evidence) {
      sections.push(`Evidence: ${e.title}\n${e.description ?? ''}`);
    }

    const aggregatedText = sections.join('\n\n');

    return this.scanText(
      {
        text: aggregatedText,
        incidentId,
      },
      userId,
    );
  }

  /**
   * Scans and redacts sensitive information according to configurable strategies.
   *
   * Note: Pure in-memory processing. Text content is NEVER sent to external APIs or stored in DB tables.
   */
  async redactText(
    dto: RedactSensitiveTextDto,
  ): Promise<RedactSensitiveTextResponseDto> {
    const startTime = performance.now();

    const matches = scanSensitiveData(dto.text, {
      categories: dto.categories,
      minConfidence: dto.minConfidence,
    });

    const strategy = dto.strategy ?? RedactionStrategy.CATEGORY_LABEL;

    const { redactedText, appliedRedactions } = redactSensitiveData(
      dto.text,
      matches,
      {
        strategy,
        customPlaceholder: dto.customPlaceholder,
        customCategoryPlaceholders: dto.customCategoryPlaceholders,
      },
    );

    const executionTimeMs =
      Math.round((performance.now() - startTime) * 100) / 100;

    return {
      redactedText,
      originalLength: dto.text.length,
      redactedLength: redactedText.length,
      redactionCount: appliedRedactions.length,
      appliedStrategy: strategy,
      redactions: appliedRedactions,
      executionTimeMs,
    };
  }

  /**
   * Performs intelligent PII analysis using local Presidio/spaCy/OCR (/analyze/privacy)
   * when available, or deterministic in-memory regex fallback. Never mutates original
   * evidence and never transmits private content to third-party external APIs.
   */
  async analyzeIntelligent(
    dto: AnalyzePrivacyDto,
    userId: string,
  ): Promise<IntelligentPrivacyResponse> {
    const startTime = performance.now();
    let evidenceOcrText = '';

    if (dto.evidenceId) {
      if (!this.evidenceService) {
        throw new BadRequestException({
          code: 'EVIDENCE_SERVICE_UNAVAILABLE',
          message: 'Evidence content extraction service is not available.',
        });
      }
      const extracted = await this.evidenceService.analyzeContentForUser(
        userId,
        dto.evidenceId,
      );
      evidenceOcrText = extracted.fullText ?? '';
    }

    const rawInputText = (dto.text ?? '').trim();
    const combinedText =
      rawInputText && evidenceOcrText
        ? `${rawInputText}\n\n[EXTRACTED EVIDENCE TEXT]\n${evidenceOcrText}`
        : rawInputText || evidenceOcrText;

    if (!combinedText && !dto.imageBase64) {
      throw new BadRequestException({
        code: 'VALIDATION_ERROR',
        message:
          'Provide non-empty text, an imageBase64 screenshot, or an evidenceId with extractable content.',
      });
    }

    const aiEngineUrl =
      this.configService?.get<string>('app.aiEngineUrl')?.trim() ?? '';
    const aiSecret =
      this.configService?.get<string>('app.aiEngineInternalSecret')?.trim() ?? '';

    if (aiEngineUrl) {
      try {
        const response = await fetch(`${aiEngineUrl}/analyze/privacy`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'X-Internal-Service': 'safesignal-server',
            ...(aiSecret ? { 'X-Internal-Auth': aiSecret } : {}),
          },
          body: JSON.stringify({
            text: combinedText || undefined,
            image_base64: dto.imageBase64 ?? undefined,
            custom_identifiers: dto.customIdentifiers ?? [],
            score_threshold: dto.scoreThreshold ?? 0.35,
            strategy: dto.strategy ?? 'CATEGORY_LABEL',
            custom_placeholder: dto.customPlaceholder ?? undefined,
            approved_entity_ids: dto.approvedEntityIds ?? undefined,
            excluded_entity_ids: dto.excludedEntityIds ?? [],
          }),
          signal: AbortSignal.timeout(5000),
        });

        if (response.ok) {
          const ai = (await response.json()) as {
            has_pii: boolean;
            total_entities: number;
            entity_counts: Record<string, number>;
            category_counts: Record<string, number>;
            entities: Array<{
              id: string;
              entity_type: string;
              category: string;
              text: string;
              start: number;
              end: number;
              score: number;
              score_supported: boolean;
              confidence_level: 'HIGH' | 'MEDIUM' | 'LOW';
              recognizer: string;
              suggested_redaction: string;
              rationale: string;
              approved: boolean;
            }>;
            redaction_suggestions: Array<{
              entity_id: string;
              entity_type: string;
              category: string;
              original_preview: string;
              start: number;
              end: number;
              score: number;
              suggested_replacement: string;
              approved: boolean;
              reason: string;
            }>;
            redacted_text: string;
            redaction_count: number;
            applied_strategy: string;
            source_text: string;
            source_kind: 'text' | 'ocr_image' | 'document' | 'text+ocr';
            imperfection_notice: string;
            review_instructions: string;
            inference_backend: string;
            processing_time_ms: number;
          };

          return {
            hasPii: ai.has_pii,
            totalEntities: ai.total_entities,
            entityCounts: ai.entity_counts,
            categoryCounts: ai.category_counts,
            entities: ai.entities.map((e) => ({
              id: e.id,
              entityType: e.entity_type,
              category: e.category,
              text: e.text,
              start: e.start,
              end: e.end,
              score: e.score,
              scoreSupported: e.score_supported,
              confidenceLevel: e.confidence_level,
              recognizer: e.recognizer,
              suggestedRedaction: e.suggested_redaction,
              rationale: e.rationale,
              approved: e.approved,
            })),
            redactionSuggestions: ai.redaction_suggestions.map((s) => ({
              entityId: s.entity_id,
              entityType: s.entity_type,
              category: s.category,
              originalPreview: s.original_preview,
              start: s.start,
              end: s.end,
              score: s.score,
              suggestedReplacement: s.suggested_replacement,
              approved: s.approved,
              reason: s.reason,
            })),
            redactedText: ai.redacted_text,
            redactionCount: ai.redaction_count,
            appliedStrategy: ai.applied_strategy,
            sourceText: ai.source_text,
            sourceKind: ai.source_kind,
            originalEvidenceModified: false,
            externalApiUsed: false,
            imperfectionNotice: ai.imperfection_notice,
            reviewInstructions: ai.review_instructions,
            inferenceBackend: ai.inference_backend,
            processingTimeMs: ai.processing_time_ms,
          };
        }
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : String(err);
        this.logger.debug(
          `Local AI Engine /analyze/privacy unavailable (${msg}); using deterministic in-memory fallback.`,
        );
      }
    }

    // Local deterministic in-memory fallback
    const regexMatches = scanSensitiveData(combinedText);
    const entities: IntelligentPrivacyEntity[] = regexMatches.map(
      (match, idx) => ({
        id: `ent-${idx}`,
        entityType: match.detectionType,
        category: match.category,
        text: match.text,
        start: match.start,
        end: match.end,
        score:
          match.confidence === 'HIGH'
            ? 0.9
            : match.confidence === 'MEDIUM'
              ? 0.7
              : 0.45,
        scoreSupported: true,
        confidenceLevel: match.confidence,
        recognizer: 'ts-regex-fallback',
        suggestedRedaction: `[${match.category}]`,
        rationale: match.explanation,
        approved: true,
      }),
    );

    const customTerms = (dto.customIdentifiers ?? [])
      .map((item) => item.trim())
      .filter((item) => item.length >= 2);
    for (const term of customTerms) {
      const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      const regex = new RegExp(`(?<!\\w)${escaped}(?!\\w)`, 'gi');
      let m: RegExpExecArray | null;
      while ((m = regex.exec(combinedText)) !== null) {
        const start = m.index;
        const end = m.index + m[0].length;
        const overlaps = entities.some(
          (e) => Math.max(e.start, start) < Math.min(e.end, end),
        );
        if (!overlaps) {
          entities.push({
            id: `ent-${entities.length}`,
            entityType: 'CUSTOM_IDENTIFIER',
            category: 'CUSTOM_IDENTIFIER',
            text: m[0],
            start,
            end,
            score: 0.95,
            scoreSupported: true,
            confidenceLevel: 'HIGH',
            recognizer: 'custom-identifier',
            suggestedRedaction: '[CUSTOM_IDENTIFIER]',
            rationale: 'Matched user-configured personal identifier.',
            approved: true,
          });
        }
      }
    }

    entities.sort((a, b) => a.start - b.start);
    entities.forEach((entity, index) => {
      entity.id = `ent-${index}`;
    });

    const excludedSet = new Set(dto.excludedEntityIds ?? []);
    const approvedSet = dto.approvedEntityIds
      ? new Set(dto.approvedEntityIds)
      : null;

    const approvedEntities = entities.filter((entity) => {
      if (excludedSet.has(entity.id)) {
        entity.approved = false;
        return false;
      }
      if (approvedSet && !approvedSet.has(entity.id)) {
        entity.approved = false;
        return false;
      }
      entity.approved = true;
      return true;
    });

    const strategy = dto.strategy ?? 'CATEGORY_LABEL';
    let redactedText = combinedText;
    for (const ent of [...approvedEntities].sort((a, b) => b.start - a.start)) {
      const replacement =
        strategy === 'FULL_MASK' || strategy === 'MASK'
          ? '*'.repeat(Math.max(3, ent.text.length))
          : strategy === 'REPLACE'
            ? dto.customPlaceholder || '[REDACTED]'
            : strategy === 'REMOVE'
              ? ''
              : `[${ent.category}]`;
      ent.suggestedRedaction = replacement;
      redactedText =
        redactedText.slice(0, ent.start) +
        replacement +
        redactedText.slice(ent.end);
    }

    const entityCounts: Record<string, number> = {};
    const categoryCounts: Record<string, number> = {};
    for (const ent of entities) {
      entityCounts[ent.entityType] = (entityCounts[ent.entityType] ?? 0) + 1;
      categoryCounts[ent.category] = (categoryCounts[ent.category] ?? 0) + 1;
    }

    return {
      hasPii: entities.length > 0,
      totalEntities: entities.length,
      entityCounts,
      categoryCounts,
      entities,
      redactionSuggestions: entities.map((e) => ({
        entityId: e.id,
        entityType: e.entityType,
        category: e.category,
        originalPreview:
          e.text.length <= 4
            ? '*'.repeat(e.text.length)
            : `${e.text.slice(0, 2)}...${e.text.slice(-2)}`,
        start: e.start,
        end: e.end,
        score: e.score,
        suggestedReplacement: e.suggestedRedaction,
        approved: e.approved,
        reason: e.rationale,
      })),
      redactedText,
      redactionCount: approvedEntities.length,
      appliedStrategy: strategy,
      sourceText: combinedText,
      sourceKind:
        rawInputText && evidenceOcrText
          ? 'text+ocr'
          : evidenceOcrText
            ? 'ocr_image'
            : 'text',
      originalEvidenceModified: false,
      externalApiUsed: false,
      imperfectionNotice:
        'Automated PII detection is imperfect: false positives and missed entities (e.g., unusual names or noisy OCR) can occur. Please review every redaction before sharing.',
      reviewInstructions:
        'Review each entity and pass approvedEntityIds or excludedEntityIds to customize redactions without altering original evidence.',
      inferenceBackend: 'ts-in-memory-fallback',
      processingTimeMs: Math.round((performance.now() - startTime) * 100) / 100,
    };
  }
}
