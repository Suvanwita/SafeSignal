import crypto from 'node:crypto';
import {
  BadRequestException,
  Injectable,
  NotFoundException,
  Optional,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { Analysis, AnalysisType, Prisma } from '@prisma/client';
import { assertOwnedResource } from '../../common';
import { PrismaService } from '../../prisma/prisma.service';
import { VaultStorageService } from '../evidence/vault-storage.service';
import { scanSensitiveData } from '../privacy/sensitive-detector/sensitive-data-detector';
import type { AnalyzeSafetyTextDto } from './dto/analyze-safety-text.dto';
import type { ListSafetyAnalysesQueryDto } from './dto/list-safety-analyses.dto';
import type { SafetyAnalysisResponseDto } from './dto/safety-analysis-response.dto';
import type {
  UnifiedEvidenceReference,
  UnifiedIncidentIntelligenceResponseDto,
  UnifiedRepeatedPatternObservation,
  UnifiedRiskIndicator,
} from './dto/unified-incident-intelligence.dto';
import { SafetyRuleEngine } from './safety-engine/safety-rule-engine';
import type {
  IncidentContextMetrics,
  SafetyAnalysisResult,
  SafetyEngineOptions,
  SafetyIndicator,
} from './safety-engine/safety-rule-engine.types';
import { analyzeSuspiciousProfileAgainstOfficialAccounts } from './similarity-analyzer';

@Injectable()
export class SafetyIntelligenceService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly vaultStorageService: VaultStorageService,
    @Optional() private readonly configService?: ConfigService,
  ) {}

  private computeContentHash(prefix: string, content: string): string {
    return crypto
      .createHash('sha256')
      .update(`${prefix}:${content.trim().toLowerCase()}`)
      .digest('hex');
  }

  private async readEvidenceTextContent(
    storageKey: string,
    mimeType?: string | null,
    fileName?: string | null,
  ): Promise<string | null> {
    const isTextFile =
      mimeType === 'text/plain' ||
      fileName?.toLowerCase().endsWith('.txt') ||
      fileName?.toLowerCase().endsWith('.text') ||
      fileName?.toLowerCase().endsWith('.log');

    if (!isTextFile) return null;

    try {
      const { stream } =
        await this.vaultStorageService.getReadStream(storageKey);
      const chunks: Buffer[] = [];
      let totalLength = 0;

      for await (const chunk of stream) {
        const buf = typeof chunk === 'string' ? Buffer.from(chunk) : chunk;
        chunks.push(buf);
        totalLength += buf.length;
        if (totalLength >= 64 * 1024) break; // Read up to 64KB for safety analysis
      }

      return Buffer.concat(chunks).toString('utf-8');
    } catch {
      return null;
    }
  }

  private detectCrossReportPatterns(
    currentText: string,
    otherReports: {
      id: string;
      title: string;
      description: string;
      category: string;
    }[],
  ): { indicator: SafetyIndicator | null; matchedCount: number } {
    if (!otherReports || otherReports.length === 0) {
      return { indicator: null, matchedCount: 0 };
    }

    const otherTexts = otherReports.map(
      (r) => `${r.title} ${r.description} ${r.category}`.toLowerCase(),
    );

    const { indicators: currentIndicators } =
      SafetyRuleEngine.analyze(currentText);
    const commonTerms: string[] = [];
    let matchingReportsCount = 0;

    for (const ind of currentIndicators) {
      for (const term of ind.matchedTerms) {
        const matchingOther = otherTexts.filter((ot) =>
          ot.includes(term.toLowerCase()),
        );
        if (matchingOther.length > 0) {
          commonTerms.push(term);
          matchingReportsCount = Math.max(
            matchingReportsCount,
            matchingOther.length,
          );
        }
      }
    }

    const uniqueTerms = Array.from(new Set(commonTerms));
    if (uniqueTerms.length > 0 && matchingReportsCount > 0) {
      return {
        indicator: {
          id: 'INCIDENT_CROSS_REPORT_REPETITION',
          category: 'REPEATED_ACTIVITY',
          severity: matchingReportsCount >= 2 ? 'HIGH' : 'MEDIUM',
          title: 'Recurring Harassment/Threat Cues Across Incident Reports',
          explanation: `Identified common hostile or threatening patterns ("${uniqueTerms
            .slice(0, 3)
            .join(
              '", "',
            )}") recurring across ${matchingReportsCount + 1} abuse reports in this incident. Indicates sustained targeting.`,
          matchedTerms: uniqueTerms.slice(0, 5),
          occurrences: uniqueTerms.length + matchingReportsCount,
        },
        matchedCount: matchingReportsCount,
      };
    }

    return { indicator: null, matchedCount: 0 };
  }

  async analyzeTextForUser(
    userId: string,
    dto: AnalyzeSafetyTextDto,
  ): Promise<SafetyAnalysisResponseDto> {
    let incidentContext: IncidentContextMetrics | undefined;

    if (dto.incidentId) {
      const incident = await this.prisma.incident.findUnique({
        where: { id: dto.incidentId },
        include: {
          abuseReports: { select: { severity: true } },
          suspiciousProfiles: { select: { id: true } },
          timelineEvents: { select: { id: true } },
        },
      });
      assertOwnedResource(incident, userId, 'Incident');

      incidentContext = {
        reportCount: incident.abuseReports.length,
        profileCount: incident.suspiciousProfiles.length,
        timelineEventCount: incident.timelineEvents.length,
        highSeverityReportsCount: incident.abuseReports.filter(
          (r) => r.severity === 'HIGH' || r.severity === 'CRITICAL',
        ).length,
      };
    }

    if (dto.evidenceId) {
      const evidence = await this.prisma.evidence.findUnique({
        where: { id: dto.evidenceId },
        select: { id: true, userId: true, incidentId: true },
      });
      assertOwnedResource(evidence, userId, 'Evidence');

      if (dto.incidentId && evidence.incidentId !== dto.incidentId) {
        throw new BadRequestException({
          code: 'INVALID_ASSOCIATION',
          message:
            'Specified evidence does not belong to the specified incident',
        });
      }
    }

    if (dto.abuseReportId) {
      const report = await this.prisma.abuseReport.findUnique({
        where: { id: dto.abuseReportId },
        select: { id: true, userId: true, incidentId: true },
      });
      assertOwnedResource(report, userId, 'Abuse report');

      if (dto.incidentId && report.incidentId !== dto.incidentId) {
        throw new BadRequestException({
          code: 'INVALID_ASSOCIATION',
          message:
            'Specified abuse report does not belong to the specified incident',
        });
      }
    }

    const shouldPersist = dto.persist !== false;
    const contentHash = this.computeContentHash(
      `text:${dto.incidentId ?? ''}:${dto.evidenceId ?? ''}:${dto.abuseReportId ?? ''}`,
      dto.text,
    );

    // Deduplication check: Avoid duplicate analysis records when same content is submitted repeatedly
    if (shouldPersist) {
      const existing = await this.prisma.analysis.findFirst({
        where: {
          userId,
          type: AnalysisType.SAFETY_INTELLIGENCE,
          contentHash,
          incidentId: dto.incidentId ?? null,
          evidenceId: dto.evidenceId ?? null,
          abuseReportId: dto.abuseReportId ?? null,
        },
        orderBy: { createdAt: 'desc' },
      });

      if (existing) {
        const rawResult = existing.result as unknown as SafetyAnalysisResult;
        return this.toResponseDto(
          rawResult,
          existing,
          existing.incidentId,
          existing.evidenceId,
          existing.abuseReportId,
        );
      }
    }

    const options: SafetyEngineOptions = {
      customAbuseKeywords: dto.customAbuseKeywords,
      customThreatKeywords: dto.customThreatKeywords,
      customHarassmentKeywords: dto.customHarassmentKeywords,
      incidentContext,
    };

    const analysisResult = SafetyRuleEngine.analyze(dto.text, options);

    let savedAnalysis: Analysis | undefined;

    if (shouldPersist) {
      savedAnalysis = await this.prisma.$transaction(async (tx) => {
        const created = await tx.analysis.create({
          data: {
            userId,
            incidentId: dto.incidentId ?? null,
            evidenceId: dto.evidenceId ?? null,
            abuseReportId: dto.abuseReportId ?? null,
            contentHash,
            type: AnalysisType.SAFETY_INTELLIGENCE,
            summary: analysisResult.summary,
            confidence: Number((analysisResult.overallScore / 100).toFixed(4)),
            result: analysisResult as unknown as Prisma.InputJsonValue,
          },
        });

        if (dto.incidentId) {
          await tx.timelineEvent.create({
            data: {
              userId,
              incidentId: dto.incidentId,
              eventType: 'SAFETY_ANALYSIS_COMPLETED',
              title: `Safety Intelligence: ${analysisResult.riskLevel} Risk (${analysisResult.category})`,
              description: analysisResult.summary,
              metadata: {
                analysisId: created.id,
                category: analysisResult.category,
                riskLevel: analysisResult.riskLevel,
                overallScore: analysisResult.overallScore,
                indicatorCount: analysisResult.indicators.length,
              } as Prisma.InputJsonValue,
            },
          });
        }

        return created;
      });
    }

    return this.toResponseDto(
      analysisResult,
      savedAnalysis,
      dto.incidentId,
      dto.evidenceId,
      dto.abuseReportId,
    );
  }

  async analyzeAbuseReportForUser(
    userId: string,
    abuseReportId: string,
    optionsDto?: Partial<AnalyzeSafetyTextDto>,
  ): Promise<SafetyAnalysisResponseDto> {
    const report = await this.prisma.abuseReport.findUnique({
      where: { id: abuseReportId },
      include: {
        incident: {
          include: {
            abuseReports: {
              select: {
                id: true,
                title: true,
                description: true,
                category: true,
                severity: true,
              },
            },
            suspiciousProfiles: { select: { id: true } },
            timelineEvents: { select: { id: true } },
          },
        },
      },
    });

    assertOwnedResource(report, userId, 'Abuse report');

    const reportContent = [
      `Abuse Report: ${report.title}`,
      `Category: ${report.category}`,
      `Platform: ${report.platform}`,
      `Description: ${report.description}`,
      report.targetUrl ? `Target URL: ${report.targetUrl}` : null,
    ]
      .filter(Boolean)
      .join('\n');

    const contentHash = this.computeContentHash(
      `abuseReport:${abuseReportId}`,
      reportContent,
    );

    // Deduplication check
    const existing = await this.prisma.analysis.findFirst({
      where: {
        userId,
        type: AnalysisType.SAFETY_INTELLIGENCE,
        abuseReportId,
        contentHash,
      },
      orderBy: { createdAt: 'desc' },
    });

    if (existing) {
      const rawResult = existing.result as unknown as SafetyAnalysisResult;
      return this.toResponseDto(
        rawResult,
        existing,
        existing.incidentId,
        existing.evidenceId,
        existing.abuseReportId,
      );
    }

    // Incident context & cross-report repetition detection
    let incidentContext: IncidentContextMetrics | undefined;
    const otherReports = report.incident?.abuseReports.filter(
      (r) => r.id !== abuseReportId,
    );

    if (report.incident) {
      incidentContext = {
        reportCount: report.incident.abuseReports.length,
        profileCount: report.incident.suspiciousProfiles.length,
        timelineEventCount: report.incident.timelineEvents.length,
        highSeverityReportsCount: report.incident.abuseReports.filter(
          (r) => r.severity === 'HIGH' || r.severity === 'CRITICAL',
        ).length,
      };
    }

    const options: SafetyEngineOptions = {
      customAbuseKeywords: optionsDto?.customAbuseKeywords,
      customThreatKeywords: optionsDto?.customThreatKeywords,
      customHarassmentKeywords: optionsDto?.customHarassmentKeywords,
      incidentContext,
    };

    const analysisResult = SafetyRuleEngine.analyze(reportContent, options);

    // Check for repeated indicators across reports belonging to the same incident
    if (otherReports && otherReports.length > 0) {
      const { indicator: crossReportIndicator } =
        this.detectCrossReportPatterns(reportContent, otherReports);
      if (crossReportIndicator) {
        analysisResult.indicators.push(crossReportIndicator);
        analysisResult.explanations.push(
          `[REPEATED_ACTIVITY / ${crossReportIndicator.severity}] ${crossReportIndicator.title}: ${crossReportIndicator.explanation}`,
        );
        if (crossReportIndicator.severity === 'HIGH') {
          analysisResult.riskLevel = 'HIGH';
          analysisResult.overallScore = Math.max(analysisResult.overallScore, 80);
        } else if (analysisResult.riskLevel === 'LOW') {
          analysisResult.riskLevel = 'MEDIUM';
          analysisResult.overallScore = Math.max(analysisResult.overallScore, 45);
        }
      }
    }

    const savedAnalysis = await this.prisma.$transaction(async (tx) => {
      const created = await tx.analysis.create({
        data: {
          userId,
          incidentId: report.incidentId ?? null,
          abuseReportId,
          contentHash,
          type: AnalysisType.SAFETY_INTELLIGENCE,
          summary: analysisResult.summary,
          confidence: Number((analysisResult.overallScore / 100).toFixed(4)),
          result: analysisResult as unknown as Prisma.InputJsonValue,
        },
      });

      if (report.incidentId) {
        await tx.timelineEvent.create({
          data: {
            userId,
            incidentId: report.incidentId,
            eventType: 'REPORT_SAFETY_ANALYZED',
            title: `Report Safety Analysis: ${report.title} (${analysisResult.riskLevel} Risk)`,
            description: analysisResult.summary,
            metadata: {
              analysisId: created.id,
              abuseReportId: report.id,
              category: analysisResult.category,
              riskLevel: analysisResult.riskLevel,
              overallScore: analysisResult.overallScore,
              indicatorCount: analysisResult.indicators.length,
            } as Prisma.InputJsonValue,
          },
        });
      }

      return created;
    });

    return this.toResponseDto(
      analysisResult,
      savedAnalysis,
      report.incidentId,
      null,
      abuseReportId,
    );
  }

  async analyzeIncidentForUser(
    userId: string,
    incidentId: string,
    optionsDto?: Partial<AnalyzeSafetyTextDto>,
  ): Promise<SafetyAnalysisResponseDto> {
    const incident = await this.prisma.incident.findUnique({
      where: { id: incidentId },
      include: {
        abuseReports: true,
        suspiciousProfiles: {
          include: {
            suspiciousProfile: true,
          },
        },
        evidence: true,
        timelineEvents: {
          orderBy: { occurredAt: 'desc' },
          take: 30,
        },
      },
    });

    assertOwnedResource(incident, userId, 'Incident');

    // Aggregate incident textual content
    const textSections: string[] = [];

    textSections.push(`Incident Title: ${incident.title}`);
    if (incident.description) {
      textSections.push(`Incident Description: ${incident.description}`);
    }

    for (const report of incident.abuseReports) {
      textSections.push(
        `Abuse Report: [${report.platform} / ${report.category}] ${report.title}. ${report.description}`,
      );
    }

    for (const link of incident.suspiciousProfiles) {
      const p = link.suspiciousProfile;
      const parts = [`Suspicious Profile: @${p.handle} on ${p.platform}`];
      if (p.displayName) parts.push(`Name: ${p.displayName}`);
      if (p.bio) parts.push(`Bio: ${p.bio}`);
      if (p.notes) parts.push(`Notes: ${p.notes}`);
      textSections.push(parts.join('. '));
    }

    for (const ev of incident.evidence) {
      const evParts = [`Evidence: ${ev.title}`];
      if (ev.description) evParts.push(ev.description);
      textSections.push(evParts.join('. '));
    }

    const aggregatedText = textSections.join('\n\n');
    const contentHash = this.computeContentHash(
      `incident:${incidentId}`,
      aggregatedText,
    );

    // Deduplication check: Avoid duplicate analysis records when incident content has not changed
    const existing = await this.prisma.analysis.findFirst({
      where: {
        userId,
        type: AnalysisType.SAFETY_INTELLIGENCE,
        incidentId,
        contentHash,
      },
      orderBy: { createdAt: 'desc' },
    });

    if (existing) {
      const rawResult = existing.result as unknown as SafetyAnalysisResult;
      return this.toResponseDto(
        rawResult,
        existing,
        existing.incidentId,
        existing.evidenceId,
        existing.abuseReportId,
      );
    }

    const incidentContext: IncidentContextMetrics = {
      reportCount: incident.abuseReports.length,
      profileCount: incident.suspiciousProfiles.length,
      timelineEventCount: incident.timelineEvents.length,
      highSeverityReportsCount: incident.abuseReports.filter(
        (r) => r.severity === 'HIGH' || r.severity === 'CRITICAL',
      ).length,
    };

    const options: SafetyEngineOptions = {
      customAbuseKeywords: optionsDto?.customAbuseKeywords,
      customThreatKeywords: optionsDto?.customThreatKeywords,
      customHarassmentKeywords: optionsDto?.customHarassmentKeywords,
      incidentContext,
    };

    const analysisResult = SafetyRuleEngine.analyze(aggregatedText, options);

    // Check for repeated cross-report indicators if incident has multiple reports
    if (incident.abuseReports.length >= 2) {
      const firstReport = incident.abuseReports[0];
      const otherReports = incident.abuseReports.slice(1);
      const { indicator: crossReportIndicator } =
        this.detectCrossReportPatterns(
          `${firstReport.title} ${firstReport.description}`,
          otherReports,
        );

      if (crossReportIndicator) {
        analysisResult.indicators.push(crossReportIndicator);
        analysisResult.explanations.push(
          `[REPEATED_ACTIVITY / ${crossReportIndicator.severity}] ${crossReportIndicator.title}: ${crossReportIndicator.explanation}`,
        );
        if (crossReportIndicator.severity === 'HIGH') {
          analysisResult.riskLevel = 'HIGH';
          analysisResult.overallScore = Math.max(analysisResult.overallScore, 85);
        }
      }
    }

    const savedAnalysis = await this.prisma.$transaction(async (tx) => {
      const created = await tx.analysis.create({
        data: {
          userId,
          incidentId,
          contentHash,
          type: AnalysisType.SAFETY_INTELLIGENCE,
          summary: analysisResult.summary,
          confidence: Number((analysisResult.overallScore / 100).toFixed(4)),
          result: analysisResult as unknown as Prisma.InputJsonValue,
        },
      });

      await tx.timelineEvent.create({
        data: {
          userId,
          incidentId,
          eventType: 'SAFETY_ANALYSIS_COMPLETED',
          title: `Comprehensive Safety Intelligence: ${analysisResult.riskLevel} Risk`,
          description: analysisResult.summary,
          metadata: {
            analysisId: created.id,
            category: analysisResult.category,
            riskLevel: analysisResult.riskLevel,
            overallScore: analysisResult.overallScore,
            indicatorCount: analysisResult.indicators.length,
          } as Prisma.InputJsonValue,
        },
      });

      return created;
    });

    return this.toResponseDto(
      analysisResult,
      savedAnalysis,
      incidentId,
      null,
      null,
    );
  }

  async analyzeEvidenceForUser(
    userId: string,
    evidenceId: string,
    optionsDto?: Partial<AnalyzeSafetyTextDto>,
  ): Promise<SafetyAnalysisResponseDto> {
    const evidence = await this.prisma.evidence.findUnique({
      where: { id: evidenceId },
    });

    assertOwnedResource(evidence, userId, 'Evidence');

    const textSections: string[] = [`Evidence Title: ${evidence.title}`];
    if (evidence.description) {
      textSections.push(`Description: ${evidence.description}`);
    }
    if (evidence.sourceUrl) {
      textSections.push(`Source URL: ${evidence.sourceUrl}`);
    }

    // 1. Analyze text extracted from supported evidence files (e.g. TXT file content)
    if (evidence.storageKey) {
      const fileText = await this.readEvidenceTextContent(
        evidence.storageKey,
        evidence.mimeType,
        evidence.fileName,
      );
      if (fileText && fileText.trim().length > 0) {
        textSections.push(`File Content:\n${fileText.trim()}`);
      }
    }

    // 2. Also incorporate metadata text sample if present
    if (evidence.metadata && typeof evidence.metadata === 'object') {
      const meta = evidence.metadata as Record<string, unknown>;
      if (meta.text && typeof meta.text === 'object') {
        const textMeta = meta.text as Record<string, unknown>;
        if (typeof textMeta.sample === 'string') {
          textSections.push(`Extracted Text: ${textMeta.sample}`);
        }
      }
    }

    const aggregatedText = textSections.join('\n\n');
    const contentHash = this.computeContentHash(
      `evidence:${evidenceId}`,
      aggregatedText,
    );

    // Deduplication check: Avoid duplicate analysis records when evidence text is identical
    const existing = await this.prisma.analysis.findFirst({
      where: {
        userId,
        type: AnalysisType.SAFETY_INTELLIGENCE,
        evidenceId,
        contentHash,
      },
      orderBy: { createdAt: 'desc' },
    });

    if (existing) {
      const rawResult = existing.result as unknown as SafetyAnalysisResult;
      return this.toResponseDto(
        rawResult,
        existing,
        existing.incidentId,
        existing.evidenceId,
        existing.abuseReportId,
      );
    }

    const options: SafetyEngineOptions = {
      customAbuseKeywords: optionsDto?.customAbuseKeywords,
      customThreatKeywords: optionsDto?.customThreatKeywords,
      customHarassmentKeywords: optionsDto?.customHarassmentKeywords,
    };

    const analysisResult = SafetyRuleEngine.analyze(aggregatedText, options);

    const savedAnalysis = await this.prisma.$transaction(async (tx) => {
      const created = await tx.analysis.create({
        data: {
          userId,
          incidentId: evidence.incidentId,
          evidenceId,
          contentHash,
          type: AnalysisType.SAFETY_INTELLIGENCE,
          summary: analysisResult.summary,
          confidence: Number((analysisResult.overallScore / 100).toFixed(4)),
          result: analysisResult as unknown as Prisma.InputJsonValue,
        },
      });

      await tx.timelineEvent.create({
        data: {
          userId,
          incidentId: evidence.incidentId,
          eventType: 'EVIDENCE_SAFETY_ANALYZED',
          title: `Evidence Safety Analysis: ${evidence.title}`,
          description: `${analysisResult.riskLevel} risk detected (${analysisResult.category}).`,
          metadata: {
            analysisId: created.id,
            evidenceId,
            category: analysisResult.category,
            riskLevel: analysisResult.riskLevel,
          } as Prisma.InputJsonValue,
        },
      });

      return created;
    });

    return this.toResponseDto(
      analysisResult,
      savedAnalysis,
      evidence.incidentId,
      evidenceId,
      null,
    );
  }

  async getAnalysesForUser(
    userId: string,
    query: ListSafetyAnalysesQueryDto,
  ): Promise<SafetyAnalysisResponseDto[]> {
    const where: Prisma.AnalysisWhereInput = {
      userId,
      type: AnalysisType.SAFETY_INTELLIGENCE,
    };

    if (query.incidentId) {
      where.incidentId = query.incidentId;
    }
    if (query.evidenceId) {
      where.evidenceId = query.evidenceId;
    }
    if (query.abuseReportId) {
      where.abuseReportId = query.abuseReportId;
    }

    const records = await this.prisma.analysis.findMany({
      where,
      orderBy: { createdAt: 'desc' },
      take: 100,
    });

    const dtos: SafetyAnalysisResponseDto[] = [];

    for (const record of records) {
      const rawResult = record.result as unknown as SafetyAnalysisResult;
      if (!rawResult) continue;

      if (query.riskLevel && rawResult.riskLevel !== query.riskLevel) {
        continue;
      }
      if (
        query.category &&
        rawResult.category.toLowerCase() !== query.category.toLowerCase()
      ) {
        continue;
      }

      dtos.push(
        this.toResponseDto(
          rawResult,
          record,
          record.incidentId,
          record.evidenceId,
          record.abuseReportId,
        ),
      );
    }

    return dtos;
  }

  async getAnalysisByIdForUser(
    userId: string,
    id: string,
  ): Promise<SafetyAnalysisResponseDto> {
    const record = await this.prisma.analysis.findUnique({
      where: { id },
    });

    if (!record) {
      throw new NotFoundException({
        code: 'ANALYSIS_NOT_FOUND',
        message: 'Safety analysis record not found',
      });
    }

    assertOwnedResource(record, userId, 'Safety analysis');

    const result = record.result as unknown as SafetyAnalysisResult;
    return this.toResponseDto(
      result,
      record,
      record.incidentId,
      record.evidenceId,
      record.abuseReportId,
    );
  }

  async deleteAnalysisForUser(
    userId: string,
    id: string,
  ): Promise<{ deleted: true; id: string }> {
    const record = await this.prisma.analysis.findUnique({
      where: { id },
    });

    if (!record) {
      throw new NotFoundException({
        code: 'ANALYSIS_NOT_FOUND',
        message: 'Safety analysis record not found',
      });
    }

    assertOwnedResource(record, userId, 'Safety analysis');

    await this.prisma.analysis.delete({
      where: { id },
    });

    return { deleted: true, id };
  }

  private toResponseDto(
    result: SafetyAnalysisResult,
    savedRecord?: Analysis,
    incidentId?: string | null,
    evidenceId?: string | null,
    abuseReportId?: string | null,
  ): SafetyAnalysisResponseDto {
    return {
      id: savedRecord?.id,
      category: result.category,
      secondaryCategories: result.secondaryCategories,
      riskLevel: result.riskLevel,
      overallScore: result.overallScore,
      summary: result.summary,
      indicators: result.indicators,
      explanations: result.explanations,
      suggestedActions: result.suggestedActions,
      disclaimer: result.disclaimer,
      incidentId: incidentId ?? savedRecord?.incidentId ?? null,
      evidenceId: evidenceId ?? savedRecord?.evidenceId ?? null,
      abuseReportId: abuseReportId ?? savedRecord?.abuseReportId ?? null,
      metrics: {
        textLength: result.metrics.textLength,
        wordCount: result.metrics.wordCount,
        repeatedActivity:
          result.metrics.repeatedActivity as unknown as Record<string, unknown>,
      },
      analyzedAt: result.analyzedAt,
      createdAt: savedRecord?.createdAt.toISOString(),
    };
  }

  /**
   * Combines abuse reports, extracted evidence text, threat indicators, profile similarity,
   * sensitive PII detections, and repeated cross-report patterns via local AI Engine /analyze/incident
   * (or transparent rule-based fallback), persisting the linked Analysis & TimelineEvent to the incident.
   */
  async analyzeUnifiedIncidentForUser(
    userId: string,
    incidentId: string,
  ): Promise<UnifiedIncidentIntelligenceResponseDto> {
    const incident = await this.prisma.incident.findUnique({
      where: { id: incidentId },
      include: {
        abuseReports: true,
        suspiciousProfiles: {
          include: {
            suspiciousProfile: true,
          },
        },
        evidence: true,
      },
    });
    assertOwnedResource(incident, userId, 'Incident');

    const officialAccounts =
      typeof this.prisma.officialAccount?.findMany === 'function'
        ? await this.prisma.officialAccount.findMany({
            where: { userId },
            orderBy: [{ isPrimary: 'desc' }, { createdAt: 'desc' }],
          })
        : [];

    const extractedEvidenceTexts = new Map<string, string>();
    for (const ev of incident.evidence) {
      if (!ev.storageKey) continue;
      const txt = await this.readEvidenceTextContent(
        ev.storageKey,
        ev.mimeType,
        ev.fileName,
      );
      if (txt) {
        extractedEvidenceTexts.set(ev.id, txt);
      }
    }

    let unifiedPayload: Omit<UnifiedIncidentIntelligenceResponseDto, 'analysisId'> | null = null;
    const aiEngineUrl =
      this.configService?.get<string>('app.aiEngineUrl')?.trim() ?? '';
    const aiSecret =
      this.configService?.get<string>('app.aiEngineInternalSecret')?.trim() ?? '';

    if (aiEngineUrl) {
      try {
        const res = await fetch(`${aiEngineUrl}/analyze/incident`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Accept: 'application/json',
            'X-Internal-Service': 'safesignal-server',
            ...(aiSecret ? { 'X-Internal-Auth': aiSecret } : {}),
          },
          body: JSON.stringify({
            incident_id: incident.id,
            title: incident.title,
            description: incident.description ?? undefined,
            reports: incident.abuseReports.map((r) => ({
              report_id: r.id,
              title: r.title,
              description: r.description,
              category: r.category,
              platform: r.platform,
              severity: r.severity,
            })),
            evidence: incident.evidence.map((ev) => ({
              evidence_id: ev.id,
              title: ev.title,
              description: ev.description ?? undefined,
              extracted_text: extractedEvidenceTexts.get(ev.id) ?? undefined,
              filename: ev.fileName ?? undefined,
            })),
            official_accounts: officialAccounts.map((acc) => ({
              id: acc.id,
              platform: acc.platform,
              handle: acc.handle,
              display_name: acc.displayName,
              bio: acc.notes,
              profile_url: acc.profileUrl,
            })),
            suspicious_profiles: incident.suspiciousProfiles.map((link) => ({
              platform: link.suspiciousProfile.platform,
              handle: link.suspiciousProfile.handle,
              display_name: link.suspiciousProfile.displayName,
              bio: link.suspiciousProfile.bio,
              profile_url: link.suspiciousProfile.profileUrl,
            })),
            run_ocr_on_images: true,
            redact_pii_in_summary: true,
          }),
          signal: AbortSignal.timeout(8000),
        });

        if (res.ok) {
          const ai = (await res.json()) as {
            overall_risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
            aggregation_rules_applied: string[];
            primary_category: string;
            summary: string;
            detected_risk_indicators: Array<{
              source: UnifiedRiskIndicator['source'];
              indicator_name: string;
              severity: UnifiedRiskIndicator['severity'];
              rule_triggered: string;
              summary: string;
              supporting_references: Array<{
                ref_id: string;
                source_type: UnifiedEvidenceReference['sourceType'];
                title: string;
                excerpt: string;
              }>;
            }>;
            evidence_references: Array<{
              ref_id: string;
              source_type: UnifiedEvidenceReference['sourceType'];
              title: string;
              excerpt: string;
            }>;
            repeated_pattern_observations: Array<{
              pattern_type: string;
              description: string;
              occurrences: number;
              supporting_ref_ids: string[];
              matched_cues: string[];
            }>;
            pii_exposure_detected: boolean;
            pii_entity_counts: Record<string, number>;
            ocr_extracted_texts: string[];
            highest_impersonation_similarity: number | null;
            recommended_safety_actions: string[];
            analyzed_at: string;
            model_versions: Record<string, string>;
            disclaimer: string;
          };

          unifiedPayload = {
            incidentId: incident.id,
            overallRiskLevel: ai.overall_risk_level,
            aggregationMethod: 'transparent-rule-based-aggregation',
            aggregationRulesApplied: ai.aggregation_rules_applied ?? [],
            primaryCategory: ai.primary_category,
            summary: ai.summary,
            detectedRiskIndicators: (ai.detected_risk_indicators ?? []).map(
              (rf) => ({
                source: rf.source,
                indicatorName: rf.indicator_name,
                severity: rf.severity,
                ruleTriggered: rf.rule_triggered,
                summary: rf.summary,
                supportingReferences: (rf.supporting_references ?? []).map(
                  (ref) => ({
                    refId: ref.ref_id,
                    sourceType: ref.source_type,
                    title: ref.title,
                    excerpt: ref.excerpt,
                  }),
                ),
              }),
            ),
            evidenceReferences: (ai.evidence_references ?? []).map((ref) => ({
              refId: ref.ref_id,
              sourceType: ref.source_type,
              title: ref.title,
              excerpt: ref.excerpt,
            })),
            repeatedPatternObservations: (
              ai.repeated_pattern_observations ?? []
            ).map((obs) => ({
              patternType: obs.pattern_type,
              description: obs.description,
              occurrences: obs.occurrences,
              supportingRefIds: obs.supporting_ref_ids ?? [],
              matchedCues: obs.matched_cues ?? [],
            })),
            piiExposureDetected: ai.pii_exposure_detected,
            piiEntityCounts: ai.pii_entity_counts ?? {},
            ocrExtractedTexts: ai.ocr_extracted_texts ?? [],
            highestImpersonationSimilarity:
              ai.highest_impersonation_similarity ?? null,
            recommendedSafetyActions: ai.recommended_safety_actions ?? [],
            analyzedAt: ai.analyzed_at,
            modelVersions: ai.model_versions ?? {},
            disclaimer: ai.disclaimer,
          };
        }
      } catch {
        // Fallback cleanly to transparent in-process rule-based aggregation
      }
    }

    if (!unifiedPayload) {
      unifiedPayload = this.buildLocalUnifiedFallback(
        incident,
        extractedEvidenceTexts,
        officialAccounts,
      );
    }

    const contentHash = this.computeContentHash(
      `unified-incident:${incident.id}`,
      JSON.stringify({
        r: incident.abuseReports.length,
        e: incident.evidence.length,
        p: incident.suspiciousProfiles.length,
        s: unifiedPayload.summary,
      }),
    );

    const saved = await this.prisma.$transaction(async (tx) => {
      const created = await tx.analysis.create({
        data: {
          userId,
          incidentId: incident.id,
          contentHash,
          type: AnalysisType.SAFETY_INTELLIGENCE,
          summary: unifiedPayload.summary,
          confidence:
            unifiedPayload.overallRiskLevel === 'CRITICAL'
              ? 0.9
              : unifiedPayload.overallRiskLevel === 'HIGH'
                ? 0.75
                : unifiedPayload.overallRiskLevel === 'MEDIUM'
                  ? 0.55
                  : 0.2,
          result: unifiedPayload as unknown as Prisma.InputJsonValue,
        },
      });

      await tx.timelineEvent.create({
        data: {
          userId,
          incidentId: incident.id,
          eventType: 'UNIFIED_INCIDENT_INTELLIGENCE',
          title: `Unified Incident Intelligence: ${unifiedPayload.overallRiskLevel} Priority`,
          description: unifiedPayload.summary,
          metadata: {
            analysisId: created.id,
            overallRiskLevel: unifiedPayload.overallRiskLevel,
            indicatorCount: unifiedPayload.detectedRiskIndicators.length,
            repeatedPatternCount:
              unifiedPayload.repeatedPatternObservations.length,
            modelVersions: unifiedPayload.modelVersions,
          } as Prisma.InputJsonValue,
        },
      });

      return created;
    });

    return {
      analysisId: saved.id,
      ...unifiedPayload,
    };
  }

  private buildLocalUnifiedFallback(
    incident: {
      id: string;
      title: string;
      description: string | null;
      abuseReports: Array<{
        id: string;
        title: string;
        description: string;
        category: string;
        platform: string;
        severity: string;
      }>;
      evidence: Array<{
        id: string;
        title: string;
        description: string | null;
      }>;
      suspiciousProfiles: Array<{
        suspiciousProfile: {
          id: string;
          platform: string;
          handle: string;
          displayName: string | null;
          profileUrl: string | null;
          bio: string | null;
        };
      }>;
    },
    extractedEvidenceTexts: Map<string, string>,
    officialAccounts: Array<never> | Array<Record<string, unknown>>,
  ): Omit<UnifiedIncidentIntelligenceResponseDto, 'analysisId'> {
    const analyzedAt = new Date().toISOString();
    const sources: Array<{ ref: UnifiedEvidenceReference; text: string }> = [
      {
        ref: {
          refId: incident.id,
          sourceType: 'incident_description',
          title: incident.title,
          excerpt: `${incident.title} ${incident.description ?? ''}`.trim().slice(0, 200),
        },
        text: `${incident.title}. ${incident.description ?? ''}`.trim(),
      },
    ];

    for (const rep of incident.abuseReports) {
      const txt = `${rep.title}. ${rep.description}`.trim();
      sources.push({
        ref: {
          refId: rep.id,
          sourceType: 'abuse_report',
          title: `Abuse Report (${rep.platform}): ${rep.title}`,
          excerpt: txt.slice(0, 200),
        },
        text: txt,
      });
    }

    const ocrTexts: string[] = [];
    for (const ev of incident.evidence) {
      const extracted = extractedEvidenceTexts.get(ev.id) ?? '';
      if (extracted) ocrTexts.push(extracted);
      const txt = `${ev.title} ${ev.description ?? ''} ${extracted}`.trim();
      sources.push({
        ref: {
          refId: ev.id,
          sourceType: 'evidence',
          title: `Evidence: ${ev.title}`,
          excerpt: txt.slice(0, 200),
        },
        text: txt,
      });
    }

    const combinedText = sources.map((s) => s.text).join('\n\n');
    const safetyResult = SafetyRuleEngine.analyze(combinedText, {
      incidentContext: {
        reportCount: incident.abuseReports.length,
        profileCount: incident.suspiciousProfiles.length,
        timelineEventCount: 0,
        highSeverityReportsCount: incident.abuseReports.filter(
          (r) => r.severity === 'HIGH' || r.severity === 'CRITICAL',
        ).length,
      },
    });

    const piiMatches = scanSensitiveData(combinedText);
    const piiCounts: Record<string, number> = {};
    for (const m of piiMatches) {
      piiCounts[m.category] = (piiCounts[m.category] ?? 0) + 1;
    }

    const indicators: UnifiedRiskIndicator[] = [];
    const rulesApplied: string[] = [];
    const refMap = new Map<string, UnifiedEvidenceReference>();

    const threatOrAbuse = safetyResult.indicators.filter(
      (i) => i.category === 'THREATS' || i.category === 'HARASSMENT' || i.category === 'ABUSIVE_LANGUAGE',
    );
    for (const ind of threatOrAbuse) {
      const src: UnifiedRiskIndicator['source'] =
        ind.category === 'THREATS' ? 'THREAT' : 'ABUSE';
      const supporting = sources
        .filter((s) =>
          ind.matchedTerms.some((term) =>
            s.text.toLowerCase().includes(term.toLowerCase()),
          ),
        )
        .map((s) => s.ref);
      for (const r of supporting) refMap.set(r.refId, r);

      indicators.push({
        source: src,
        indicatorName: ind.title,
        severity: ind.severity,
        ruleTriggered: `SafetyRuleEngine (${ind.category}) matched ${ind.matchedTerms.length} cue(s).`,
        summary: ind.explanation,
        supportingReferences: supporting.length > 0 ? supporting : [sources[0].ref],
      });
      rulesApplied.push(`RULE_${src}: ${ind.title} (${ind.severity}).`);
    }

    if (piiMatches.length > 0) {
      const piiRefs = sources
        .filter((s) => scanSensitiveData(s.text).length > 0)
        .map((s) => s.ref);
      for (const r of piiRefs) refMap.set(r.refId, r);
      const sev = piiMatches.length >= 3 ? 'HIGH' : 'MEDIUM';
      indicators.push({
        source: 'PII_EXPOSURE',
        indicatorName: `Sensitive information detected (${piiMatches.length})`,
        severity: sev,
        ruleTriggered: 'Sensitive entity count >= 3 triggers HIGH exposure.',
        summary: `Detected ${piiMatches.length} sensitive entity item(s) across incident records.`,
        supportingReferences: piiRefs.length > 0 ? piiRefs : [sources[0].ref],
      });
      rulesApplied.push(`RULE_PII: Flagged ${piiMatches.length} sensitive items.`);
    }

    let highestSim: number | null = null;
    if (officialAccounts.length > 0 && incident.suspiciousProfiles.length > 0) {
      for (const link of incident.suspiciousProfiles) {
        const sp = link.suspiciousProfile;
        const sim = analyzeSuspiciousProfileAgainstOfficialAccounts(
          {
            platform: sp.platform as never,
            username: sp.handle,
            displayName: sp.displayName,
            profileUrl: sp.profileUrl,
            bio: sp.bio,
          },
          officialAccounts as never,
        );
        const normScore = Number((sim.overallScore / 100).toFixed(4));
        highestSim =
          highestSim === null ? normScore : Math.max(highestSim, normScore);
        if (normScore >= 0.45) {
          const profRef: UnifiedEvidenceReference = {
            refId: sp.id,
            sourceType: 'suspicious_profile',
            title: `Suspicious Profile @${sp.handle} (${sp.platform})`,
            excerpt: `Similarity ${sim.overallScore}/100 (${sim.level})`,
          };
          refMap.set(profRef.refId, profRef);
          indicators.push({
            source: 'PROFILE_SIMILARITY',
            indicatorName: sim.level,
            severity: normScore >= 0.72 ? 'HIGH' : 'MEDIUM',
            ruleTriggered: 'Similarity >= 0.45 maps to profile impersonation review indicator.',
            summary: sim.summary,
            supportingReferences: [profRef],
          });
          rulesApplied.push(`RULE_SIMILARITY: @${sp.handle} scored ${normScore}.`);
        }
      }
    }

    const repeatedObservations: UnifiedRepeatedPatternObservation[] = [];
    if (incident.abuseReports.length >= 2) {
      const { indicator, matchedCount } = this.detectCrossReportPatterns(
        `${incident.abuseReports[0].title} ${incident.abuseReports[0].description}`,
        incident.abuseReports.slice(1),
      );
      if (indicator) {
        const repRefs = incident.abuseReports.map((r) => ({
          refId: r.id,
          sourceType: 'abuse_report' as const,
          title: `Abuse Report (${r.platform}): ${r.title}`,
          excerpt: r.description.slice(0, 180),
        }));
        for (const r of repRefs) refMap.set(r.refId, r);
        repeatedObservations.push({
          patternType: 'CROSS_REPORT_RECURRING_CUES',
          description: indicator.explanation,
          occurrences: matchedCount + 1,
          supportingRefIds: repRefs.map((r) => r.refId),
          matchedCues: indicator.matchedTerms,
        });
        indicators.push({
          source: 'CROSS_REPORT',
          indicatorName: indicator.title,
          severity: indicator.severity,
          ruleTriggered: 'Multiple reports share recurring hostility or threat keywords.',
          summary: indicator.explanation,
          supportingReferences: repRefs,
        });
        rulesApplied.push('RULE_CROSS_REPORT: Recurring terminology detected.');
      }
    }

    const overallRiskLevel: UnifiedIncidentIntelligenceResponseDto['overallRiskLevel'] =
      indicators.some((i) => i.severity === 'CRITICAL')
        ? 'CRITICAL'
        : indicators.some((i) => i.severity === 'HIGH') || indicators.length >= 3
          ? 'HIGH'
          : indicators.length >= 1
            ? 'MEDIUM'
            : 'LOW';
    rulesApplied.push(`TRIAGE_LEVEL_RULE: Assigned ${overallRiskLevel} priority.`);

    if (refMap.size === 0) {
      refMap.set(sources[0].ref.refId, sources[0].ref);
    }

    return {
      incidentId: incident.id,
      overallRiskLevel,
      aggregationMethod: 'transparent-rule-based-aggregation',
      aggregationRulesApplied: rulesApplied,
      primaryCategory: safetyResult.category,
      summary: `Unified rule-based review of '${incident.title}' across ${incident.abuseReports.length} report(s), ${incident.evidence.length} evidence item(s), and ${incident.suspiciousProfiles.length} suspicious profile(s). Flagged ${indicators.length} indicator(s); triage priority: ${overallRiskLevel}.`,
      detectedRiskIndicators: indicators,
      evidenceReferences: Array.from(refMap.values()),
      repeatedPatternObservations: repeatedObservations,
      piiExposureDetected: piiMatches.length > 0,
      piiEntityCounts: piiCounts,
      ocrExtractedTexts: ocrTexts,
      highestImpersonationSimilarity: highestSim,
      recommendedSafetyActions: safetyResult.suggestedActions,
      analyzedAt,
      modelVersions: {
        safety_rule_engine: 'ts-safety-rule-engine-v1',
        pii_detector: 'ts-sensitive-detector-v1',
        profile_similarity: 'ts-similarity-analyzer-v1',
        aggregation_engine: 'transparent-rule-based-v1',
      },
      disclaimer:
        'Unified SafeSignal Incident Intelligence uses transparent rule-based aggregation for safety triage only. It does not determine whether an incident is genuine, assign personal guilt, or make legal conclusions.',
    };
  }
}
