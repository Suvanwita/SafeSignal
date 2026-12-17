import { Injectable, Logger, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { OfficialAccount, Platform } from '@prisma/client';
import type {
  DimensionBreakdown,
  ImpersonationIndicator,
  IndicatorCategory,
  IndicatorLevel,
  OfficialAccountComparison,
  SimilarityAnalysisResultPayload,
} from './dto/suspicious-profile-response.dto';

interface AiDimensionPayload {
  score: number | null;
  available: boolean;
  weight: number;
  method: string;
  explanation: string;
}

interface AiMatchBreakdownPayload {
  official_account_id: string;
  official_handle: string;
  platform: string;
  overall_similarity: number;
  overall_similarity_indicator:
    | 'LOW_SIMILARITY'
    | 'MODERATE_SIMILARITY'
    | 'HIGH_SIMILARITY';
  handle_similarity: number;
  display_name_similarity: number | null;
  bio_semantic_similarity: number | null;
  profile_image_similarity: number | null;
  url_domain_similarity: number | null;
  homoglyph_detected: boolean;
  impersonation_cues: string[];
  matching_signals: string[];
  dimension_scores: Record<string, AiDimensionPayload>;
  missing_information: string[];
  explanation_summary: string;
}

interface AiSimilarityApiResponse {
  likelihood: 'LOW_SIMILARITY' | 'MODERATE_SIMILARITY' | 'HIGH_SIMILARITY';
  overall_similarity_indicator:
    | 'LOW_SIMILARITY'
    | 'MODERATE_SIMILARITY'
    | 'HIGH_SIMILARITY';
  highest_similarity_score: number;
  best_match_account_id: string | null;
  comparisons: AiMatchBreakdownPayload[];
  explanation_of_matching_signals: string[];
  missing_information: string[];
  limitations: string[];
  inference_backend: string;
  image_backend: string | null;
  disclaimer: string;
}

export interface SuspiciousProfileAiInput {
  platform: Platform;
  username: string;
  displayName: string | null;
  profileUrl: string | null;
  bio: string | null;
  profileImageUrl?: string | null;
  profileImageBase64?: string | null;
}

@Injectable()
export class AiProfileSimilarityClient {
  private readonly logger = new Logger(AiProfileSimilarityClient.name);

  constructor(@Optional() private readonly configService?: ConfigService) {}

  async analyzeProfileSimilarity(
    suspicious: SuspiciousProfileAiInput,
    officialAccounts: OfficialAccount[],
  ): Promise<SimilarityAnalysisResultPayload | null> {
    if (officialAccounts.length === 0) {
      return null;
    }

    const baseUrl =
      this.configService?.get<string>('app.aiEngineUrl')?.trim() ?? '';
    if (!baseUrl) {
      return null;
    }

    try {
      const response = await fetch(`${baseUrl}/analyze/profile-similarity`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          suspicious_profile: {
            platform: suspicious.platform,
            handle: suspicious.username,
            display_name: suspicious.displayName,
            bio: suspicious.bio,
            profile_url: suspicious.profileUrl,
            profile_image_url: suspicious.profileImageUrl ?? null,
            profile_image_base64: suspicious.profileImageBase64 ?? null,
          },
          official_accounts: officialAccounts.map((acc) => ({
            id: acc.id,
            platform: acc.platform,
            handle: acc.handle,
            display_name: acc.displayName,
            bio: acc.notes,
            profile_url: acc.profileUrl,
          })),
        }),
        signal: AbortSignal.timeout(3000),
      });

      if (!response.ok) {
        this.logger.warn(
          `AI Engine /analyze/profile-similarity returned HTTP ${response.status}; falling back to local heuristic analyzer.`,
        );
        return null;
      }

      const payload = (await response.json()) as AiSimilarityApiResponse;
      return this.mapAiResponse(payload, officialAccounts, suspicious.platform);
    } catch (error: unknown) {
      const msg = error instanceof Error ? error.message : String(error);
      this.logger.debug(
        `AI Engine unreachable (${msg}); using local heuristic similarity analyzer.`,
      );
      return null;
    }
  }

  private mapAiResponse(
    ai: AiSimilarityApiResponse,
    officialAccounts: OfficialAccount[],
    suspiciousPlatform: Platform,
  ): SimilarityAnalysisResultPayload {
    const accountMap = new Map(officialAccounts.map((acc) => [acc.id, acc]));

    const comparisons: OfficialAccountComparison[] = ai.comparisons.map(
      (comp) => {
        const official = accountMap.get(comp.official_account_id);
        const overallScore = Math.round(comp.overall_similarity * 100);
        const level = comp.overall_similarity_indicator;

        const mapDim = (
          key: string,
          fallbackWeight: number,
        ): DimensionBreakdown => {
          const d = comp.dimension_scores?.[key];
          if (!d) {
            return {
              score: null,
              available: false,
              weight: fallbackWeight,
              explanation: `${key} dimension not evaluated.`,
              indicators: [],
            };
          }
          return {
            score: d.score !== null ? Math.round(d.score * 100) : null,
            available: d.available,
            weight: d.weight,
            explanation: d.explanation,
            indicators: [],
          };
        };

        const indicators = this.buildIndicators(
          comp,
          overallScore,
          suspiciousPlatform,
          official,
        );

        return {
          officialAccountId: comp.official_account_id,
          platform: (official?.platform ?? comp.platform) as Platform,
          username: official?.handle ?? comp.official_handle,
          displayName: official?.displayName ?? null,
          profileUrl: official?.profileUrl ?? null,
          isPrimary: official?.isPrimary ?? false,
          overallScore,
          level,
          dimensions: {
            username: mapDim('username', 0.35),
            displayName: mapDim('display_name', 0.2),
            bio: mapDim('bio', 0.2),
            profileUrl: mapDim('url_domain', 0.15),
            profileImage: mapDim('profile_image', 0.1),
          },
          indicators,
          explanationSummary: comp.explanation_summary,
          missingInformation: comp.missing_information ?? [],
        };
      },
    );

    const bestMatch = comparisons[0] ?? null;
    const overallScore = Math.round(ai.highest_similarity_score * 100);
    const backendLabel = ai.image_backend
      ? `${ai.inference_backend} + ${ai.image_backend}`
      : ai.inference_backend;

    return {
      overallScore,
      level: ai.overall_similarity_indicator ?? ai.likelihood,
      disclaimer: ai.disclaimer,
      evaluatedAccountCount: comparisons.length,
      matchedOfficialAccountId:
        ai.best_match_account_id ?? bestMatch?.officialAccountId ?? null,
      summary:
        bestMatch?.explanationSummary ??
        ai.explanation_of_matching_signals?.[0] ??
        'Profile similarity analyzed via AI engine.',
      indicators: bestMatch?.indicators ?? [],
      missingInformation: ai.missing_information ?? [],
      limitations: ai.limitations ?? [],
      analysisSource: 'AI_ENGINE',
      inferenceBackend: backendLabel,
      bestMatch,
      comparisons,
    };
  }

  private buildIndicators(
    comp: AiMatchBreakdownPayload,
    overallScore: number,
    suspiciousPlatform: Platform,
    official?: OfficialAccount,
  ): ImpersonationIndicator[] {
    const indicators: ImpersonationIndicator[] = [];

    comp.impersonation_cues.forEach((cue, index) => {
      const lower = cue.toLowerCase();
      let category: IndicatorCategory = 'USERNAME';
      let level: IndicatorLevel = 'MODERATE';

      if (lower.includes('image') || lower.includes('visual') || lower.includes('avatar')) {
        category = 'PROFILE_IMAGE';
        level = 'MODERATE';
      } else if (lower.includes('domain') || lower.includes('url')) {
        category = 'PROFILE_URL';
        level = 'HIGH';
      } else if (lower.includes('bio') || lower.includes('semantic')) {
        category = 'BIO';
        level = 'HIGH';
      } else if (lower.includes('display name')) {
        category = 'DISPLAY_NAME';
        level = 'MODERATE';
      } else if (
        lower.includes('homoglyph') ||
        lower.includes('embeds') ||
        lower.includes('high handle')
      ) {
        category = 'USERNAME';
        level = 'HIGH';
      }

      const matchingExplanation = comp.matching_signals.find((signal) => {
        const s = signal.toLowerCase();
        if (category === 'PROFILE_IMAGE') return s.includes('visual') || s.includes('avatar');
        if (category === 'PROFILE_URL') return s.includes('url') || s.includes('domain');
        if (category === 'BIO') return s.includes('bio') || s.includes('semantic');
        if (category === 'DISPLAY_NAME') return s.includes('display name');
        return s.includes('username') || s.includes('homoglyph') || s.includes('handle');
      });

      indicators.push({
        id: `ai-cue-${index}`,
        category,
        level,
        title: cue,
        explanation:
          matchingExplanation ??
          `${cue} observed when comparing against @${comp.official_handle}.`,
      });
    });

    if (official && official.platform === suspiciousPlatform && overallScore >= 40) {
      indicators.push({
        id: 'same-platform-context',
        category: 'PLATFORM',
        level: 'INFO',
        title: `Same platform (${official.platform})`,
        explanation: `Reported profile operates on ${official.platform}, matching your declared account "@${official.handle}".`,
      });
    }

    return indicators;
  }
}
