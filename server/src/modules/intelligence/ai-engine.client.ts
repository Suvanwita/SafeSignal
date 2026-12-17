import { Injectable, Logger, Optional } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

export interface AiAbuseRequest {
  text: string;
  custom_keywords?: string[];
  threshold?: number;
  thresholds?: Record<string, number>;
  max_chunks?: number;
}

export interface AiAbuseIndicator {
  key: string;
  name: string;
  score: number;
  threshold: number;
  detected: boolean;
  source_labels: string[];
  matched_cues: string[];
  explanation: string;
}

export interface AiAbuseResponse {
  is_abusive: boolean;
  primary_category: string;
  severity: 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number;
  labels: Array<{
    label: string;
    score: number;
    threshold: number;
    flagged: boolean;
  }>;
  indicators: AiAbuseIndicator[];
  detected_indicators: string[];
  explanations: string[];
  matched_cues: string[];
  chunks_evaluated: number;
  truncated: boolean;
  original_length: number;
  evaluated_length: number;
  inference_backend: string;
  processing_time_ms: number;
  disclaimer: string;
  model_limitations: string;
  context_note?: string | null;
}

export interface AiThreatRequest {
  text: string;
  candidate_labels?: string[];
  threshold?: number;
  thresholds?: Record<string, number>;
  max_chunks?: number;
}

export interface AiThreatResponse {
  threat_detected: boolean;
  risk_level: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  overall_score: number;
  top_threat_type: string;
  indicators: Array<{
    key: string;
    name: string;
    score: number;
    threshold: number;
    detected: boolean;
    nlp_score: number;
    pattern_score: number;
    context_adjusted: boolean;
    matched_cues: string[];
    explanation: string;
  }>;
  detected_indicators: string[];
  relevant_spans: Array<{
    text: string;
    start_char: number;
    end_char: number;
    indicator_key: string;
    indicator_name: string;
    cue_type: string;
    mitigated: boolean;
    mitigation_reason?: string | null;
  }>;
  context_classification: string;
  context_flags: string[];
  negation_detected: boolean;
  explanation: string;
  explanations: string[];
  suggested_safety_actions: string[];
  urgent_assistance_notice: string;
  inference_backend: string;
  processing_time_ms: number;
  disclaimer: string;
}

export interface AiOcrRequest {
  file_base64: string;
  filename?: string;
  content_type?: string;
  preprocess_mode?: 'auto' | 'high_contrast' | 'none';
  min_confidence?: number;
}

export interface AiOcrResponse {
  full_text: string;
  line_count: number;
  word_count: number;
  region_count: number;
  average_confidence: number;
  image_width: number;
  image_height: number;
  preprocessing_applied: string;
  text_regions: Array<{
    text: string;
    confidence: number;
    bbox: number[][];
    bounding_rect?: Record<string, number> | null;
    page_number?: number | null;
  }>;
  processing_metadata: {
    original_filename: string | null;
    detected_format: string;
    mime_type: string;
    file_size_bytes: number;
    sha256: string;
    original_file_modified: false;
    source_kind: 'image' | 'document';
    parser_used: string;
    page_count?: number | null;
    pages_processed?: number | null;
    truncated: boolean;
    warnings: string[];
    untrusted_data_notice: string;
  };
  is_untrusted_content: true;
  security_notice: string;
  inference_backend: string;
  processing_time_ms: number;
}

export interface AiPrivacyRequest {
  text?: string;
  image_base64?: string;
  file_base64?: string;
  filename?: string;
  content_type?: string;
  preprocess_mode?: 'auto' | 'high_contrast' | 'none';
  min_ocr_confidence?: number;
  custom_identifiers?: string[];
  score_threshold?: number;
  strategy?: string;
  custom_placeholder?: string;
  approved_entity_ids?: string[];
  excluded_entity_ids?: string[];
}

export interface AiPrivacyResponse {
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
  original_evidence_modified: false;
  external_api_used: false;
  imperfection_notice: string;
  review_instructions: string;
  inference_backend: string;
  processing_time_ms: number;
}

function isObjectRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

@Injectable()
export class AiEngineClient {
  private readonly logger = new Logger(AiEngineClient.name);

  constructor(@Optional() private readonly configService?: ConfigService) {}

  isConfigured(): boolean {
    return this.getBaseUrl().length > 0;
  }

  private getBaseUrl(): string {
    return (
      this.configService?.get<string>('app.aiEngineUrl')?.trim() ?? ''
    ).replace(/\/+$/, '');
  }

  private getTimeoutMs(): number {
    return this.configService?.get<number>('app.aiEngineTimeoutMs') ?? 5000;
  }

  private buildHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'X-Internal-Service': 'safesignal-server',
    };
    const secret =
      this.configService?.get<string>('app.aiEngineInternalSecret')?.trim() ??
      '';
    if (secret.length > 0) {
      headers['X-Internal-Auth'] = secret;
    }
    return headers;
  }

  async postJson<TResponse>(
    path: string,
    body: unknown,
    validator: (raw: unknown) => raw is TResponse,
    timeoutOverrideMs?: number,
  ): Promise<TResponse | null> {
    const baseUrl = this.getBaseUrl();
    if (!baseUrl) {
      return null;
    }

    const timeoutMs = timeoutOverrideMs ?? this.getTimeoutMs();
    try {
      const response = await fetch(`${baseUrl}${path}`, {
        method: 'POST',
        headers: this.buildHeaders(),
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (!response.ok) {
        this.logger.warn(
          `AI Engine ${path} returned HTTP ${response.status}; falling back locally.`,
        );
        return null;
      }

      const parsed: unknown = await response.json().catch(() => null);
      if (!validator(parsed)) {
        this.logger.warn(
          `AI Engine ${path} returned unexpected payload shape; falling back locally.`,
        );
        return null;
      }
      return parsed;
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      this.logger.debug(
        `AI Engine ${path} unavailable (${msg}); falling back to local module.`,
      );
      return null;
    }
  }

  async analyzeAbuse(payload: AiAbuseRequest): Promise<AiAbuseResponse | null> {
    return this.postJson<AiAbuseResponse>(
      '/analyze/abuse',
      payload,
      (raw): raw is AiAbuseResponse =>
        isObjectRecord(raw) &&
        typeof raw.is_abusive === 'boolean' &&
        typeof raw.primary_category === 'string' &&
        typeof raw.confidence === 'number' &&
        Array.isArray(raw.indicators),
    );
  }

  async analyzeThreat(
    payload: AiThreatRequest,
  ): Promise<AiThreatResponse | null> {
    return this.postJson<AiThreatResponse>(
      '/analyze/threat',
      payload,
      (raw): raw is AiThreatResponse =>
        isObjectRecord(raw) &&
        typeof raw.threat_detected === 'boolean' &&
        typeof raw.risk_level === 'string' &&
        typeof raw.overall_score === 'number' &&
        Array.isArray(raw.indicators),
    );
  }

  async analyzeOcr(payload: AiOcrRequest): Promise<AiOcrResponse | null> {
    return this.postJson<AiOcrResponse>(
      '/analyze/ocr',
      payload,
      (raw): raw is AiOcrResponse =>
        isObjectRecord(raw) &&
        typeof raw.full_text === 'string' &&
        isObjectRecord(raw.processing_metadata) &&
        Array.isArray(raw.text_regions),
      8000,
    );
  }

  async analyzePrivacy(
    payload: AiPrivacyRequest,
  ): Promise<AiPrivacyResponse | null> {
    return this.postJson<AiPrivacyResponse>(
      '/analyze/privacy',
      payload,
      (raw): raw is AiPrivacyResponse =>
        isObjectRecord(raw) &&
        typeof raw.has_pii === 'boolean' &&
        typeof raw.redacted_text === 'string' &&
        Array.isArray(raw.entities),
      8000,
    );
  }

  async analyzeSimilarity<TSimResponse>(
    payload: unknown,
    validator: (raw: unknown) => raw is TSimResponse,
  ): Promise<TSimResponse | null> {
    return this.postJson<TSimResponse>(
      '/analyze/profile-similarity',
      payload,
      validator,
      5000,
    );
  }

  async analyzeIncident<TIncidentResponse>(
    payload: unknown,
    validator: (raw: unknown) => raw is TIncidentResponse,
  ): Promise<TIncidentResponse | null> {
    return this.postJson<TIncidentResponse>(
      '/analyze/incident',
      payload,
      validator,
      8000,
    );
  }
}
