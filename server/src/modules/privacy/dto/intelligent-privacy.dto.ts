import { ApiPropertyOptional } from '@nestjs/swagger';
import { Transform } from 'class-transformer';
import {
  IsArray,
  IsIn,
  IsNumber,
  IsOptional,
  IsString,
  IsUUID,
  Matches,
  Max,
  MaxLength,
  Min,
} from 'class-validator';

export class AnalyzePrivacyDto {
  @ApiPropertyOptional({
    maxLength: 100_000,
    description: 'Raw text content to scan for sensitive information.',
  })
  @IsOptional()
  @IsString()
  @MaxLength(100_000)
  text?: string;

  @ApiPropertyOptional({
    format: 'uuid',
    description:
      'Optional Evidence Vault UUID to read-only extract text via OCR/document parsing without modifying original evidence.',
  })
  @IsOptional()
  @IsUUID('4')
  evidenceId?: string;

  @ApiPropertyOptional({
    maxLength: 3_000_000,
    description:
      'Optional base64 data URI image for local OCR extraction + privacy scan.',
  })
  @IsOptional()
  @IsString()
  @MaxLength(3_000_000)
  @Matches(/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i)
  imageBase64?: string;

  @ApiPropertyOptional({ type: [String], maxItems: 50 })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  customIdentifiers?: string[];

  @ApiPropertyOptional({ default: 0.35, minimum: 0, maximum: 1 })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(1)
  scoreThreshold?: number;

  @ApiPropertyOptional({
    enum: [
      'CATEGORY_LABEL',
      'PARTIAL_MASK',
      'FULL_MASK',
      'MASK',
      'HASH',
      'REPLACE',
      'REMOVE',
    ],
    default: 'CATEGORY_LABEL',
  })
  @IsOptional()
  @IsIn([
    'CATEGORY_LABEL',
    'PARTIAL_MASK',
    'FULL_MASK',
    'MASK',
    'HASH',
    'REPLACE',
    'REMOVE',
  ])
  strategy?:
    | 'CATEGORY_LABEL'
    | 'PARTIAL_MASK'
    | 'FULL_MASK'
    | 'MASK'
    | 'HASH'
    | 'REPLACE'
    | 'REMOVE';

  @ApiPropertyOptional({ maxLength: 50 })
  @IsOptional()
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim() : value,
  )
  @IsString()
  @MaxLength(50)
  customPlaceholder?: string;

  @ApiPropertyOptional({ type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  approvedEntityIds?: string[];

  @ApiPropertyOptional({ type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  excludedEntityIds?: string[];
}

export interface IntelligentPrivacyEntity {
  id: string;
  entityType: string;
  category: string;
  text: string;
  start: number;
  end: number;
  score: number;
  scoreSupported: boolean;
  confidenceLevel: 'HIGH' | 'MEDIUM' | 'LOW';
  recognizer: string;
  suggestedRedaction: string;
  rationale: string;
  approved: boolean;
}

export interface IntelligentPrivacyResponse {
  hasPii: boolean;
  totalEntities: number;
  entityCounts: Record<string, number>;
  categoryCounts: Record<string, number>;
  entities: IntelligentPrivacyEntity[];
  redactionSuggestions: Array<{
    entityId: string;
    entityType: string;
    category: string;
    originalPreview: string;
    start: number;
    end: number;
    score: number;
    suggestedReplacement: string;
    approved: boolean;
    reason: string;
  }>;
  redactedText: string;
  redactionCount: number;
  appliedStrategy: string;
  sourceText: string;
  sourceKind: 'text' | 'ocr_image' | 'document' | 'text+ocr';
  originalEvidenceModified: false;
  externalApiUsed: false;
  imperfectionNotice: string;
  reviewInstructions: string;
  inferenceBackend: string;
  processingTimeMs: number;
}
