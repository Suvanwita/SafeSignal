import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { AnalysisType, Platform } from '@prisma/client';
import { Transform } from 'class-transformer';
import {
  IsArray,
  IsEnum,
  IsIn,
  IsNotEmpty,
  IsNumber,
  IsOptional,
  IsString,
  IsUUID,
  IsUrl,
  Matches,
  Max,
  MaxLength,
  Min,
} from 'class-validator';

export class AnalyzeAiAbuseDto {
  @ApiProperty({ maxLength: 50_000 })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim() : value,
  )
  @IsString()
  @IsNotEmpty({ message: 'Text is required for abuse analysis.' })
  @MaxLength(50_000)
  text!: string;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  incidentId?: string;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  evidenceId?: string;

  @ApiPropertyOptional({ minimum: 0.05, maximum: 0.95 })
  @IsOptional()
  @IsNumber()
  @Min(0.05)
  @Max(0.95)
  threshold?: number;

  @ApiPropertyOptional({ type: [String], maxItems: 50 })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  customKeywords?: string[];
}

export class AnalyzeAiThreatDto {
  @ApiProperty({ maxLength: 50_000 })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim() : value,
  )
  @IsString()
  @IsNotEmpty({ message: 'Text is required for threat analysis.' })
  @MaxLength(50_000)
  text!: string;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  incidentId?: string;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  evidenceId?: string;

  @ApiPropertyOptional({ minimum: 0.05, maximum: 0.95 })
  @IsOptional()
  @IsNumber()
  @Min(0.05)
  @Max(0.95)
  threshold?: number;
}

export class AnalyzeAiProfileSimilarityDto {
  @ApiProperty({ enum: Platform })
  @IsEnum(Platform)
  platform!: Platform;

  @ApiProperty({ maxLength: 120 })
  @Transform(({ value }: { value: unknown }) =>
    typeof value === 'string' ? value.trim() : value,
  )
  @IsString()
  @IsNotEmpty()
  @MaxLength(120)
  username!: string;

  @ApiPropertyOptional({ maxLength: 150 })
  @IsOptional()
  @IsString()
  @MaxLength(150)
  displayName?: string;

  @ApiPropertyOptional({ maxLength: 500 })
  @IsOptional()
  @IsUrl({ protocols: ['http', 'https'], require_protocol: true })
  @MaxLength(500)
  profileUrl?: string;

  @ApiPropertyOptional({ maxLength: 2000 })
  @IsOptional()
  @IsString()
  @MaxLength(2000)
  bio?: string;

  @ApiPropertyOptional({ maxLength: 3_000_000 })
  @IsOptional()
  @IsString()
  @MaxLength(3_000_000)
  @Matches(/^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i)
  profileImageBase64?: string;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  incidentId?: string;
}

export class AnalyzeAiOcrDto {
  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  evidenceId?: string;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  incidentId?: string;

  @ApiPropertyOptional({ maxLength: 10_000_000 })
  @IsOptional()
  @IsString()
  @MaxLength(10_000_000)
  fileBase64?: string;

  @ApiPropertyOptional({ maxLength: 255 })
  @IsOptional()
  @IsString()
  @MaxLength(255)
  filename?: string;

  @ApiPropertyOptional({ enum: ['auto', 'high_contrast', 'none'], default: 'auto' })
  @IsOptional()
  @IsIn(['auto', 'high_contrast', 'none'])
  preprocessMode?: 'auto' | 'high_contrast' | 'none';

  @ApiPropertyOptional({ minimum: 0, maximum: 1, default: 0.4 })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(1)
  minConfidence?: number;
}

export class AnalyzeAiPrivacyDto {
  @ApiPropertyOptional({ maxLength: 100_000 })
  @IsOptional()
  @IsString()
  @MaxLength(100_000)
  text?: string;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  evidenceId?: string;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  incidentId?: string;

  @ApiPropertyOptional({ maxLength: 3_000_000 })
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

  @ApiPropertyOptional({
    enum: ['CATEGORY_LABEL', 'PARTIAL_MASK', 'FULL_MASK', 'HASH', 'REPLACE', 'REMOVE'],
  })
  @IsOptional()
  @IsIn(['CATEGORY_LABEL', 'PARTIAL_MASK', 'FULL_MASK', 'HASH', 'REPLACE', 'REMOVE'])
  strategy?: 'CATEGORY_LABEL' | 'PARTIAL_MASK' | 'FULL_MASK' | 'HASH' | 'REPLACE' | 'REMOVE';

  @ApiPropertyOptional({ type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  excludedEntityIds?: string[];
}

export class ListAiHistoryQueryDto {
  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  incidentId?: string;

  @ApiPropertyOptional({ format: 'uuid' })
  @IsOptional()
  @IsUUID('4')
  evidenceId?: string;

  @ApiPropertyOptional({ enum: AnalysisType })
  @IsOptional()
  @IsEnum(AnalysisType)
  type?: AnalysisType;
}

export interface AiAnalysisHistoryItem {
  id: string;
  type: AnalysisType;
  incidentId: string | null;
  evidenceId: string | null;
  officialAccountId: string | null;
  suspiciousProfileId: string | null;
  summary: string | null;
  confidence: number | null;
  result: unknown;
  createdAt: string;
}
