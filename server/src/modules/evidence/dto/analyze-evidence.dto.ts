import { ApiPropertyOptional } from '@nestjs/swagger';
import { IsIn, IsNumber, IsOptional, Max, Min } from 'class-validator';

export class AnalyzeEvidenceContentDto {
  @ApiPropertyOptional({
    enum: ['auto', 'high_contrast', 'none'],
    default: 'auto',
    description: 'OpenCV preprocessing mode for image/screenshot OCR.',
  })
  @IsOptional()
  @IsIn(['auto', 'high_contrast', 'none'])
  preprocessMode?: 'auto' | 'high_contrast' | 'none';

  @ApiPropertyOptional({
    default: 0.4,
    minimum: 0,
    maximum: 1,
    description: 'Minimum OCR confidence score threshold (0.0 to 1.0).',
  })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(1)
  minConfidence?: number;
}

export interface EvidenceTextRegion {
  text: string;
  confidence: number;
  bbox: number[][];
  boundingRect?: Record<string, number> | null;
  pageNumber?: number | null;
}

export interface EvidenceContentAnalysisResponse {
  evidenceId: string;
  fullText: string;
  lineCount: number;
  wordCount: number;
  regionCount: number;
  averageConfidence: number;
  imageWidth: number;
  imageHeight: number;
  preprocessingApplied: string;
  textRegions: EvidenceTextRegion[];
  processingMetadata: {
    originalFilename: string | null;
    detectedFormat: string;
    mimeType: string;
    fileSizeBytes: number;
    sha256: string;
    originalFileModified: false;
    sourceKind: 'image' | 'document';
    parserUsed: string;
    pageCount?: number | null;
    pagesProcessed?: number | null;
    truncated: boolean;
    warnings: string[];
    untrustedDataNotice: string;
  };
  isUntrustedContent: true;
  securityNotice: string;
  inferenceBackend: string;
  processingTimeMs: number;
}
