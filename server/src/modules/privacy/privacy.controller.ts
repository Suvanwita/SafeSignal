import {
  Body,
  Controller,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
} from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiBearerAuth,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import { CurrentUser } from '../../common';
import {
  AnalyzePrivacyDto,
  type IntelligentPrivacyResponse,
} from './dto/intelligent-privacy.dto';
import { RedactSensitiveTextResponseDto } from './dto/redact-text-response.dto';
import { RedactSensitiveTextDto } from './dto/redact-text.dto';
import { ScanSensitiveTextResponseDto } from './dto/scan-text-response.dto';
import { ScanSensitiveTextDto } from './dto/scan-text.dto';
import { PrivacyService } from './privacy.service';

@ApiTags('Privacy')
@ApiBearerAuth('bearer')
@Controller('privacy')
export class PrivacyController {
  constructor(private readonly privacyService: PrivacyService) {}

  @Post('scan')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'Scan text for sensitive information (emails, Indian phones, international phones, addresses)',
    description:
      'Inspects input text using deterministic regex rules and address heuristics. Content is analyzed purely in-memory and is never stored in DB tables or sent to third-party APIs. If incidentId is provided, records a timeline event.',
  })
  @ApiOkResponse({
    type: ScanSensitiveTextResponseDto,
    description:
      'Sensitive data detection results with positions, categories, and confidence',
  })
  @ApiBadRequestResponse({
    description:
      'Invalid input or text exceeds maximum character limit (50,000)',
  })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  scan(
    @CurrentUser('id') userId: string,
    @Body() dto: ScanSensitiveTextDto,
  ): Promise<ScanSensitiveTextResponseDto> {
    return this.privacyService.scanText(dto, userId);
  }

  @Post('scan-incident/:incidentId')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Scan all text in an incident case for sensitive PII/SPI',
    description:
      'Aggregates incident description, reports, and evidence notes, scans for sensitive personal data, and records a PRIVACY_SCAN_COMPLETED event on the incident timeline.',
  })
  @ApiOkResponse({
    type: ScanSensitiveTextResponseDto,
    description: 'Privacy scan results for incident case',
  })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  scanIncident(
    @CurrentUser('id') userId: string,
    @Param('incidentId', ParseUUIDPipe) incidentId: string,
  ): Promise<ScanSensitiveTextResponseDto> {
    return this.privacyService.scanIncidentForUser(userId, incidentId);
  }

  @Post('redact')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'Redact sensitive personal information using configurable masking strategies',
    description:
      'Replaces sensitive entities with labels ([REDACTED_EMAIL]), partial masks, asterisks, hashes, or custom placeholders. Content is analyzed purely in-memory without persistence.',
  })
  @ApiOkResponse({
    type: RedactSensitiveTextResponseDto,
    description: 'Redacted text and list of applied redaction operations',
  })
  @ApiBadRequestResponse({
    description:
      'Invalid input or text exceeds maximum character limit (50,000)',
  })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  redact(
    @Body() dto: RedactSensitiveTextDto,
  ): Promise<RedactSensitiveTextResponseDto> {
    return this.privacyService.redactText(dto);
  }

  @Post('analyze')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'Intelligent Presidio/spaCy/OCR privacy analysis with reviewable redaction suggestions',
    description:
      'Detects sensitive personal entities from text and/or Evidence Vault screenshots/documents via local AI Engine /analyze/privacy (with in-memory fallback). Never overwrites original evidence and never sends private content to external APIs.',
  })
  @ApiOkResponse({
    description:
      'Entities with categories, scores, character offsets, reviewable redaction suggestions, and imperfection notice',
  })
  @ApiBadRequestResponse({ description: 'Invalid input or missing source content' })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  analyzeIntelligent(
    @CurrentUser('id') userId: string,
    @Body() dto: AnalyzePrivacyDto,
  ): Promise<IntelligentPrivacyResponse> {
    return this.privacyService.analyzeIntelligent(dto, userId);
  }
}
