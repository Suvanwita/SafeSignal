import {
  Body,
  Controller,
  Get,
  HttpCode,
  HttpStatus,
  Param,
  ParseUUIDPipe,
  Post,
  Query,
} from '@nestjs/common';
import {
  ApiBearerAuth,
  ApiForbiddenResponse,
  ApiNotFoundResponse,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import { CurrentUser } from '../../common';
import { AiOrchestrationService } from './ai-orchestration.service';
import {
  type AiAnalysisHistoryItem,
  AnalyzeAiAbuseDto,
  AnalyzeAiOcrDto,
  AnalyzeAiPrivacyDto,
  AnalyzeAiProfileSimilarityDto,
  AnalyzeAiThreatDto,
  ListAiHistoryQueryDto,
} from './dto/ai-orchestration.dto';
import type { UnifiedIncidentIntelligenceResponseDto } from './dto/unified-incident-intelligence.dto';
import { SafetyIntelligenceService } from './safety-intelligence.service';

@ApiTags('AI Intelligence')
@ApiBearerAuth('bearer')
@Controller('intelligence/ai')
export class AiIntelligenceController {
  constructor(
    private readonly orchestrationService: AiOrchestrationService,
    private readonly safetyIntelligenceService: SafetyIntelligenceService,
  ) {}

  @Post('abuse')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Run AI abuse classification and store linked Analysis record',
  })
  @ApiOkResponse({ description: 'Abuse classification indicators persisted in Analysis table' })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  analyzeAbuse(
    @CurrentUser('id') userId: string,
    @Body() dto: AnalyzeAiAbuseDto,
  ): Promise<Record<string, unknown>> {
    return this.orchestrationService.analyzeAbuse(userId, dto);
  }

  @Post('threats')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Run AI threat-language analysis and store linked Analysis record',
  })
  @ApiOkResponse({ description: 'Threat indicators with context checks persisted in Analysis table' })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  analyzeThreat(
    @CurrentUser('id') userId: string,
    @Body() dto: AnalyzeAiThreatDto,
  ): Promise<Record<string, unknown>> {
    return this.orchestrationService.analyzeThreat(userId, dto);
  }

  @Post('profile-similarity')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Run AI NLP + non-facial CV profile similarity and persist Analysis record',
  })
  @ApiOkResponse({ description: 'Similarity breakdown persisted in Analysis table' })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  analyzeProfileSimilarity(
    @CurrentUser('id') userId: string,
    @Body() dto: AnalyzeAiProfileSimilarityDto,
  ): Promise<Record<string, unknown>> {
    return this.orchestrationService.analyzeProfileSimilarity(userId, dto);
  }

  @Post('ocr')
  @Throttle({ default: { limit: 25, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Run read-only OCR/document extraction and persist linked Analysis record',
  })
  @ApiOkResponse({ description: 'Untrusted extracted text and metadata persisted in Analysis table' })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  analyzeOcr(
    @CurrentUser('id') userId: string,
    @Body() dto: AnalyzeAiOcrDto,
  ): Promise<Record<string, unknown>> {
    return this.orchestrationService.analyzeOcr(userId, dto);
  }

  @Post('privacy')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Run Presidio/OCR privacy detection + reviewable redaction and persist summary Analysis record',
  })
  @ApiOkResponse({ description: 'Privacy analysis with reviewable redactions' })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  analyzePrivacy(
    @CurrentUser('id') userId: string,
    @Body() dto: AnalyzeAiPrivacyDto,
  ): Promise<Record<string, unknown>> {
    return this.orchestrationService.analyzePrivacy(userId, dto);
  }

  @Post('incident/:incidentId')
  @Throttle({ default: { limit: 25, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Run Unified Incident Intelligence and link Analysis + TimelineEvent to incident',
  })
  @ApiOkResponse({ description: 'Unified incident intelligence report' })
  @ApiNotFoundResponse({ description: 'Incident not found' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  analyzeIncident(
    @CurrentUser('id') userId: string,
    @Param('incidentId', ParseUUIDPipe) incidentId: string,
  ): Promise<UnifiedIncidentIntelligenceResponseDto> {
    return this.safetyIntelligenceService.analyzeUnifiedIncidentForUser(
      userId,
      incidentId,
    );
  }

  @Get('history')
  @ApiOperation({
    summary: 'List stored AI analysis history linked to incidents, evidence, and profiles',
  })
  @ApiOkResponse({ description: 'Chronological AI analysis history for current user' })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  getHistory(
    @CurrentUser('id') userId: string,
    @Query() query: ListAiHistoryQueryDto,
  ): Promise<AiAnalysisHistoryItem[]> {
    return this.orchestrationService.getAnalysisHistory(userId, query);
  }
}
