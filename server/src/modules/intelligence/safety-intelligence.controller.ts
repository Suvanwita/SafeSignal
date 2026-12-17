import {
  Body,
  Controller,
  Delete,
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
  ApiCreatedResponse,
  ApiForbiddenResponse,
  ApiNotFoundResponse,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
  ApiUnauthorizedResponse,
} from '@nestjs/swagger';
import { Throttle } from '@nestjs/throttler';
import { CurrentUser } from '../../common';
import {
  AnalyzeSafetyOptionsDto,
  AnalyzeSafetyTextDto,
} from './dto/analyze-safety-text.dto';
import { ListSafetyAnalysesQueryDto } from './dto/list-safety-analyses.dto';
import { SafetyAnalysisResponseDto } from './dto/safety-analysis-response.dto';
import type { UnifiedIncidentIntelligenceResponseDto } from './dto/unified-incident-intelligence.dto';
import { SafetyIntelligenceService } from './safety-intelligence.service';

@ApiTags('Safety Intelligence')
@ApiBearerAuth('bearer')
@Controller('intelligence/safety')
export class SafetyIntelligenceController {
  constructor(
    private readonly safetyIntelligenceService: SafetyIntelligenceService,
  ) {}

  @Post('analyze-text')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'Run rule-based safety intelligence analysis on text, messages, or threat reports',
  })
  @ApiOkResponse({ type: SafetyAnalysisResponseDto })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  analyzeText(
    @CurrentUser('id') userId: string,
    @Body() dto: AnalyzeSafetyTextDto,
  ): Promise<SafetyAnalysisResponseDto> {
    return this.safetyIntelligenceService.analyzeTextForUser(userId, dto);
  }

  @Post('analyze-report/:abuseReportId')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'Analyze abuse report descriptions and cross-check repeated patterns within the incident',
  })
  @ApiOkResponse({ type: SafetyAnalysisResponseDto })
  @ApiNotFoundResponse({ description: 'Abuse report not found' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  analyzeReport(
    @CurrentUser('id') userId: string,
    @Param('abuseReportId', ParseUUIDPipe) abuseReportId: string,
    @Body() dto?: AnalyzeSafetyOptionsDto,
  ): Promise<SafetyAnalysisResponseDto> {
    return this.safetyIntelligenceService.analyzeAbuseReportForUser(
      userId,
      abuseReportId,
      dto,
    );
  }

  @Post('analyze-incident/:incidentId')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'Aggregate and analyze all reports, evidence, and profile content in an incident case',
  })
  @ApiOkResponse({ type: SafetyAnalysisResponseDto })
  @ApiNotFoundResponse({ description: 'Incident not found' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  analyzeIncident(
    @CurrentUser('id') userId: string,
    @Param('incidentId', ParseUUIDPipe) incidentId: string,
    @Body() dto?: AnalyzeSafetyOptionsDto,
  ): Promise<SafetyAnalysisResponseDto> {
    return this.safetyIntelligenceService.analyzeIncidentForUser(
      userId,
      incidentId,
      dto,
    );
  }

  @Post('unified-incident/:incidentId')
  @Throttle({ default: { limit: 25, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'Run Unified Incident Intelligence across abuse reports, extracted evidence, threats, profile similarity, PII, and repeated patterns',
    description:
      'Combines outputs via local AI Engine /analyze/incident (with transparent rule-based fallback), persists a linked Analysis record and TimelineEvent on the incident, and never assigns guilt or legal conclusions.',
  })
  @ApiOkResponse({
    description:
      'Unified incident intelligence report with evidence references, repeated patterns, model versions, and timestamps',
  })
  @ApiNotFoundResponse({ description: 'Incident not found' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  analyzeUnifiedIncident(
    @CurrentUser('id') userId: string,
    @Param('incidentId', ParseUUIDPipe) incidentId: string,
  ): Promise<UnifiedIncidentIntelligenceResponseDto> {
    return this.safetyIntelligenceService.analyzeUnifiedIncidentForUser(
      userId,
      incidentId,
    );
  }

  @Post('analyze-evidence/:evidenceId')
  @Throttle({ default: { limit: 30, ttl: 60_000 } })
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary:
      'Analyze evidence content, descriptions, and extracted text for safety indicators',
  })
  @ApiOkResponse({ type: SafetyAnalysisResponseDto })
  @ApiNotFoundResponse({ description: 'Evidence not found' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  analyzeEvidence(
    @CurrentUser('id') userId: string,
    @Param('evidenceId', ParseUUIDPipe) evidenceId: string,
    @Body() dto?: AnalyzeSafetyOptionsDto,
  ): Promise<SafetyAnalysisResponseDto> {
    return this.safetyIntelligenceService.analyzeEvidenceForUser(
      userId,
      evidenceId,
      dto,
    );
  }

  @Get('analyses')
  @ApiOperation({
    summary:
      'List stored safety intelligence analyses for the user (filter by incident, evidence, risk level)',
  })
  @ApiOkResponse({ type: [SafetyAnalysisResponseDto] })
  @ApiUnauthorizedResponse({ description: 'Authentication required' })
  getAnalyses(
    @CurrentUser('id') userId: string,
    @Query() query: ListSafetyAnalysesQueryDto,
  ): Promise<SafetyAnalysisResponseDto[]> {
    return this.safetyIntelligenceService.getAnalysesForUser(userId, query);
  }

  @Get('analyses/:id')
  @ApiOperation({
    summary: 'Get details of a stored safety intelligence analysis',
  })
  @ApiOkResponse({ type: SafetyAnalysisResponseDto })
  @ApiNotFoundResponse({ description: 'Analysis not found' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  getAnalysis(
    @CurrentUser('id') userId: string,
    @Param('id', ParseUUIDPipe) id: string,
  ): Promise<SafetyAnalysisResponseDto> {
    return this.safetyIntelligenceService.getAnalysisByIdForUser(userId, id);
  }

  @Delete('analyses/:id')
  @ApiOperation({
    summary: 'Delete a stored safety intelligence analysis record',
  })
  @ApiOkResponse({ schema: { example: { deleted: true, id: 'uuid' } } })
  @ApiNotFoundResponse({ description: 'Analysis not found' })
  @ApiForbiddenResponse({ description: 'Ownership check failed' })
  deleteAnalysis(
    @CurrentUser('id') userId: string,
    @Param('id', ParseUUIDPipe) id: string,
  ): Promise<{ deleted: true; id: string }> {
    return this.safetyIntelligenceService.deleteAnalysisForUser(userId, id);
  }
}
