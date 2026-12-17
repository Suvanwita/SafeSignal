import { Module } from '@nestjs/common';
import { EvidenceModule } from '../evidence/evidence.module';
import { PrivacyModule } from '../privacy/privacy.module';
import { AiEngineClient } from './ai-engine.client';
import { AiIntelligenceController } from './ai-intelligence.controller';
import { AiOrchestrationService } from './ai-orchestration.service';
import { AiProfileSimilarityClient } from './ai-similarity.client';
import { IntelligenceController } from './intelligence.controller';
import { IntelligenceService } from './intelligence.service';
import { SafetyIntelligenceController } from './safety-intelligence.controller';
import { SafetyIntelligenceService } from './safety-intelligence.service';

@Module({
  imports: [EvidenceModule, PrivacyModule],
  controllers: [
    IntelligenceController,
    SafetyIntelligenceController,
    AiIntelligenceController,
  ],
  providers: [
    AiEngineClient,
    AiProfileSimilarityClient,
    AiOrchestrationService,
    IntelligenceService,
    SafetyIntelligenceService,
  ],
  exports: [
    AiEngineClient,
    AiOrchestrationService,
    IntelligenceService,
    SafetyIntelligenceService,
  ],
})
export class IntelligenceModule {}
