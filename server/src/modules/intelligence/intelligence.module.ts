import { Module } from '@nestjs/common';
import { EvidenceModule } from '../evidence/evidence.module';
import { AiProfileSimilarityClient } from './ai-similarity.client';
import { IntelligenceController } from './intelligence.controller';
import { IntelligenceService } from './intelligence.service';
import { SafetyIntelligenceController } from './safety-intelligence.controller';
import { SafetyIntelligenceService } from './safety-intelligence.service';

@Module({
  imports: [EvidenceModule],
  controllers: [IntelligenceController, SafetyIntelligenceController],
  providers: [
    AiProfileSimilarityClient,
    IntelligenceService,
    SafetyIntelligenceService,
  ],
  exports: [IntelligenceService, SafetyIntelligenceService],
})
export class IntelligenceModule {}
