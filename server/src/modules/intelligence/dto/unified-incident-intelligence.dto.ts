export interface UnifiedEvidenceReference {
  refId: string;
  sourceType:
    | 'incident_description'
    | 'abuse_report'
    | 'evidence'
    | 'suspicious_profile';
  title: string;
  excerpt: string;
}

export interface UnifiedRiskIndicator {
  source:
    | 'ABUSE'
    | 'THREAT'
    | 'PII_EXPOSURE'
    | 'PROFILE_SIMILARITY'
    | 'CROSS_REPORT';
  indicatorName: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  ruleTriggered: string;
  summary: string;
  supportingReferences: UnifiedEvidenceReference[];
}

export interface UnifiedRepeatedPatternObservation {
  patternType: string;
  description: string;
  occurrences: number;
  supportingRefIds: string[];
  matchedCues: string[];
}

export interface UnifiedIncidentIntelligenceResponseDto {
  analysisId: string;
  incidentId: string;
  overallRiskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  aggregationMethod: 'transparent-rule-based-aggregation';
  aggregationRulesApplied: string[];
  primaryCategory: string;
  summary: string;
  detectedRiskIndicators: UnifiedRiskIndicator[];
  evidenceReferences: UnifiedEvidenceReference[];
  repeatedPatternObservations: UnifiedRepeatedPatternObservation[];
  piiExposureDetected: boolean;
  piiEntityCounts: Record<string, number>;
  ocrExtractedTexts: string[];
  highestImpersonationSimilarity: number | null;
  recommendedSafetyActions: string[];
  analyzedAt: string;
  modelVersions: Record<string, string>;
  disclaimer: string;
}
