import { registerAs } from '@nestjs/config';

export interface AppConfig {
  nodeEnv: string;
  port: number;
  apiPrefix: string;
  corsOrigins: string[];
  storagePath: string;
  swaggerEnabled: boolean;
  evidenceEncryptionKey: string;
  aiEngineUrl: string;
  aiEngineInternalSecret: string;
  aiEngineTimeoutMs: number;
}

export default registerAs(
  'app',
  (): AppConfig => {
    const nodeEnv = process.env.NODE_ENV ?? 'development';
    const isProduction = nodeEnv === 'production';
    const rawAiEngineUrl = (process.env.AI_ENGINE_URL ?? '').trim().replace(/\/+$/, '');
    const defaultAiEngineUrl =
      rawAiEngineUrl.length > 0
        ? rawAiEngineUrl
        : nodeEnv === 'test'
          ? ''
          : 'http://127.0.0.1:8000';
    const parsedTimeout = Number(process.env.AI_ENGINE_TIMEOUT_MS ?? 5000);

    return {
      nodeEnv,
      port: Number(process.env.API_PORT ?? 3001),
      apiPrefix: 'api/v1',
      corsOrigins: (process.env.CORS_ORIGIN ?? (isProduction ? '' : 'http://localhost:3000'))
        .split(',')
        .map((origin) => origin.trim().replace(/\/+$/, ''))
        .filter((origin) => origin.length > 0 && origin !== '*' && origin.toLowerCase() !== 'null'),
      storagePath: process.env.STORAGE_PATH ?? './storage',
      swaggerEnabled: isProduction
        ? process.env.SWAGGER_ENABLED === 'true'
        : (process.env.SWAGGER_ENABLED ?? 'true') !== 'false',
      evidenceEncryptionKey: process.env.EVIDENCE_ENCRYPTION_KEY ?? '',
      aiEngineUrl: defaultAiEngineUrl,
      aiEngineInternalSecret: (process.env.AI_ENGINE_INTERNAL_SECRET ?? '').trim(),
      aiEngineTimeoutMs:
        Number.isFinite(parsedTimeout) && parsedTimeout >= 500 && parsedTimeout <= 60_000
          ? parsedTimeout
          : 5000,
    };
  },
);
