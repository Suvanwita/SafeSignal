import { registerAs } from '@nestjs/config';

export interface AppConfig {
  nodeEnv: string;
  port: number;
  apiPrefix: string;
  corsOrigins: string[];
  storagePath: string;
  swaggerEnabled: boolean;
  evidenceEncryptionKey: string;
}

export default registerAs(
  'app',
  (): AppConfig => {
    const nodeEnv = process.env.NODE_ENV ?? 'development';
    const isProduction = nodeEnv === 'production';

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
    };
  },
);
