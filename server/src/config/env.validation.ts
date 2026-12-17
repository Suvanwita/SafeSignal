import { parseDurationToSeconds } from './auth.config';

export function validateEnv(
  config: Record<string, unknown>,
): Record<string, unknown> {
  const validated = { ...config };

  const rawPort = validated.API_PORT;
  if (rawPort !== undefined && rawPort !== '') {
    const port = Number(rawPort);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error(`Invalid API_PORT value: "${String(rawPort)}"`);
    }
  }

  const databaseUrl = validated.DATABASE_URL;
  if (typeof databaseUrl !== 'string' || databaseUrl.trim().length === 0) {
    throw new Error('DATABASE_URL environment variable is required');
  }

  const jwtSecret = validated.JWT_SECRET;
  if (typeof jwtSecret !== 'string' || jwtSecret.trim().length < 32) {
    throw new Error(
      'JWT_SECRET environment variable is required and must be at least 32 characters',
    );
  }

  const jwtExpiresIn = validated.JWT_EXPIRES_IN;
  if (typeof jwtExpiresIn === 'string' && jwtExpiresIn.trim().length > 0) {
    parseDurationToSeconds(jwtExpiresIn);
  }

  const rawEncKey = (validated.EVIDENCE_ENCRYPTION_KEY ??
    validated.ENCRYPTION_KEY) as string | undefined;
  if (
    !rawEncKey ||
    typeof rawEncKey !== 'string' ||
    rawEncKey.trim().length === 0
  ) {
    throw new Error(
      'EVIDENCE_ENCRYPTION_KEY environment variable is required and must not be empty. Encryption keys must never be hardcoded.',
    );
  }

  const trimmedEncKey = rawEncKey.trim();
  const isHex =
    trimmedEncKey.length === 64 && /^[0-9a-fA-F]{64}$/.test(trimmedEncKey);
  const isBase64 =
    trimmedEncKey.length === 44 &&
    /^[A-Za-z0-9+/]{43}=$/.test(trimmedEncKey);

  if (!isHex && !isBase64) {
    throw new Error(
      `EVIDENCE_ENCRYPTION_KEY must be exactly 32 bytes (256 bits). Provide a 64-character hex string or 44-character base64 string.`,
    );
  }

  const keyBytes = isHex
    ? Buffer.from(trimmedEncKey, 'hex')
    : Buffer.from(trimmedEncKey, 'base64');
  if (keyBytes.every((byte) => byte === keyBytes[0])) {
    throw new Error(
      'EVIDENCE_ENCRYPTION_KEY must have sufficient entropy and cannot consist of a repeated byte.',
    );
  }

  const corsOrigin = validated.CORS_ORIGIN;
  if (typeof corsOrigin === 'string' && corsOrigin.trim().length > 0) {
    const origins = corsOrigin
      .split(',')
      .map((origin) => origin.trim())
      .filter(Boolean);

    for (const origin of origins) {
      if (origin === '*' || origin.toLowerCase() === 'null') {
        throw new Error(
          'Insecure CORS configuration: CORS_ORIGIN cannot include wildcard "*" or "null" when credentials are true.',
        );
      }

      let parsedOrigin: URL;
      try {
        parsedOrigin = new URL(origin);
      } catch {
        throw new Error(`Invalid CORS_ORIGIN entry: "${origin}"`);
      }

      if (
        parsedOrigin.protocol !== 'http:' &&
        parsedOrigin.protocol !== 'https:'
      ) {
        throw new Error(
          `Insecure CORS_ORIGIN protocol for "${origin}": only http and https are allowed.`,
        );
      }
    }
  }

  const aiEngineUrl = validated.AI_ENGINE_URL;
  if (typeof aiEngineUrl === 'string' && aiEngineUrl.trim().length > 0) {
    let parsedAiUrl: URL;
    try {
      parsedAiUrl = new URL(aiEngineUrl.trim());
    } catch {
      throw new Error(`Invalid AI_ENGINE_URL value: "${aiEngineUrl}"`);
    }
    if (parsedAiUrl.protocol !== 'http:' && parsedAiUrl.protocol !== 'https:') {
      throw new Error('AI_ENGINE_URL must use http:// or https://');
    }
    if (
      validated.NODE_ENV === 'production' &&
      (typeof validated.AI_ENGINE_INTERNAL_SECRET !== 'string' ||
        validated.AI_ENGINE_INTERNAL_SECRET.trim().length < 24)
    ) {
      throw new Error(
        'AI_ENGINE_INTERNAL_SECRET must be at least 24 characters in production when AI_ENGINE_URL is configured.',
      );
    }
  }

  return validated;
}
