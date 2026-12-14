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
  if (typeof jwtSecret !== 'string' || jwtSecret.trim().length < 16) {
    throw new Error(
      'JWT_SECRET environment variable is required and must be at least 16 characters',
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

  const corsOrigin = validated.CORS_ORIGIN;
  if (typeof corsOrigin === 'string' && corsOrigin.trim() === '*') {
    throw new Error(
      'Insecure CORS configuration: CORS_ORIGIN cannot be wildcard "*" when credentials are true.',
    );
  }

  return validated;
}
