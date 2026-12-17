const SENSITIVE_QUERY_KEYS = new Set([
  'token',
  'access_token',
  'refresh_token',
  'jwt',
  'secret',
  'password',
  'apikey',
  'api_key',
  'authorization',
]);

/**
 * Redacts sensitive query parameters (such as download tokens) from URLs
 * before writing logs or returning request metadata.
 */
export function redactSensitiveUrl(rawUrl: string): string {
  if (!rawUrl || !rawUrl.includes('?')) {
    return rawUrl;
  }

  const queryIndex = rawUrl.indexOf('?');
  const basePath = rawUrl.slice(0, queryIndex);
  const queryString = rawUrl.slice(queryIndex + 1);

  if (!queryString) {
    return rawUrl;
  }

  const params = new URLSearchParams(queryString);
  let mutated = false;

  for (const key of Array.from(params.keys())) {
    if (SENSITIVE_QUERY_KEYS.has(key.toLowerCase())) {
      params.set(key, '[REDACTED]');
      mutated = true;
    }
  }

  if (!mutated) {
    return rawUrl;
  }

  return `${basePath}?${params.toString()}`;
}

/**
 * Formats a safe Content-Disposition attachment header preventing header injection
 * and unsafe filename characters in both legacy and RFC 5987 parameters.
 */
export function formatContentDispositionAttachment(rawFilename: string): string {
  const safeBase = (rawFilename || 'download')
    .replace(/[\r\n\0"\\;]/g, '_')
    .replace(/[/]/g, '_')
    .trim();

  const effectiveName = safeBase.length > 0 ? safeBase.slice(0, 255) : 'download';
  const asciiFallback =
    effectiveName.replace(/[^\x20-\x7E]/g, '_') || 'download';
  const encodedUtf8 = encodeURIComponent(effectiveName).replace(
    /['()*]/g,
    (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`,
  );

  return `attachment; filename="${asciiFallback}"; filename*=UTF-8''${encodedUtf8}`;
}
