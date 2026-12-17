import { BadRequestException, HttpStatus } from '@nestjs/common';
import type { ArgumentsHost } from '@nestjs/common';
import { MulterError } from 'multer';
import type { AppLoggerService } from '../logging/app-logger.service';
import { AllExceptionsFilter } from './all-exceptions.filter';

describe('AllExceptionsFilter Security', () => {
  let filter: AllExceptionsFilter;
  let logger: jest.Mocked<Pick<AppLoggerService, 'error' | 'warn'>>;

  beforeEach(() => {
    logger = {
      error: jest.fn(),
      warn: jest.fn(),
    };
    filter = new AllExceptionsFilter(logger as unknown as AppLoggerService);
  });

  function createHost(originalUrl: string) {
    const json = jest.fn();
    const status = jest.fn().mockReturnValue({ json });
    const host = {
      switchToHttp: () => ({
        getResponse: () => ({ status }),
        getRequest: () => ({
          method: 'GET',
          originalUrl,
          requestId: 'req-123',
        }),
      }),
    } as unknown as ArgumentsHost;
    return { host, status, json };
  }

  it('maps MulterError LIMIT_FILE_SIZE to 413 Payload Too Large instead of 500', () => {
    const { host, status, json } = createHost('/api/v1/evidence/upload');
    filter.catch(new MulterError('LIMIT_FILE_SIZE'), host);

    expect(status).toHaveBeenCalledWith(HttpStatus.PAYLOAD_TOO_LARGE);
    expect(json).toHaveBeenCalledWith(
      expect.objectContaining({
        success: false,
        error: expect.objectContaining({
          code: 'FILE_TOO_LARGE',
        }),
      }),
    );
  });

  it('redacts sensitive query parameters like token from meta.path and logs', () => {
    const { host, json } = createHost(
      '/api/v1/evidence/123/download?token=secret-download-token-value',
    );
    filter.catch(new BadRequestException('Invalid token'), host);

    const payload = json.mock.calls[0][0] as {
      meta: { path: string };
    };
    expect(payload.meta.path).not.toContain('secret-download-token-value');
    expect(payload.meta.path).toContain('token=%5BREDACTED%5D');
    expect(logger.warn).toHaveBeenCalledWith(
      expect.not.stringContaining('secret-download-token-value'),
      'ExceptionFilter',
    );
  });

  it('sanitizes server filesystem paths, database URLs, and Bearer tokens in 4xx errors', () => {
    const { host, json } = createHost('/api/v1/evidence/upload');
    filter.catch(
      new BadRequestException(
        'Failed reading /app/storage/secret.png with postgresql://user:pass@localhost:5432/db and Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig',
      ),
      host,
    );

    const payload = json.mock.calls[0][0] as {
      error: { message: string };
    };
    expect(payload.error.message).not.toContain('/app/storage/secret.png');
    expect(payload.error.message).not.toContain('user:pass@');
    expect(payload.error.message).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(payload.error.message).toContain('[REDACTED_PATH]');
    expect(payload.error.message).toContain('postgresql://[REDACTED]@');
    expect(payload.error.message).toContain('Bearer [REDACTED]');
  });

  it('masks internal details on unhandled 500 errors', () => {
    const { host, status, json } = createHost('/api/v1/incidents');
    filter.catch(new Error('ECONNREFUSED postgresql://admin:pw@db:5432'), host);

    expect(status).toHaveBeenCalledWith(HttpStatus.INTERNAL_SERVER_ERROR);
    const payload = json.mock.calls[0][0] as {
      error: { code: string; message: string };
    };
    expect(payload.error.code).toBe('INTERNAL_SERVER_ERROR');
    expect(payload.error.message).toBe('An unexpected internal error occurred');
  });
});
