import {
  ArgumentsHost,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import { Prisma } from '@prisma/client';
import type { Response } from 'express';
import { MulterError } from 'multer';
import { redactSensitiveUrl } from '../http/security-utils';
import { AppLoggerService } from '../logging/app-logger.service';
import type {
  ApiErrorResponse,
  RequestWithContext,
} from '../types/api-response.type';

const STATUS_CODE_MAP: Record<number, string> = {
  [HttpStatus.BAD_REQUEST]: 'BAD_REQUEST',
  [HttpStatus.UNAUTHORIZED]: 'UNAUTHORIZED',
  [HttpStatus.FORBIDDEN]: 'FORBIDDEN',
  [HttpStatus.NOT_FOUND]: 'NOT_FOUND',
  [HttpStatus.CONFLICT]: 'CONFLICT',
  [HttpStatus.PAYLOAD_TOO_LARGE]: 'PAYLOAD_TOO_LARGE',
  [HttpStatus.UNPROCESSABLE_ENTITY]: 'UNPROCESSABLE_ENTITY',
  [HttpStatus.TOO_MANY_REQUESTS]: 'TOO_MANY_REQUESTS',
  [HttpStatus.SERVICE_UNAVAILABLE]: 'SERVICE_UNAVAILABLE',
};

function sanitizeErrorMessage(msg: string): string {
  if (!msg) return msg;
  // Redact full server filesystem paths, credentials, and bearer/JWT tokens
  return msg
    .replace(/(?:\/[a-zA-Z0-9_\-.]+){2,}/g, (match) => {
      if (
        match.includes('/home') ||
        match.includes('/storage') ||
        match.includes('/etc') ||
        match.includes('/var') ||
        match.includes('/tmp') ||
        match.includes('/usr') ||
        match.includes('/root') ||
        match.includes('/app') ||
        match.includes('/srv') ||
        match.includes('/opt') ||
        match.includes('/Users') ||
        match.includes('/mnt')
      ) {
        return '[REDACTED_PATH]';
      }
      return match;
    })
    .replace(/[a-zA-Z]:\\[a-zA-Z0-9_\\.-]+/g, '[REDACTED_PATH]')
    .replace(
      /(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis(?:s)?):\/\/[^@\s]+@/gi,
      (protoMatch) => `${protoMatch.split('://')[0]}://[REDACTED]@`,
    )
    .replace(/\bBearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+/gi, 'Bearer [REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, '[REDACTED_TOKEN]');
}

@Catch()
export class AllExceptionsFilter implements ExceptionFilter {
  constructor(private readonly logger: AppLoggerService) {}

  catch(exception: unknown, host: ArgumentsHost): void {
    const ctx = host.switchToHttp();
    const response = ctx.getResponse<Response>();
    const request = ctx.getRequest<RequestWithContext>();

    const normalized = this.normalizeException(exception);
    const safePath = redactSensitiveUrl(request.originalUrl);

    if (normalized.statusCode >= HttpStatus.INTERNAL_SERVER_ERROR) {
      this.logger.error(
        `${request.method} ${safePath} -> ${normalized.statusCode}: ${normalized.message}`,
        exception instanceof Error ? exception.stack : undefined,
        'ExceptionFilter',
      );
    } else {
      this.logger.warn(
        `${request.method} ${safePath} -> ${normalized.statusCode} (${normalized.code}): ${normalized.message}`,
        'ExceptionFilter',
      );
    }

    const body: ApiErrorResponse = {
      success: false,
      error: {
        code: normalized.code,
        message: normalized.message,
        ...(normalized.details !== undefined
          ? { details: normalized.details }
          : {}),
      },
      meta: {
        statusCode: normalized.statusCode,
        timestamp: new Date().toISOString(),
        path: safePath,
        ...(request.requestId ? { requestId: request.requestId } : {}),
      },
    };

    response.status(normalized.statusCode).json(body);
  }

  private normalizeException(exception: unknown): {
    statusCode: number;
    code: string;
    message: string;
    details?: unknown;
  } {
    if (exception instanceof HttpException) {
      const statusCode = exception.getStatus();
      const rawResponse = exception.getResponse();

      // Mask all internal server errors (500+) to prevent leaking system internals, paths, or credentials
      if (statusCode >= HttpStatus.INTERNAL_SERVER_ERROR) {
        return {
          statusCode,
          code: 'INTERNAL_SERVER_ERROR',
          message: 'An internal server error occurred',
        };
      }

      if (typeof rawResponse === 'string') {
        return {
          statusCode,
          code: STATUS_CODE_MAP[statusCode] ?? 'HTTP_EXCEPTION',
          message: sanitizeErrorMessage(rawResponse),
        };
      }

      if (typeof rawResponse === 'object' && rawResponse !== null) {
        const payload = rawResponse as Record<string, unknown>;
        const rawMessage = payload.message;
        const message = Array.isArray(rawMessage)
          ? rawMessage.join('; ')
          : typeof rawMessage === 'string'
            ? rawMessage
            : exception.message;

        return {
          statusCode,
          code:
            typeof payload.code === 'string'
              ? payload.code
              : (STATUS_CODE_MAP[statusCode] ?? 'HTTP_EXCEPTION'),
          message: sanitizeErrorMessage(message),
          details: payload.details,
        };
      }
    }

    if (exception instanceof MulterError) {
      if (exception.code === 'LIMIT_FILE_SIZE') {
        return {
          statusCode: HttpStatus.PAYLOAD_TOO_LARGE,
          code: 'FILE_TOO_LARGE',
          message: 'Uploaded file exceeds the maximum allowed size limit.',
        };
      }
      return {
        statusCode: HttpStatus.BAD_REQUEST,
        code: 'FILE_UPLOAD_ERROR',
        message: sanitizeErrorMessage(exception.message),
      };
    }

    if (exception instanceof Prisma.PrismaClientKnownRequestError) {
      return this.mapPrismaError(exception);
    }

    return {
      statusCode: HttpStatus.INTERNAL_SERVER_ERROR,
      code: 'INTERNAL_SERVER_ERROR',
      message: 'An unexpected internal error occurred',
    };
  }

  private mapPrismaError(error: Prisma.PrismaClientKnownRequestError): {
    statusCode: number;
    code: string;
    message: string;
  } {
    switch (error.code) {
      case 'P2002':
        return {
          statusCode: HttpStatus.CONFLICT,
          code: 'UNIQUE_CONSTRAINT_VIOLATION',
          message: 'A record with the provided unique value already exists',
        };
      case 'P2003':
        return {
          statusCode: HttpStatus.BAD_REQUEST,
          code: 'FOREIGN_KEY_CONSTRAINT_VIOLATION',
          message: 'Referenced resource does not exist',
        };
      case 'P2025':
        return {
          statusCode: HttpStatus.NOT_FOUND,
          code: 'RECORD_NOT_FOUND',
          message: 'Requested record was not found',
        };
      default:
        return {
          statusCode: HttpStatus.BAD_REQUEST,
          code: 'DATABASE_ERROR',
          message: 'Database operation failed',
        };
    }
  }
}
