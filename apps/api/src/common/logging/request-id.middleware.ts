import { randomUUID } from 'node:crypto';
import { Injectable, NestMiddleware } from '@nestjs/common';
import type { NextFunction, Response } from 'express';
import type { RequestWithContext } from '../types/api-response.type';

export const REQUEST_ID_HEADER = 'x-request-id';
const SAFE_REQUEST_ID_REGEX = /^[a-zA-Z0-9_-]{1,64}$/;

@Injectable()
export class RequestIdMiddleware implements NestMiddleware {
  use(req: RequestWithContext, res: Response, next: NextFunction): void {
    const incomingId = req.header(REQUEST_ID_HEADER)?.trim();
    // Prevent HTTP header injection, response splitting, or log poisoning by enforcing safe characters and length
    const requestId =
      incomingId && SAFE_REQUEST_ID_REGEX.test(incomingId)
        ? incomingId
        : randomUUID();

    req.requestId = requestId;
    res.setHeader(REQUEST_ID_HEADER, requestId);
    next();
  }
}
