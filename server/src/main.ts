import { ConfigService } from '@nestjs/config';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import {
  AppLoggerService,
  SWAGGER_DOCS_PATH,
  createGlobalValidationPipe,
  setupSwagger,
} from './common';
import type { AppConfig } from './config';

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create(AppModule, {
    bufferLogs: true,
  });

  const logger = app.get(AppLoggerService);
  app.useLogger(logger);

  const configService = app.get(ConfigService);
  const appCfg = configService.getOrThrow<AppConfig>('app');

  app.setGlobalPrefix(appCfg.apiPrefix);

  const httpAdapter = app.getHttpAdapter();
  const expressApp = httpAdapter.getInstance() as {
    disable?: (setting: string) => void;
  };
  expressApp.disable?.('x-powered-by');

  // Security HTTP Headers
  app.use(
    (
      req: { originalUrl?: string },
      res: { setHeader: (key: string, value: string) => void },
      next: () => void,
    ) => {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Frame-Options', 'DENY');
      res.setHeader('X-XSS-Protection', '0');
      res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
      res.setHeader(
        'Permissions-Policy',
        'camera=(), microphone=(), geolocation=()',
      );
      res.setHeader('Cross-Origin-Resource-Policy', 'same-site');
      res.setHeader('X-Permitted-Cross-Domain-Policies', 'none');

      if (appCfg.nodeEnv === 'production') {
        res.setHeader(
          'Strict-Transport-Security',
          'max-age=31536000; includeSubDomains',
        );
      }

      if (!req.originalUrl?.startsWith(`/${SWAGGER_DOCS_PATH}`)) {
        res.setHeader(
          'Content-Security-Policy',
          "default-src 'none'; frame-ancestors 'none'",
        );
      }

      next();
    },
  );

  // Strict CORS configuration (normalize trailing slash, reject disallowed origins cleanly)
  app.enableCors({
    origin: (requestOrigin, callback) => {
      // Non-browser or server-to-server requests have no origin header
      if (!requestOrigin) {
        return callback(null, true);
      }
      const normalizedOrigin = requestOrigin.trim().replace(/\/+$/, '');
      if (
        normalizedOrigin !== '*' &&
        normalizedOrigin.toLowerCase() !== 'null' &&
        appCfg.corsOrigins.includes(normalizedOrigin)
      ) {
        return callback(null, true);
      }
      return callback(null, false);
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'Origin',
      'X-Requested-With',
      'Content-Type',
      'Accept',
      'Authorization',
      'x-request-id',
    ],
    exposedHeaders: ['x-request-id', 'Content-Disposition'],
    maxAge: 3600,
  });
  app.useGlobalPipes(createGlobalValidationPipe());

  if (appCfg.swaggerEnabled) {
    setupSwagger(app);
  }

  app.enableShutdownHooks();

  await app.listen(appCfg.port);

  logger.log(
    `SafeSignal API listening on http://localhost:${appCfg.port}/${appCfg.apiPrefix}`,
    'Bootstrap',
  );
  if (appCfg.swaggerEnabled) {
    logger.log(
      `Swagger documentation available at http://localhost:${appCfg.port}/${SWAGGER_DOCS_PATH}`,
      'Bootstrap',
    );
  }
}

void bootstrap();
