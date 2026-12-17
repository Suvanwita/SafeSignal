import { NextResponse, type NextRequest } from 'next/server';
import { ACCESS_TOKEN_COOKIE, clearAuthCookies } from '@/lib/auth/cookies';
import { getBackendApiBaseUrl } from '@/lib/auth/server-api';
import { isValidUuid } from '@/lib/utils';

export async function GET(
  request: NextRequest,
  { params }: { params: Promise<{ id: string }> },
) {
  const { id } = await params;
  if (!isValidUuid(id)) {
    return NextResponse.json(
      {
        success: false,
        error: { code: 'VALIDATION_ERROR', message: 'Invalid evidence ID' },
      },
      { status: 400 },
    );
  }

  const tokenParam = request.nextUrl.searchParams.get('token');
  const accessToken = request.cookies.get(ACCESS_TOKEN_COOKIE)?.value;

  if (!accessToken && !tokenParam) {
    return NextResponse.json(
      {
        success: false,
        error: { code: 'UNAUTHORIZED', message: 'Authentication required' },
      },
      { status: 401 },
    );
  }

  try {
    const backendUrl = new URL(
      `${getBackendApiBaseUrl()}/api/v1/evidence/${encodeURIComponent(id)}/download`,
    );
    if (tokenParam) {
      backendUrl.searchParams.set('token', tokenParam);
    }

    const reqHeaders: Record<string, string> = {};
    if (accessToken) {
      reqHeaders['Authorization'] = `Bearer ${accessToken}`;
    }

    const backendResponse = await fetch(backendUrl.toString(), {
      method: 'GET',
      headers: reqHeaders,
      cache: 'no-store',
    });

    if (!backendResponse.ok) {
      const err = await backendResponse.json().catch(() => null);
      const response = NextResponse.json(
        err || {
          success: false,
          error: {
            code: 'DOWNLOAD_FAILED',
            message: 'Failed to download evidence file',
          },
        },
        { status: backendResponse.status },
      );
      if (backendResponse.status === 401 && accessToken && !tokenParam) {
        clearAuthCookies(response, request);
      }
      return response;
    }

    const responseHeaders = new Headers();
    const contentType =
      backendResponse.headers.get('content-type') || 'application/octet-stream';
    const rawDisposition = backendResponse.headers.get('content-disposition');
    const contentDisposition =
      rawDisposition && rawDisposition.toLowerCase().startsWith('attachment;')
        ? rawDisposition
        : 'attachment';
    const contentLength = backendResponse.headers.get('content-length');

    responseHeaders.set('content-type', contentType);
    responseHeaders.set('content-disposition', contentDisposition);
    if (contentLength) responseHeaders.set('content-length', contentLength);
    responseHeaders.set('x-content-type-options', 'nosniff');
    responseHeaders.set(
      'cache-control',
      'private, no-cache, no-store, must-revalidate',
    );
    responseHeaders.set(
      'content-security-policy',
      "default-src 'none'; sandbox",
    );

    return new NextResponse(backendResponse.body, {
      status: 200,
      headers: responseHeaders,
    });
  } catch {
    return NextResponse.json(
      {
        success: false,
        error: {
          code: 'DOWNLOAD_FAILED',
          message: 'Unable to stream evidence file from vault',
        },
      },
      { status: 500 },
    );
  }
}
