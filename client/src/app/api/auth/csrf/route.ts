import { NextResponse, type NextRequest } from 'next/server';
import { CSRF_TOKEN_COOKIE, setCsrfCookie } from '@/lib/auth/cookies';
import { generateCsrfToken, isValidCsrfTokenFormat } from '@/lib/auth/csrf';

export function GET(request: NextRequest) {
  const existingToken = request.cookies.get(CSRF_TOKEN_COOKIE)?.value;
  const validExisting = isValidCsrfTokenFormat(existingToken)
    ? existingToken
    : null;
  const csrfToken = validExisting ?? generateCsrfToken();

  const response = NextResponse.json(
    { csrfToken },
    {
      status: 200,
      headers: {
        'Cache-Control': 'private, no-cache, no-store, must-revalidate',
      },
    },
  );
  if (!validExisting) {
    setCsrfCookie(response, request, csrfToken);
  }
  return response;
}
