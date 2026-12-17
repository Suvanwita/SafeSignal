import { NextResponse, type NextRequest } from 'next/server';
import { ACCESS_TOKEN_COOKIE } from '@/lib/auth/cookies';

const PROTECTED_PREFIXES = [
  '/dashboard',
  '/incidents',
  '/identity',
  '/abuse',
  '/evidence',
  '/intelligence',
  '/reports',
  '/privacy',
  '/settings',
];

export function proxy(request: NextRequest) {
  const { pathname, search } = request.nextUrl;
  const hasSessionCookie = Boolean(
    request.cookies.get(ACCESS_TOKEN_COOKIE)?.value,
  );

  const isProtected = PROTECTED_PREFIXES.some(
    (prefix) => pathname === prefix || pathname.startsWith(`${prefix}/`),
  );

  if (isProtected && !hasSessionCookie) {
    const loginUrl = new URL('/login', request.url);
    loginUrl.searchParams.set('next', `${pathname}${search}`);
    const redirectResponse = NextResponse.redirect(loginUrl);
    redirectResponse.headers.set('X-Frame-Options', 'DENY');
    redirectResponse.headers.set('X-Content-Type-Options', 'nosniff');
    redirectResponse.headers.set(
      'Cache-Control',
      'private, no-cache, no-store, must-revalidate',
    );
    return redirectResponse;
  }

  const response = NextResponse.next();
  response.headers.set('X-Frame-Options', 'DENY');
  response.headers.set('X-Content-Type-Options', 'nosniff');
  return response;
}

export const config = {
  matcher: [
    '/dashboard/:path*',
    '/incidents/:path*',
    '/identity/:path*',
    '/abuse/:path*',
    '/evidence/:path*',
    '/intelligence/:path*',
    '/reports/:path*',
    '/privacy/:path*',
    '/settings/:path*',
  ],
};
