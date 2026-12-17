import type { NextRequest } from 'next/server';
import { proxyBackendRequest } from '@/lib/auth/backend-proxy';

export async function GET(request: NextRequest) {
  const qs = request.nextUrl.search;
  return proxyBackendRequest(request, `/evidence${qs}`, {
    method: 'GET',
    fallbackErrorCode: 'EVIDENCE_REQUEST_FAILED',
    fallbackErrorMessage: 'Unable to load evidence records.',
  });
}
