import { NextResponse, type NextRequest } from 'next/server';
import { proxyBackendRequest } from '@/lib/auth/backend-proxy';

export async function POST(request: NextRequest) {
  const backendRes = await proxyBackendRequest(request, '/intelligence/ai/abuse', {
    method: 'POST',
    requireCsrf: true,
    includeBody: true,
    fallbackErrorCode: 'AI_ABUSE_FAILED',
    fallbackErrorMessage: 'Unable to run AI abuse analysis.',
  });
  if (!backendRes.ok) return backendRes;
  const payload = await backendRes.json().catch(() => null);
  return NextResponse.json({ success: true, result: payload?.data || payload });
}
