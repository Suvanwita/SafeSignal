import { NextResponse, type NextRequest } from 'next/server';
import { proxyBackendRequest } from '@/lib/auth/backend-proxy';

export async function GET(request: NextRequest) {
  const qs = request.nextUrl.searchParams.toString();
  const path = qs ? `/intelligence/ai/history?${qs}` : '/intelligence/ai/history';
  const backendRes = await proxyBackendRequest(request, path, {
    method: 'GET',
    fallbackErrorCode: 'AI_HISTORY_FAILED',
    fallbackErrorMessage: 'Unable to load AI analysis history.',
  });
  if (!backendRes.ok) return backendRes;
  const payload = await backendRes.json().catch(() => null);
  return NextResponse.json({
    success: true,
    history: payload?.data || payload || [],
  });
}
