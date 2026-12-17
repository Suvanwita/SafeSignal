import { NextResponse, type NextRequest } from 'next/server';
import { proxyBackendRequest } from '@/lib/auth/backend-proxy';

export async function POST(request: NextRequest) {
  const backendRes = await proxyBackendRequest(request, '/intelligence/ai/ocr', {
    method: 'POST',
    requireCsrf: true,
    includeBody: true,
    fallbackErrorCode: 'AI_OCR_FAILED',
    fallbackErrorMessage: 'Unable to run AI OCR extraction.',
  });
  if (!backendRes.ok) return backendRes;
  const payload = await backendRes.json().catch(() => null);
  return NextResponse.json({ success: true, result: payload?.data || payload });
}
