import { NextResponse, type NextRequest } from 'next/server';
import { proxyBackendRequest } from '@/lib/auth/backend-proxy';

export async function POST(
  request: NextRequest,
  context: { params: Promise<{ incidentId: string }> },
) {
  const { incidentId } = await context.params;
  const backendRes = await proxyBackendRequest(
    request,
    `/intelligence/ai/incident/${encodeURIComponent(incidentId)}`,
    {
      method: 'POST',
      requireCsrf: true,
      fallbackErrorCode: 'AI_INCIDENT_ANALYSIS_FAILED',
      fallbackErrorMessage: 'Unable to run unified incident intelligence.',
    },
  );
  if (!backendRes.ok) return backendRes;
  const payload = await backendRes.json().catch(() => null);
  return NextResponse.json({ success: true, result: payload?.data || payload });
}
