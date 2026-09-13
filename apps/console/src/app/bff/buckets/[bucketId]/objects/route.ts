import { type NextRequest, NextResponse } from 'next/server';
import { apiRaw } from '../../../../../lib/api';
import { readSession } from '../../../../../lib/session';

/**
 * Object upload.
 *
 * The browser cannot call the control plane directly — the session token is in an
 * httpOnly cookie and never leaves this server — and a server action cannot carry a
 * file of arbitrary size. So this route handler sits in between and does nothing but
 * forward: the browser's request body streams through to the control plane, which
 * switches to a multipart upload once it grows past a part. No file is ever buffered on
 * this hop.
 */
export async function PUT(request: NextRequest, { params }: { params: Promise<{ bucketId: string }> }) {
  const session = await readSession();
  if (!session) {
    return NextResponse.json({ message: 'Your session has expired. Sign in again.' }, { status: 401 });
  }

  const key = request.nextUrl.searchParams.get('key');
  if (!key) {
    return NextResponse.json({ message: 'No object key was given.' }, { status: 400 });
  }

  const { bucketId } = await params;
  const upstream = await apiRaw(
    `/buckets/${bucketId}/objects?key=${encodeURIComponent(key)}`,
    {
      method: 'PUT',
      body: request.body,
      contentType: request.headers.get('content-type') ?? 'application/octet-stream',
    },
    session,
  );

  if (!upstream.ok) {
    // The control plane's message is written for a person; anything else is not shown.
    const detail = await upstream.text();
    return new NextResponse(detail || JSON.stringify({ message: `Upload failed (${upstream.status}).` }), {
      status: upstream.status,
      headers: { 'Content-Type': 'application/json' },
    });
  }

  return new NextResponse(null, { status: 204 });
}
