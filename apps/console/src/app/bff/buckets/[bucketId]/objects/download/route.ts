import { type NextRequest, NextResponse } from 'next/server';
import { apiRaw } from '../../../../../../lib/api';
import { readSession } from '../../../../../../lib/session';

/** Headers copied from the control plane's answer. Nothing else crosses. */
const FORWARDED = ['content-type', 'content-length', 'content-disposition', 'etag'];

/**
 * Object download, streamed straight through from the control plane.
 *
 * `Content-Disposition: attachment` is set upstream and forwarded verbatim: an HTML
 * object served inline from this origin would be a tenant's script running with the
 * viewer's console session.
 */
export async function GET(request: NextRequest, { params }: { params: Promise<{ bucketId: string }> }) {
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
    `/buckets/${bucketId}/objects/download?key=${encodeURIComponent(key)}`,
    { method: 'GET' },
    session,
  );

  if (!upstream.ok || !upstream.body) {
    return NextResponse.json(
      { message: upstream.status === 404 ? 'No such object.' : `The download failed (${upstream.status}).` },
      { status: upstream.status === 404 ? 404 : 502 },
    );
  }

  const headers = new Headers();
  for (const name of FORWARDED) {
    const value = upstream.headers.get(name);
    if (value) headers.set(name, value);
  }

  return new NextResponse(upstream.body, { status: 200, headers });
}
