import { NextResponse, type NextRequest } from "next/server";

/**
 * The API rate-limits each client by the address in X-Forwarded-For, and the /api rewrite
 * forwards that header exactly as the browser sent it. Next.js cannot see the socket address
 * here to set it, so unless a reverse proxy in front of this server writes the header
 * (LZ_TRUST_FORWARDED_FOR=1), drop it: the API then counts requests against this server's own
 * address instead of an address the client made up.
 */
const FORWARDING_HEADERS = ["x-forwarded-for", "x-real-ip", "forwarded"];

export function proxy(request: NextRequest) {
  if (process.env.LZ_TRUST_FORWARDED_FOR === "1") return NextResponse.next();
  if (!FORWARDING_HEADERS.some((name) => request.headers.has(name))) return NextResponse.next();
  const headers = new Headers(request.headers);
  for (const name of FORWARDING_HEADERS) headers.delete(name);
  return NextResponse.next({ request: { headers } });
}

// No `matcher`: matchers are case-sensitive but rewrites are not, so "/API/..." would skip a
// "/api/:path*" matcher and still reach the API. Stripping on every request costs nothing.
