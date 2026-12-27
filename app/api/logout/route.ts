/**
 * POST /api/logout — drop this browser's remote session (remote-access wave,
 * 2026-12-27). Clearing the cookie ends it here only; it does not invalidate
 * the token itself, so a copy stolen from this browser would still verify
 * until it expires. "Sign out everywhere" is secret rotation, in the Remote
 * access settings panel.
 *
 * Exempt from the gate (proxy.ts PUBLIC_PATHS) so that signing out always
 * works, including from a session the server no longer accepts. It is a POST,
 * and the cookie is SameSite=Lax, so another site cannot trigger it.
 */

import { clearedSessionCookieHeader } from "@/src/server";

export const dynamic = "force-dynamic";

export async function POST() {
	return Response.json({ ok: true }, { headers: { "Cache-Control": "no-store", "Set-Cookie": clearedSessionCookieHeader() } });
}
