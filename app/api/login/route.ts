/**
 * POST /api/login — exchange the remote-access password for a session cookie
 * (remote-access wave, 2026-12-27).
 *
 *   Body: { password: string, next?: string }
 *   → 200 {ok:true, next} + Set-Cookie on success
 *   → 401 {error} on a wrong password
 *   → 404 {error} when remote access is not configured at all — there is
 *     nothing to sign in to, and saying so is not a disclosure: the page the
 *     user just loaded told them the same.
 *   → 429 {error} while the failed-attempt backoff is in force
 *
 * GET → 200 {configured} so the sign-in page can explain itself without
 * guessing. It reveals only whether a password exists, never anything about
 * it, and it is reachable unauthenticated by design (proxy.ts PUBLIC_PATHS).
 *
 * This route is exempt from the gate, so it is the one place that must do its
 * own rate limiting and its own constant-time comparison. Both live in
 * src/server/web-access.ts.
 */

import {
	mintSession,
	recordSignInFailure,
	recordSignInSuccess,
	remoteAccessConfigured,
	sessionCookieHeader,
	signInDelayMs,
	verifyRemotePassword,
} from "@/src/server";

export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" } as const;

export async function GET() {
	return Response.json({ configured: remoteAccessConfigured() }, { headers: NO_STORE });
}

/** Only a path on this origin is ever echoed back as a post-sign-in target.
 *  An absolute URL, a protocol-relative `//evil.example` or anything with a
 *  backslash is discarded — this value becomes a client-side navigation. */
function safeNext(value: unknown): string {
	if (typeof value !== "string" || !value.startsWith("/") || value.startsWith("//") || value.includes("\\")) return "/";
	return value;
}

export async function POST(request: Request) {
	if (!remoteAccessConfigured()) {
		return Response.json({ error: "Remote access is not set up on this LearnHarness." }, { status: 404, headers: NO_STORE });
	}

	const delay = signInDelayMs();
	if (delay > 0) {
		return Response.json(
			{ error: "Too many attempts. Wait a moment and try again." },
			{ status: 429, headers: { ...NO_STORE, "Retry-After": String(Math.ceil(delay / 1000)) } },
		);
	}

	let body: unknown;
	try {
		body = await request.json();
	} catch {
		return Response.json({ error: "Invalid JSON body" }, { status: 400, headers: NO_STORE });
	}
	const raw = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : null;
	const password = raw?.password;
	if (typeof password !== "string") {
		return Response.json({ error: "A password is required." }, { status: 400, headers: NO_STORE });
	}

	if (!verifyRemotePassword(password)) {
		recordSignInFailure();
		// One message for every failure. Nothing distinguishes a wrong password
		// from a password that is the wrong length.
		return Response.json({ error: "That password is not right." }, { status: 401, headers: NO_STORE });
	}

	const token = mintSession();
	if (!token) {
		// The credential vanished between the check and the mint — a password
		// cleared in another window mid-sign-in. Fail closed.
		return Response.json({ error: "Remote access is not set up on this LearnHarness." }, { status: 404, headers: NO_STORE });
	}
	recordSignInSuccess();
	return Response.json(
		{ ok: true, next: safeNext(raw?.next) },
		{ headers: { ...NO_STORE, "Set-Cookie": sessionCookieHeader(token) } },
	);
}
