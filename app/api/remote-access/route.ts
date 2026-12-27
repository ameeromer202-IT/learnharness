/**
 * /api/remote-access — manage the remote-access credential (remote-access
 * wave, 2026-12-27). This is the Remote access settings panel's seam.
 *
 *   GET    → 200 {configured, updatedAt}  — never the hash, salt or secret
 *   PUT    → set or replace the password. Body: { password }
 *   POST   → sign every device out (rotate the session secret)
 *   DELETE → turn remote access off and destroy the credential
 *
 * This route is GATED like every other /api path: only the trusted desktop
 * window, or a browser already holding a valid session, may change the
 * password. That is deliberate — it means the first password is set from the
 * desktop app, and a remote browser can rotate or replace it only while
 * already signed in.
 *
 * The password does NOT travel through PUT /api/settings/remoteAccess. That
 * section is non-secret and replace-whole, and a credential that an
 * incomplete section write could clear is a credential waiting to vanish.
 */

import {
	AuthStorageError,
	clearRemoteAccess,
	readWebAccessUpdatedAt,
	remoteAccessConfigured,
	rotateSessionSecret,
	setRemotePassword,
} from "@/src/server";

export const dynamic = "force-dynamic";

const NO_STORE = { "Cache-Control": "no-store" } as const;

/** Storage failures must not disclose file contents, paths or errno. */
const STORAGE_ERROR = "Could not save. The credential file could not be written.";

export async function GET() {
	return Response.json(
		{ configured: remoteAccessConfigured(), updatedAt: readWebAccessUpdatedAt() },
		{ headers: NO_STORE },
	);
}

export async function PUT(request: Request) {
	let body: unknown;
	try {
		body = await request.json();
	} catch {
		return Response.json({ error: "Invalid JSON body" }, { status: 400, headers: NO_STORE });
	}
	const raw = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : null;
	if (typeof raw?.password !== "string") {
		return Response.json({ error: "A password is required." }, { status: 400, headers: NO_STORE });
	}
	try {
		const result = setRemotePassword(raw.password);
		if (!result.ok) return Response.json({ error: result.error }, { status: 400, headers: NO_STORE });
	} catch (error) {
		if (error instanceof AuthStorageError) return Response.json({ error: STORAGE_ERROR }, { status: 500, headers: NO_STORE });
		throw error;
	}
	// Changing the password mints a fresh session secret, so every other
	// browser is signed out — including, deliberately, this one if it was
	// using a session rather than the desktop window.
	return Response.json({ ok: true, configured: true, signedOutEverywhere: true }, { headers: NO_STORE });
}

export async function POST() {
	try {
		if (!rotateSessionSecret()) {
			return Response.json({ error: "Remote access is not set up." }, { status: 404, headers: NO_STORE });
		}
	} catch (error) {
		if (error instanceof AuthStorageError) return Response.json({ error: STORAGE_ERROR }, { status: 500, headers: NO_STORE });
		throw error;
	}
	return Response.json({ ok: true, signedOutEverywhere: true }, { headers: NO_STORE });
}

export async function DELETE() {
	try {
		clearRemoteAccess();
	} catch (error) {
		if (error instanceof AuthStorageError) return Response.json({ error: STORAGE_ERROR }, { status: 500, headers: NO_STORE });
		throw error;
	}
	return Response.json({ ok: true, configured: false }, { headers: NO_STORE });
}
