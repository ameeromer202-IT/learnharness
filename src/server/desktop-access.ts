import { timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { remoteAccessConfigured, remoteSessionAuthorized } from "./web-access.ts";

/** Browser-only mode: `next dev` / `next start` without the desktop shell's
 * per-launch secret. */
export function browserOnlyMode(env: Record<string, string | undefined> = process.env): boolean {
	return env.LH_DESKTOP_SERVER !== "1" && !env.LH_DESKTOP_API_SECRET;
}

/** Per-launch desktop HTTP capability. This is not an OS-user malware
 * boundary and is not an OAuth credential. Browser-only mode is checked by
 * browserAPIRefusal instead. */
export function desktopAPIAuthorized(
	headers: Headers,
	env: Record<string, string | undefined> = process.env,
): boolean {
	const expected = env.LH_DESKTOP_API_SECRET;
	if (browserOnlyMode(env)) return true;
	if (!expected || expected.length < 64) return false;
	const supplied = headers.get("x-learnharness-desktop");
	if (!supplied) return false;
	const actual = Buffer.from(supplied);
	const wanted = Buffer.from(expected);
	return actual.length === wanted.length && timingSafeEqual(actual, wanted);
}

/** Same-origin browser controls, not user authentication. Web/dev deliberately
 * retains the existing shared-server/API-key trust model. Never trust forwarded
 * origins or add CORS grants here. A public deployment needs its own access
 * gate — that gate now exists in web-access.ts, and `apiRequestRefusal` below
 * applies it; these origin checks remain a separate, narrower job. */
export function subscriptionRequestOrigin(request: Request): string | undefined {
	try {
		const url = new URL(request.url);
		const host = request.headers.get("host") ?? url.host;
		const addressed = new URL(`${url.protocol}//${host}`);
		if (!["http:", "https:"].includes(addressed.protocol) || addressed.username || addressed.password || addressed.pathname !== "/" || addressed.search || addressed.hash) return;
		return addressed.origin;
	} catch { return; }
}

/** DNS rebinding needs an attacker-owned DNS name, so localhost names and IP
 * literals are always safe. Any other name must be listed in LH_ALLOWED_HOSTS
 * (comma-separated, case-insensitive, port ignored). */
export function browserHostAllowed(host: string | null, env: Record<string, string | undefined> = process.env): boolean {
	if (!host) return false;
	let hostname: string;
	try {
		hostname = new URL(`http://${host}`).hostname.toLowerCase();
	} catch {
		return false;
	}
	if (hostname === "localhost" || hostname.endsWith(".localhost")) return true;
	if (isIP(hostname.replace(/^\[|\]$/g, "")) !== 0) return true;
	const allowed = (env.LH_ALLOWED_HOSTS ?? "").split(",").map((name) => name.trim().toLowerCase()).filter(Boolean);
	return allowed.includes(hostname);
}

/**
 * The remote-access capability, injected so this module stays unit-testable
 * without a credential file on disk. The live probe reads auth.json lazily —
 * only when a request would otherwise be decided — so an install that never
 * configured remote access pays nothing and reads nothing.
 */
export interface RemoteAccessProbe {
	configured(): boolean;
	authorized(request: Request): boolean;
}

export const liveRemoteAccess: RemoteAccessProbe = {
	configured: () => remoteAccessConfigured(),
	authorized: (request) => remoteSessionAuthorized(request),
};

/** What an unauthenticated caller is told. Deliberately says nothing about
 *  whether a password is set, only what to do. */
export const SIGN_IN_REFUSAL = "Sign in to LearnHarness to use this API.";

/**
 * Shared by Proxy and the streamed document route that deliberately bypasses
 * Proxy's truncated body clone. Check before any route-specific work.
 *
 * TWO CAPABILITIES (remote-access wave, 2026-12-27): the trusted window's
 * per-launch header, OR a signed remote session (src/server/web-access.ts).
 * A session-authorized request is still held to the browser-grade checks —
 * the Host check against DNS rebinding and the same-origin check on writes —
 * because a cookie is exactly the thing a cross-site page would try to ride.
 * The trusted window skips those, as it always has: it is not a browser
 * someone else can navigate.
 *
 * With no credential configured this behaves precisely as it did before.
 */
export function apiRequestRefusal(
	request: Request,
	env: Record<string, string | undefined> = process.env,
	remote: RemoteAccessProbe = liveRemoteAccess,
): string | undefined {
	if (browserOnlyMode(env)) {
		const refusal = browserAPIRefusal(request, env);
		if (refusal) return refusal;
		// Headless/`npm start` behind a tunnel: no desktop shell exists to
		// hold a header, so the session IS the only capability. Unconfigured,
		// this is skipped and the long-standing trust model is untouched.
		if (remote.configured() && !remote.authorized(request)) return SIGN_IN_REFUSAL;
		return;
	}
	if (desktopAPIAuthorized(request.headers, env)) return;
	if (remote.configured() && remote.authorized(request)) return browserAPIRefusal(request, env);
	return "Desktop API access requires the trusted LearnHarness window.";
}

/**
 * The PAGE gate. Pages need one because they are not a thin shell over the
 * API: `app/chat/[id]/page.tsx` server-renders the whole transcript into its
 * HTML (projectNativePoseMessages → seedJson), so an API-only gate would
 * hand a visitor entire lessons at a guessed chat id. Client-side navigation
 * arrives as an RSC request to the same page URL, so it is covered too.
 *
 * Inert unless a credential is configured — no password, no page gate, and
 * the desktop app and plain `npm run dev` are untouched.
 */
export function pageRequestRefusal(
	request: Request,
	env: Record<string, string | undefined> = process.env,
	remote: RemoteAccessProbe = liveRemoteAccess,
): string | undefined {
	if (!remote.configured()) return;
	// browserOnlyMode makes desktopAPIAuthorized vacuously true, so it must be
	// asked only when a desktop shell actually exists.
	if (!browserOnlyMode(env) && desktopAPIAuthorized(request.headers, env)) return;
	if (remote.authorized(request)) return;
	return SIGN_IN_REFUSAL;
}

const READ_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/** Browser-only API gate: a Host check against DNS rebinding and a
 * cross-site check on writes. Writes without Origin or Sec-Fetch-Site come
 * from non-browser clients and are allowed. Returns the refusal, if any. */
export function browserAPIRefusal(request: Request, env: Record<string, string | undefined> = process.env): string | undefined {
	if (!browserHostAllowed(request.headers.get("host") ?? new URL(request.url).host, env)) {
		return "This host name is not allowed. Use localhost or an IP address, or add the name to LH_ALLOWED_HOSTS.";
	}
	if (READ_METHODS.has(request.method.toUpperCase())) return;
	const site = request.headers.get("sec-fetch-site");
	const origin = request.headers.get("origin");
	if ((site !== null && site !== "same-origin") || (origin !== null && origin !== subscriptionRequestOrigin(request))) {
		return "Cross-site requests to the LearnHarness API are not allowed.";
	}
}
