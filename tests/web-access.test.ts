/**
 * THE REMOTE-ACCESS GATE (remote-access wave, 2026-12-27) — the independent
 * access gate that makes a public tunnel survivable.
 *
 * THIS FILE owns its auth file: LH_AUTH_FILE is redirected to a fresh tmp
 * dir BEFORE the first config import (the seam is module-load-bound), so a
 * developer's real credential is never read and never written.
 *
 * What is pinned here:
 *  - DEFAULT OFF. With no credential, every gate decision is byte-identical
 *    to the behaviour before this wave existed. This is the property that
 *    keeps the desktop app and plain `npm run dev` untouched, so it is
 *    asserted first and in both modes.
 *  - Sessions are unforgeable: a tampered signature, a swapped payload, an
 *    expired token, an unknown version and a wrong secret all fail CLOSED.
 *  - A password is verified against scrypt, not stored in the clear; and a
 *    corrupt record reads as "not configured" (a locked door, never an open
 *    one).
 *  - PAGES are gated, not just /api — app/chat/[id]/page.tsx server-renders
 *    whole transcripts, so this is the case that stops a guessed chat id
 *    publishing a lesson.
 *  - Rotation and password replacement both sign every browser out.
 */

import assert from "node:assert/strict";
import fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { after, beforeEach, describe, it } from "node:test";
import { NextRequest } from "next/server";

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), "lh-web-access-"));
const AUTH = path.join(TMP, "auth.json");
process.env.LH_AUTH_FILE = AUTH;

// Import AFTER the env redirect — module-load-bound seam.
const {
	SESSION_COOKIE,
	clearRemoteAccess,
	mintSession,
	readWebAccessUpdatedAt,
	recordSignInFailure,
	remoteAccessConfigured,
	remoteSessionAuthorized,
	resetSignInThrottle,
	rotateSessionSecret,
	sessionCookieHeader,
	clearedSessionCookieHeader,
	setRemotePassword,
	signInDelayMs,
	validatePassword,
	verifyRemotePassword,
	verifySession,
} = await import("../src/server/web-access.ts");
const { apiRequestRefusal, pageRequestRefusal, SIGN_IN_REFUSAL } = await import("../src/server/desktop-access.ts");
const { proxy } = await import("../proxy.ts");
const { authStore } = await import("../src/store/auth.ts");

after(() => {
	fs.rmSync(TMP, { recursive: true, force: true });
});

const PASSWORD = "a-long-enough-passphrase";
const secret = "a".repeat(64);
const desktopEnv = { LH_DESKTOP_SERVER: "1", LH_DESKTOP_API_SECRET: secret, LH_ALLOWED_HOSTS: undefined };
const browserEnv = { LH_DESKTOP_SERVER: undefined, LH_DESKTOP_API_SECRET: undefined, LH_ALLOWED_HOSTS: undefined };

beforeEach(() => {
	fs.rmSync(AUTH, { force: true });
	resetSignInThrottle();
});

/** A request carrying a session cookie, same-origin, as a browser sends it. */
function signedIn(url: string, token: string, init: { method?: string; headers?: Record<string, string> } = {}) {
	return new Request(url, {
		...init,
		headers: { cookie: `${SESSION_COOKIE}=${token}`, ...(init.headers ?? {}) },
	});
}

describe("default off", () => {
	it("reports not configured, and mints nothing it could not verify", () => {
		assert.equal(remoteAccessConfigured(), false);
		assert.equal(mintSession(), undefined);
		assert.equal(verifySession("v1.x.y"), false);
		assert.equal(remoteSessionAuthorized(new Request("http://localhost:3000/api/chats")), false);
		assert.equal(readWebAccessUpdatedAt(), undefined);
	});

	it("leaves the desktop gate exactly as it was: the secret decides", () => {
		const api = "http://mymac.local:4747/api/chats";
		assert.equal(apiRequestRefusal(new Request(api, { method: "POST", headers: { "x-learnharness-desktop": secret } }), desktopEnv), undefined);
		assert.match(apiRequestRefusal(new Request(api, { method: "POST" }), desktopEnv) ?? "", /trusted LearnHarness window/);
	});

	it("leaves browser-only mode exactly as it was: host and cross-site only", () => {
		const api = "http://localhost:3000/api/chats";
		assert.equal(apiRequestRefusal(new Request(api, { method: "POST", headers: { origin: "http://localhost:3000" } }), browserEnv), undefined);
		assert.match(apiRequestRefusal(new Request(api, { method: "POST", headers: { origin: "https://evil.example" } }), browserEnv) ?? "", /Cross-site/);
	});

	it("adds NO page gate — this is what keeps the desktop app and `next dev` untouched", () => {
		for (const env of [desktopEnv, browserEnv]) {
			assert.equal(pageRequestRefusal(new Request("http://localhost:3000/chat/abc"), env), undefined);
		}
	});
});

describe("password storage", () => {
	it("rejects a short or whitespace-padded password before it is ever hashed", () => {
		assert.equal(validatePassword("short").ok, false);
		assert.equal(validatePassword("       ").ok, false);
		assert.equal(validatePassword("x".repeat(2000)).ok, false);
		assert.equal(validatePassword(PASSWORD).ok, true);
	});

	it("stores a scrypt hash, never the password, and verifies it", () => {
		assert.equal(setRemotePassword(PASSWORD).ok, true);
		assert.equal(remoteAccessConfigured(), true);
		const stored = fs.readFileSync(AUTH, "utf8");
		assert(!stored.includes(PASSWORD), "the password itself must never reach the file");
		assert(stored.includes("scrypt"));
		assert.equal(verifyRemotePassword(PASSWORD), true);
		assert.equal(verifyRemotePassword(`${PASSWORD} `), false);
		assert.equal(verifyRemotePassword("wrong-but-long-enough"), false);
	});

	it("keeps unrelated provider keys in the same file, both ways round", () => {
		authStore.setAuthVar("OPENROUTER_API_KEY", "sk-or-v1-abcdefghijkl");
		assert.equal(setRemotePassword(PASSWORD).ok, true);
		assert.equal(authStore.authVars().OPENROUTER_API_KEY, "sk-or-v1-abcdefghijkl");
		clearRemoteAccess();
		assert.equal(authStore.authVars().OPENROUTER_API_KEY, "sk-or-v1-abcdefghijkl");
		assert.equal(remoteAccessConfigured(), false);
	});

	it("never projects the credential into the ordinary key inventory", () => {
		setRemotePassword(PASSWORD);
		assert.equal(Object.keys(authStore.authVars()).some((name) => name.includes("WEB_ACCESS")), false);
		assert.throws(() => authStore.setAuthVar("LH_WEB_ACCESS", "anything"), /remote access editor/);
	});

	it("reads a corrupt or half-written record as NOT configured — fails closed", () => {
		setRemotePassword(PASSWORD);
		const record = JSON.parse(fs.readFileSync(AUTH, "utf8")) as Record<string, Record<string, unknown>>;
		for (const broken of [
			{ ...record.LH_WEB_ACCESS, hash: "not-hex" },
			{ ...record.LH_WEB_ACCESS, salt: "" },
			{ ...record.LH_WEB_ACCESS, sessionSecret: undefined },
			{ ...record.LH_WEB_ACCESS, n: 0 },
			{ ...record.LH_WEB_ACCESS, version: 99 },
			{ ...record.LH_WEB_ACCESS, algorithm: "md5" },
			"a string, not a record",
		]) {
			fs.writeFileSync(AUTH, JSON.stringify({ LH_WEB_ACCESS: broken }));
			assert.equal(remoteAccessConfigured(), false, JSON.stringify(broken));
			assert.equal(remoteSessionAuthorized(new Request("http://localhost:3000/api/chats")), false);
		}
	});
});

describe("sessions", () => {
	it("round-trips a freshly minted token", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession();
		assert(token);
		assert.equal(verifySession(token), true);
	});

	it("fails closed on every malformed and tampered shape", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		const parts = token.split(".");
		assert.equal(parts.length, 3, "a minted token is version.payload.signature");
		const [version, payload, signature] = parts as [string, string, string];
		for (const bad of [
			undefined,
			"",
			"garbage",
			payload,
			`${version}.${payload}`,
			`v2.${payload}.${signature}`,
			`${version}.${payload}.${signature.slice(0, -1)}x`,
			`${version}.${payload}.`,
			`${version}..${signature}`,
			// A valid payload re-signed with nothing, the classic "alg: none".
			`${version}.${Buffer.from(JSON.stringify({ exp: Date.now() + 1000 })).toString("base64url")}.`,
			`${version}.${payload}.${signature}extra`,
			"v1." + "x".repeat(5000) + ".y",
		]) {
			assert.equal(verifySession(bad as string | undefined), false, String(bad));
		}
	});

	it("expires, and an expired token is refused even though its signature is good", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession(1_000, 60_000) as string;
		assert.equal(verifySession(token, 50_000), true);
		assert.equal(verifySession(token, 61_001), false);
	});

	it("rotation signs every browser out while keeping the password", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		assert.equal(rotateSessionSecret(), true);
		assert.equal(verifySession(token), false, "the old cookie must stop verifying");
		assert.equal(verifyRemotePassword(PASSWORD), true, "the password still works");
		assert(verifySession(mintSession() as string), "a fresh sign-in works");
	});

	it("replacing the password also signs every browser out", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		setRemotePassword("another-long-passphrase");
		assert.equal(verifySession(token), false);
		assert.equal(verifyRemotePassword(PASSWORD), false);
	});

	it("cookie attributes keep it off scripts, off plain HTTP and off other sites", () => {
		const header = sessionCookieHeader("token-value");
		for (const attribute of ["HttpOnly", "Secure", "SameSite=Lax", "Path=/"]) {
			assert(header.includes(attribute), attribute);
		}
		assert(clearedSessionCookieHeader().includes("Max-Age=0"));
	});

	it("reads the cookie out of a crowded Cookie header, and ignores lookalikes", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		const url = "http://localhost:3000/api/chats";
		assert.equal(remoteSessionAuthorized(new Request(url, { headers: { cookie: `theme=dark; ${SESSION_COOKIE}=${token}; other=1` } })), true);
		assert.equal(remoteSessionAuthorized(new Request(url, { headers: { cookie: `not_${SESSION_COOKIE}=${token}` } })), false);
		assert.equal(remoteSessionAuthorized(new Request(url, { headers: { cookie: "" } })), false);
	});
});

describe("the gate, once a password is set", () => {
	const api = "http://localhost:3000/api/chats";
	const page = "http://localhost:3000/chat/abc";

	it("accepts a session as an alternative capability to the desktop header", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		assert.equal(apiRequestRefusal(signedIn(api, token), desktopEnv), undefined);
		// And the trusted window still gets through with no cookie at all.
		assert.equal(apiRequestRefusal(new Request(api, { headers: { "x-learnharness-desktop": secret } }), desktopEnv), undefined);
		// Neither capability: refused.
		assert.match(apiRequestRefusal(new Request(api), desktopEnv) ?? "", /trusted LearnHarness window/);
	});

	it("still holds a session-authorized WRITE to the same-origin check", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		assert.match(
			apiRequestRefusal(signedIn(api, token, { method: "POST", headers: { origin: "https://evil.example", "sec-fetch-site": "cross-site" } }), desktopEnv) ?? "",
			/Cross-site/,
			"a cookie is exactly what a cross-site page would try to ride",
		);
		assert.equal(
			apiRequestRefusal(signedIn(api, token, { method: "POST", headers: { origin: "http://localhost:3000", "sec-fetch-site": "same-origin" } }), desktopEnv),
			undefined,
		);
	});

	it("gates the API in headless browser-only mode too", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		assert.equal(apiRequestRefusal(new Request(api), browserEnv), SIGN_IN_REFUSAL);
		assert.equal(apiRequestRefusal(signedIn(api, token), browserEnv), undefined);
	});

	it("GATES PAGES — a guessed chat id must not render a transcript", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		for (const env of [desktopEnv, browserEnv]) {
			assert.equal(pageRequestRefusal(new Request(page), env), SIGN_IN_REFUSAL);
			assert.equal(pageRequestRefusal(signedIn(page, token), env), undefined);
		}
		// The trusted desktop window carries its header on page loads too, so
		// the app it owns never meets the sign-in page.
		assert.equal(pageRequestRefusal(new Request(page, { headers: { "x-learnharness-desktop": secret } }), desktopEnv), undefined);
		// ...and that header means nothing when no desktop server is running.
		assert.equal(pageRequestRefusal(new Request(page, { headers: { "x-learnharness-desktop": secret } }), browserEnv), SIGN_IN_REFUSAL);
	});

	it("refuses a session signed by a DIFFERENT install's secret", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		clearRemoteAccess();
		setRemotePassword(PASSWORD); // same password, new secret
		assert.equal(remoteSessionAuthorized(signedIn(api, token)), false);
	});
});

describe("proxy wiring", () => {
	/** proxy() reads the real process.env, so these cases set it directly. */
	function withEnv<T>(values: Record<string, string | undefined>, run: () => T): T {
		const saved = Object.fromEntries(Object.keys(values).map((key) => [key, process.env[key]]));
		for (const [key, value] of Object.entries(values)) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
		try {
			return run();
		} finally {
			for (const [key, value] of Object.entries(saved)) {
				if (value === undefined) delete process.env[key];
				else process.env[key] = value;
			}
		}
	}

	it("sends an unauthenticated page to /login, remembering where it was going", () => {
		setRemotePassword(PASSWORD);
		withEnv(browserEnv as Record<string, string | undefined>, () => {
			const response = proxy(new NextRequest("http://localhost:3000/chat/abc?focus=2"));
			assert.equal(response.status, 307);
			const location = new URL(response.headers.get("location") ?? "");
			assert.equal(location.pathname, "/login");
			assert.equal(location.searchParams.get("next"), "/chat/abc?focus=2");
			assert.equal(response.headers.get("cache-control"), "no-store");
		});
	});

	it("answers an unauthenticated API call with 401, so the client can redirect", () => {
		setRemotePassword(PASSWORD);
		withEnv(browserEnv as Record<string, string | undefined>, () => {
			assert.equal(proxy(new NextRequest("http://localhost:3000/api/chats")).status, 401);
			// A refusal signing in would NOT fix stays a 403.
			assert.equal(proxy(new NextRequest("http://rebind.attacker.example:3000/api/chats")).status, 403);
		});
	});

	it("lets the sign-in page and its endpoints through unauthenticated", () => {
		setRemotePassword(PASSWORD);
		withEnv(browserEnv as Record<string, string | undefined>, () => {
			for (const pathname of ["/login", "/api/login", "/api/logout"]) {
				const response = proxy(new NextRequest(`http://localhost:3000${pathname}`));
				assert.equal(response.headers.get("x-middleware-next"), "1", pathname);
			}
		});
	});

	it("passes a signed-in page straight through", () => {
		setRemotePassword(PASSWORD);
		const token = mintSession() as string;
		withEnv(browserEnv as Record<string, string | undefined>, () => {
			const request = new NextRequest("http://localhost:3000/chat/abc", { headers: { cookie: `${SESSION_COOKIE}=${token}` } });
			assert.equal(proxy(request).headers.get("x-middleware-next"), "1");
		});
	});

	it("never redirects a page while remote access is off", () => {
		withEnv(browserEnv as Record<string, string | undefined>, () => {
			assert.equal(proxy(new NextRequest("http://localhost:3000/chat/abc")).headers.get("x-middleware-next"), "1");
		});
	});
});

describe("sign-in throttle", () => {
	it("stays out of the way until failures pile up, then backs off", () => {
		assert.equal(signInDelayMs(), 0);
		for (let attempt = 0; attempt < 5; attempt++) recordSignInFailure();
		assert.equal(signInDelayMs(), 0, "the first few mistakes are just mistakes");
		recordSignInFailure();
		assert(signInDelayMs() > 0, "a sixth failure starts the backoff");
		for (let attempt = 0; attempt < 10; attempt++) recordSignInFailure();
		assert(signInDelayMs() <= 30_000, "the delay is capped, never unbounded");
	});

	it("forgets failures once the window passes", () => {
		const start = Date.now();
		for (let attempt = 0; attempt < 10; attempt++) recordSignInFailure(start);
		assert(signInDelayMs(start) > 0);
		assert.equal(signInDelayMs(start + 16 * 60 * 1000), 0);
	});
});
