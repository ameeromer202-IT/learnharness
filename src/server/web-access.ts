/**
 * REMOTE BROWSER ACCESS — the independent access gate (remote-access wave,
 * 2026-12-27). `desktop-access.ts` has always said it plainly: its Host and
 * same-origin checks "are not user authentication… A public deployment needs
 * its own access gate." This module is that gate.
 *
 * THE PROBLEM IT SOLVES: the desktop shell's server is reachable only by the
 * trusted Electron window, which stamps a per-launch secret header onto its
 * requests (electron/desktop-api.cjs). A browser on another machine cannot
 * obtain that header, so remote use needs a SECOND capability. This module
 * mints one: a password the user sets, exchanged for an HMAC-signed session
 * cookie. `apiRequestRefusal` accepts either capability.
 *
 * WHAT IT IS NOT: multi-user authentication. There is one password and one
 * session secret for the whole install, because there is one learner and one
 * set of learning records behind it. Per-user isolation remains unimplemented
 * (docs/development.md).
 *
 * DEFAULT OFF, AND INERT WHEN OFF: with no credential stored, every function
 * here reports "not configured" and the gate adds nothing to any code path.
 * A LearnHarness that nobody has deliberately opened up behaves exactly as it
 * did before this module existed.
 *
 * THE RECORD lives in auth.json beside the BYOK provider keys (mode 0600,
 * atomic writes) as a RESERVED entry — never projected into process.env and
 * never writable through the curated key API, the same treatment
 * LH_CUSTOM_STT_AUTH gets. Secrets never go in settings.json; the non-secret
 * half of this feature (enabled, port, host name) lives there instead.
 *
 * NO HOST DISCRIMINATION. An earlier design keyed the gate off the Host
 * header — gate requests arriving as the public name, trust loopback. It was
 * dropped: Tailscale's documentation does not state whether Funnel preserves
 * the original Host when it proxies to 127.0.0.1, and an access gate must not
 * rest on undocumented proxy behaviour. Capability presence is the whole rule.
 * `browserHostAllowed` keeps its separate DNS-rebinding job.
 */

import { createHmac, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { REMOTE_ACCESS_PASSWORD_MIN_LENGTH } from "../core/settings.ts";
import { readWebAccess, writeWebAccess, type WebAccessRecord } from "../store/auth.ts";

/** The session cookie's name. HttpOnly — no client script ever reads it. */
export const SESSION_COOKIE = "lh_session";

/** Where an unauthenticated page request is sent. */
export const LOGIN_PATH = "/login";

/** One month. Long on purpose: this is a personal device gate, and a learner
 *  reaching for a lesson on a commute should not meet a password every time.
 *  "Sign out everywhere" (secret rotation) is the revocation path. */
export const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

/** scrypt cost, stored WITH the hash so these can be raised later without
 *  stranding existing passwords (verification reads the record's own values). */
const SCRYPT = { n: 16384, r: 8, p: 1, keyLength: 64 } as const;

/** Shortest password accepted — the rule itself lives in the browser-safe
 *  core so the settings panel states the same number. It is the floor, not a
 *  recommendation: the docs and the panel both ask for a long passphrase. */
export const MIN_PASSWORD_LENGTH = REMOTE_ACCESS_PASSWORD_MIN_LENGTH;

/** Guards against a paste of something enormous reaching scrypt. */
const MAX_PASSWORD_LENGTH = 1024;

/** Is remote access set up at all? Everything else short-circuits on this. */
export function remoteAccessConfigured(): boolean {
	return readWebAccess() !== undefined;
}

/** When the credential was last written — the only thing about it the
 *  settings panel is allowed to see. Never the hash, salt or secret. */
export function readWebAccessUpdatedAt(): string | undefined {
	return readWebAccess()?.updatedAt || undefined;
}

export type PasswordResult = { ok: true } | { ok: false; error: string };

/** Length and paste hygiene only — no composition rules. A long passphrase
 *  beats a short string with a digit bolted on, and rules that forbid one
 *  push users toward the other. */
export function validatePassword(raw: string): PasswordResult {
	if (typeof raw !== "string") return { ok: false, error: "A password is required." };
	if (raw.length > MAX_PASSWORD_LENGTH) return { ok: false, error: "That password is too long." };
	if (raw.trim().length < MIN_PASSWORD_LENGTH) {
		return { ok: false, error: `The password must be at least ${MIN_PASSWORD_LENGTH} characters.` };
	}
	return { ok: true };
}

function hashPassword(password: string, salt: string): string {
	return scryptSync(password.normalize("NFKC"), Buffer.from(salt, "hex"), SCRYPT.keyLength, {
		N: SCRYPT.n,
		r: SCRYPT.r,
		p: SCRYPT.p,
	}).toString("hex");
}

/**
 * Set or replace the password. Minting a FRESH session secret on every
 * password change is deliberate: changing the password because you fear it
 * leaked must also end the sessions that the old one opened, or the change
 * buys nothing.
 */
export function setRemotePassword(password: string): PasswordResult {
	const check = validatePassword(password);
	if (!check.ok) return check;
	const salt = randomBytes(16).toString("hex");
	writeWebAccess({
		version: 1,
		algorithm: "scrypt",
		n: SCRYPT.n,
		r: SCRYPT.r,
		p: SCRYPT.p,
		salt,
		hash: hashPassword(password, salt),
		sessionSecret: randomBytes(32).toString("hex"),
		updatedAt: new Date().toISOString(),
	});
	return { ok: true };
}

/** Turn remote access off and destroy the credential. Sessions die with the
 *  secret, so this is also the strongest "sign everyone out" available. */
export function clearRemoteAccess(): void {
	writeWebAccess(undefined);
}

/** Sign every device out while keeping the password. */
export function rotateSessionSecret(): boolean {
	const record = readWebAccess();
	if (!record) return false;
	writeWebAccess({ ...record, sessionSecret: randomBytes(32).toString("hex"), updatedAt: new Date().toISOString() });
	return true;
}

/** Constant-time compare of two hex strings of any length. */
function hexEqual(a: string, b: string): boolean {
	const left = Buffer.from(a, "hex");
	const right = Buffer.from(b, "hex");
	return left.length === right.length && left.length > 0 && timingSafeEqual(left, right);
}

/** Verify a submitted password against the stored hash in constant time. */
export function verifyRemotePassword(password: string): boolean {
	const record = readWebAccess();
	if (!record || typeof password !== "string" || password.length > MAX_PASSWORD_LENGTH) return false;
	const candidate = scryptSync(password.normalize("NFKC"), Buffer.from(record.salt, "hex"), record.hash.length / 2, {
		N: record.n,
		r: record.r,
		p: record.p,
	}).toString("hex");
	return hexEqual(candidate, record.hash);
}

// ─── Sessions ──────────────────────────────────────────────────────────────

/** `v1.<base64url payload>.<base64url HMAC>`. The payload is readable by
 *  anyone holding the cookie — it carries no secret, only timestamps and a
 *  nonce. The signature is what makes it unforgeable. */
interface SessionPayload {
	iat: number;
	exp: number;
	jti: string;
}

function sign(payload: string, secret: string): string {
	return createHmac("sha256", Buffer.from(secret, "hex")).update(payload).digest("base64url");
}

/** Mint a session token. Returns undefined when remote access is not set up —
 *  a token nobody can verify is worse than no token. */
export function mintSession(now = Date.now(), ttlMs = SESSION_TTL_MS): string | undefined {
	const record = readWebAccess();
	if (!record) return undefined;
	const payload: SessionPayload = { iat: now, exp: now + ttlMs, jti: randomBytes(12).toString("hex") };
	const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
	return `v1.${encoded}.${sign(encoded, record.sessionSecret)}`;
}

/**
 * Verify a token against the stored secret. Fails closed on every malformed
 * shape, an unknown version, a bad signature, a missing expiry and an expired
 * one. Signature is checked BEFORE the payload is trusted for anything.
 */
export function verifySession(token: string | undefined, now = Date.now(), record = readWebAccess()): boolean {
	if (!record || typeof token !== "string" || token.length > 4096) return false;
	const parts = token.split(".");
	if (parts.length !== 3) return false;
	const [version, encoded, signature] = parts;
	if (version !== "v1" || !encoded || !signature) return false;
	const expected = sign(encoded, record.sessionSecret);
	const actual = Buffer.from(signature);
	const wanted = Buffer.from(expected);
	if (actual.length !== wanted.length || !timingSafeEqual(actual, wanted)) return false;
	let payload: SessionPayload;
	try {
		const raw: unknown = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
		if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
		payload = raw as SessionPayload;
	} catch {
		return false;
	}
	return Number.isFinite(payload.exp) && payload.exp > now;
}

/** Pull the session cookie out of a raw Cookie header. Next's cookie helpers
 *  are not available to every caller here (the streamed document route holds a
 *  plain Request), so parse the header directly. */
export function sessionCookieFrom(request: Request): string | undefined {
	const header = request.headers.get("cookie");
	if (!header) return undefined;
	for (const part of header.split(";")) {
		const index = part.indexOf("=");
		if (index === -1) continue;
		if (part.slice(0, index).trim() !== SESSION_COOKIE) continue;
		return decodeURIComponent(part.slice(index + 1).trim());
	}
	return undefined;
}

/** Does this request carry a valid session? False whenever remote access is
 *  not configured — an unconfigured install grants nothing. */
export function remoteSessionAuthorized(request: Request, now = Date.now()): boolean {
	const record = readWebAccess();
	if (!record) return false;
	return verifySession(sessionCookieFrom(request), now, record);
}

/** Cookie attributes. `Secure` is unconditional once remote access is on:
 *  every supported way in (Tailscale Funnel, Serve, any sane reverse proxy)
 *  terminates TLS, and a session cookie that will ride plain HTTP is not one
 *  worth minting. `Lax` keeps it off cross-site requests; the gate ALSO runs
 *  the same-origin write check, so this is the belt and the braces. */
export function sessionCookieHeader(token: string, maxAgeSeconds = Math.floor(SESSION_TTL_MS / 1000)): string {
	return `${SESSION_COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSeconds}`;
}

export function clearedSessionCookieHeader(): string {
	return `${SESSION_COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=0`;
}

// ─── Sign-in throttle ──────────────────────────────────────────────────────

/**
 * Failed-attempt backoff. One password, one account, so this needs no keying
 * by user or address — and deliberately is not keyed by address, since that
 * only teaches an attacker to rotate addresses. In-process state: a restart
 * clears it, which is an accepted limit for a gate whose real strength is the
 * password's length and scrypt's cost.
 */
const ATTEMPT_WINDOW_MS = 15 * 60 * 1000;
const FREE_ATTEMPTS = 5;
const MAX_DELAY_MS = 30_000;
let failures = 0;
let lastFailure = 0;

/** How long the caller must wait before another attempt is considered. */
export function signInDelayMs(now = Date.now()): number {
	if (failures <= FREE_ATTEMPTS) return 0;
	if (now - lastFailure > ATTEMPT_WINDOW_MS) return 0;
	return Math.min(MAX_DELAY_MS, 2 ** (failures - FREE_ATTEMPTS) * 250);
}

export function recordSignInFailure(now = Date.now()): void {
	if (now - lastFailure > ATTEMPT_WINDOW_MS) failures = 0;
	failures += 1;
	lastFailure = now;
}

export function recordSignInSuccess(): void {
	failures = 0;
	lastFailure = 0;
}

/** Tests only: the counter is process-wide by design. */
export function resetSignInThrottle(): void {
	recordSignInSuccess();
}

export type { WebAccessRecord };
