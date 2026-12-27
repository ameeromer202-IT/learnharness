/**
 * The AuthStore adapter (auth-keys wave, 2026-09-19): the flat {VAR: value}
 * auth.json map at config.AUTH_FILE — the SAME file the Electron app has
 * always hand-edited (owner decision: option A — same file, env-located,
 * zero migration). 0600, atomic writes, hand-edits keep working (the file
 * is re-read from disk on every access). Reserved endpoint-bound metadata
 * is kept in the same record but excluded from ordinary env-key projection.
 *
 * The server applies shape validation before ordinary key writes and env
 * precedence on top of authVars(). Endpoint-bound custom credentials use
 * their dedicated atomic writers below. Ordinary reads never throw
 * (absent/corrupt file = {} =
 * "no keys yet"); every write reads strictly (only an absent file is {})
 * so an unreadable or corrupt record is never overwritten as {}.
 * All writes preserve unrelated JSON values, including entries not yet
 * understood by this version. Only the ordinary read projection filters
 * out non-string values. The remote-access credential (remote-access wave,
 * 2026-12-27) is reserved the same way — see WEB_ACCESS below.
 */

import fs from "node:fs";
import path from "node:path";
import { AUTH_FILE } from "../../config.ts";
import type { AuthStore } from "../core/ports.ts";
import { CUSTOM_PROVIDER } from "../core/auth-keys.ts";
import { CUSTOM_AUTH_BINDING, parseCustomAuthBinding, type CustomAuthBinding } from "../core/custom-provider-auth.ts";
import { writeFileAtomicSync } from "./atomic-write.ts";

/** Custom transcription credentials are private to their one API base URL.
 * Never project the record into the ordinary key inventory or environment. */
const CUSTOM_STT_AUTH = "LH_CUSTOM_STT_AUTH";
export interface CustomSttAuth { baseUrl: string; key: string }

/** The remote-browser-access credential (remote-access wave, 2026-12-27):
 * the password hash and the session-signing secret behind
 * src/server/web-access.ts. Reserved exactly like CUSTOM_STT_AUTH — never
 * projected into the key inventory or process.env, never writable through
 * the curated key API. It rides here rather than in settings.json because
 * settings.json is the NON-SECRET record; auth.json is the 0600 one. */
const WEB_ACCESS = "LH_WEB_ACCESS";

export interface WebAccessRecord {
	/** Private shape counter for this entry alone. */
	version: number;
	algorithm: "scrypt";
	/** scrypt cost, stored with the hash so it can be raised later without
	 *  stranding a password hashed under the old parameters. */
	n: number;
	r: number;
	p: number;
	salt: string;
	hash: string;
	sessionSecret: string;
	updatedAt: string;
}

/** Storage failures happen before the atomic replacement commits. The
 * HTTP adapter may report that no changes were saved without disclosing
 * file contents, locations or filesystem errors. */
export class AuthStorageError extends Error {
	constructor(readonly code?: string) { super("Authorization storage unavailable"); }
}

/** ENOENT can also mean a dangling symlink in the file or its ancestors.
 * Confirm that the nearest existing parent is a usable directory, as for
 * the strict settings reader. */
function authFileIsAbsent(): boolean {
	let candidate = AUTH_FILE;
	for (;;) {
		try { fs.lstatSync(/* turbopackIgnore: true */ candidate); }
		catch (error) {
			if ((error as NodeJS.ErrnoException).code !== "ENOENT") return false;
			const parent = path.dirname(candidate);
			if (parent === candidate) return false;
			candidate = parent;
			continue;
		}
		if (candidate === AUTH_FILE) return false;
		try {
			if (!fs.statSync(/* turbopackIgnore: true */ candidate).isDirectory()) return false;
			fs.accessSync(/* turbopackIgnore: true */ candidate, fs.constants.R_OK | fs.constants.X_OK);
			return true;
		} catch { return false; }
	}
}

/** The strict read behind every write: only an absent file is {}. An
 * unreadable, corrupt or non-object file throws, so a hand-edit typo is
 * never rewritten as a one-key file (issue #523). */
function readStoredMap(): Record<string, unknown> {
	let text: string;
	try {
		text = fs.readFileSync(AUTH_FILE, "utf8");
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT" && authFileIsAbsent()) return {};
		throw new AuthStorageError();
	}
	let raw: unknown;
	try { raw = JSON.parse(text); } catch { throw new AuthStorageError(); }
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new AuthStorageError();
	return raw as Record<string, unknown>;
}

/** The ordinary string projection: non-string values drop. */
function stringVars(raw: Record<string, unknown>): Record<string, string> {
	return Object.fromEntries(
		Object.entries(raw).filter(([name, v]) => name !== CUSTOM_STT_AUTH && name !== WEB_ACCESS && typeof v === "string") as [string, string][],
	);
}

/** The flat string→string map, or {} for absent/corrupt/non-object. */
function readMap(): Record<string, string> {
	try {
		return stringVars(readStoredMap());
	} catch {
		return {}; // absent or corrupt — the documented state is "no keys yet"
	}
}

/** Write the map atomically at mode 0600: a partial write must never
 *  leave a 0644 file (secrets) or a truncated JSON (looks like "no keys").
 *  atomic-write.ts sets the mode on the temp file before the rename, so
 *  the mode never exists relaxed on the final path. */
function writeMap(map: Record<string, unknown>): void {
	try {
		fs.mkdirSync(path.dirname(AUTH_FILE), { recursive: true });
		writeFileAtomicSync(AUTH_FILE, `${JSON.stringify(map, null, "\t")}\n`, { mode: 0o600 });
	} catch (error) {
		throw new AuthStorageError((error as NodeJS.ErrnoException).code);
	}
}

export const authStore: AuthStore = {
	authVars() {
		return readMap();
	},
	setAuthVar(name, value) {
		assertOrdinaryVar(name);
		const map = readStoredMap();
		Object.defineProperty(map, name, { value, enumerable: true, configurable: true, writable: true });
		writeMap(map);
	},
	deleteAuthVar(name) {
		assertOrdinaryVar(name);
		const map = readStoredMap();
		if (!Object.hasOwn(map, name)) return; // absent = silent success, idempotent
		delete map[name];
		writeMap(map);
	},
};

/** Custom reads/writes additionally validate the reserved credential pair. */
function readCustomMap(): Record<string, unknown> {
	const map = readStoredMap();
	if (Object.hasOwn(map, CUSTOM_AUTH_BINDING) && !parseCustomAuthBinding(map[CUSTOM_AUTH_BINDING])) throw new Error("Invalid custom authorization record");
	if (Object.hasOwn(map, CUSTOM_PROVIDER.envVar) && typeof map[CUSTOM_PROVIDER.envVar] !== "string") throw new Error("Invalid custom credential record");
	return map;
}
function assertOrdinaryVar(name: string): void {
	if (name === CUSTOM_AUTH_BINDING || name === CUSTOM_PROVIDER.envVar || name === CUSTOM_STT_AUTH) throw new Error("Use the custom endpoint editor");
	if (name === WEB_ACCESS) throw new Error("Use the remote access editor");
}
/** One immutable file snapshot. Keyless callers never invoke fileKey(). */
export function readCustomAuth() {
	const map = readCustomMap();
	return { binding: parseCustomAuthBinding(map[CUSTOM_AUTH_BINDING]), fileKey: () => map[CUSTOM_PROVIDER.envVar] as string | undefined };
}
/** Replace just the custom pair in ONE existing atomic record write. */
export function writeCustomAuth(binding: CustomAuthBinding | undefined, fileKey: string | undefined): void {
	const map = readCustomMap();
	if (binding && !parseCustomAuthBinding(JSON.stringify(binding))) throw new Error("Invalid custom authorization record");
	if (fileKey === undefined) delete map[CUSTOM_PROVIDER.envVar];
	else Object.defineProperty(map, CUSTOM_PROVIDER.envVar, { value: fileKey, enumerable: true, configurable: true, writable: true });
	if (binding === undefined) delete map[CUSTOM_AUTH_BINDING];
	else Object.defineProperty(map, CUSTOM_AUTH_BINDING, { value: JSON.stringify(binding), enumerable: true, configurable: true, writable: true });
	writeMap(map);
}

/** Read the bound credential from one snapshot; malformed/absent records are
 * unusable. Strict writes preserve unrelated entries in the auth file. */
export function readCustomSttAuth(): CustomSttAuth | undefined {
	try {
		const raw = readStoredMap()[CUSTOM_STT_AUTH];
		if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
		const { baseUrl, key } = raw as Record<string, unknown>;
		if (typeof baseUrl !== "string" || typeof key !== "string" || !/^[!-~]{1,8192}$/.test(key)) return undefined;
		return { baseUrl, key };
	} catch { return undefined; }
}

export function writeCustomSttAuth(credential: CustomSttAuth | undefined): void {
	const map = readStoredMap();
	if (credential) map[CUSTOM_STT_AUTH] = credential;
	else {
		if (!Object.hasOwn(map, CUSTOM_STT_AUTH)) return;
		delete map[CUSTOM_STT_AUTH];
	}
	writeMap(map);
}

/**
 * The remote-access credential. A malformed or half-written record reads as
 * ABSENT, which means "remote access is not configured" — the gate then
 * refuses every remote request rather than letting one through on a record it
 * could not parse. Fail closed: the failure mode of a corrupt file here is a
 * locked door, never an open one.
 *
 * Read on every access like the rest of this file, so a password set in one
 * window takes effect in the running server without a restart.
 */
export function readWebAccess(): WebAccessRecord | undefined {
	let raw: unknown;
	try {
		raw = readStoredMap()[WEB_ACCESS];
	} catch {
		return undefined;
	}
	if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;
	const { version, algorithm, n, r, p, salt, hash, sessionSecret, updatedAt } = raw as Record<string, unknown>;
	const positiveInt = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value > 0;
	const hex = (value: unknown, minLength: number): value is string =>
		typeof value === "string" && value.length >= minLength && value.length % 2 === 0 && /^[0-9a-f]+$/.test(value);
	if (version !== 1 || algorithm !== "scrypt") return undefined;
	if (!positiveInt(n) || !positiveInt(r) || !positiveInt(p)) return undefined;
	if (!hex(salt, 16) || !hex(hash, 32) || !hex(sessionSecret, 32)) return undefined;
	return { version, algorithm, n, r, p, salt, hash, sessionSecret, updatedAt: typeof updatedAt === "string" ? updatedAt : "" };
}

/** Replace or remove the credential in ONE atomic record write, preserving
 *  every unrelated entry (the provider keys live in the same file). */
export function writeWebAccess(record: WebAccessRecord | undefined): void {
	const map = readStoredMap();
	if (record) map[WEB_ACCESS] = record;
	else {
		if (!Object.hasOwn(map, WEB_ACCESS)) return;
		delete map[WEB_ACCESS];
	}
	writeMap(map);
}
