"use client";

/**
 * Remote access settings (remote-access wave, 2026-12-27) — reach this
 * LearnHarness from a browser on another machine.
 *
 * TWO HALVES, TWO SEAMS, on purpose. The password is a credential: it goes
 * to /api/remote-access, which writes auth.json (0600). The host name and
 * port are not: they go to PUT /api/settings/remoteAccess like any other
 * setting. A settings section is replace-whole, and a credential that an
 * incomplete section write could clear is a credential waiting to vanish.
 *
 * The panel never displays the password, not even masked. There is nothing
 * useful to show — unlike a provider key, there is only ever one of these,
 * so a masked tail would identify nothing and leak a little.
 */

import { useCallback, useEffect, useState } from "react";
import { MIN_PASSWORD_LENGTH_HINT, REMOTE_ACCESS_PORT_MAX, REMOTE_ACCESS_PORT_MIN, isRemoteAccessHostname, type RemoteAccessSettings } from "@/src/core";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { SettingsGroup, SettingsRow, Toggle } from "./controls.tsx";

export const REMOTE_ACCESS_HINT =
	"Open this LearnHarness in a browser on another machine. It stays on this computer — the browser reaches this server, so there is one copy of your sessions and graph, and nothing to sync.";

type Status = { configured: boolean; updatedAt?: string };

export function RemoteAccessSection({
	remoteAccess,
	onChange,
}: {
	remoteAccess: RemoteAccessSettings | undefined;
	onChange: (next: RemoteAccessSettings) => void;
}) {
	const [status, setStatus] = useState<Status | null>(null);
	const [password, setPassword] = useState("");
	const [busy, setBusy] = useState(false);
	const [error, setError] = useState<string | null>(null);
	const [notice, setNotice] = useState<string | null>(null);
	const [hostname, setHostname] = useState(remoteAccess?.hostname ?? "");
	const [port, setPort] = useState(String(remoteAccess?.port ?? 3100));

	const refresh = useCallback(async () => {
		try {
			const response = await fetch("/api/remote-access", { cache: "no-store" });
			if (!response.ok) throw new Error("unavailable");
			setStatus((await response.json()) as Status);
		} catch {
			setStatus(null);
		}
	}, []);

	useEffect(() => { void refresh(); }, [refresh]);

	/** Every credential call funnels through here so one place owns the
	 *  busy flag, the error line and the refresh that follows. */
	async function credential(method: "PUT" | "POST" | "DELETE", body?: object, success?: string) {
		if (busy) return;
		setBusy(true);
		setError(null);
		setNotice(null);
		try {
			const response = await fetch("/api/remote-access", {
				method,
				...(body ? { headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {}),
			});
			const payload = (await response.json().catch(() => null)) as { error?: string } | null;
			if (!response.ok) {
				setError(payload?.error ?? "That did not work.");
				return;
			}
			setPassword("");
			if (success) setNotice(success);
			await refresh();
		} catch {
			setError("Could not reach LearnHarness.");
		} finally {
			setBusy(false);
		}
	}

	const configured = status?.configured === true;
	const enabled = remoteAccess?.enabled === true;
	const portNumber = Number(port);
	const portValid = Number.isSafeInteger(portNumber) && portNumber >= REMOTE_ACCESS_PORT_MIN && portNumber <= REMOTE_ACCESS_PORT_MAX;
	const hostValid = hostname === "" || isRemoteAccessHostname(hostname);

	return (
		<>
			<SettingsGroup label="Password" testid="remote-access-password">
				<p className="text-xs text-muted-foreground/70">
					{configured
						? "A password is set. Anyone who reaches the address needs it."
						: "Set a password first. Until you do, remote access grants nothing, however the switch below is set."}
				</p>
				<div className="flex items-center gap-2">
					<Input
						type="password"
						autoComplete="new-password"
						placeholder={configured ? "New password" : "Password"}
						value={password}
						onChange={(event) => setPassword(event.target.value)}
						aria-label={configured ? "New remote access password" : "Remote access password"}
						aria-invalid={error ? true : undefined}
						disabled={busy}
					/>
					<Button
						type="button"
						variant="outline"
						disabled={busy || password.length === 0}
						onClick={() => void credential("PUT", { password }, "Password saved. Every signed-in browser was signed out.")}
					>
						{configured ? "Replace" : "Set"}
					</Button>
				</div>
				<p className="text-xs text-muted-foreground/70">{MIN_PASSWORD_LENGTH_HINT}</p>
				{configured && (
					<div className="flex flex-wrap gap-2 pt-1">
						<Button
							type="button"
							size="sm"
							variant="outline"
							disabled={busy}
							onClick={() => void credential("POST", undefined, "Signed out everywhere. Every browser needs the password again.")}
						>
							Sign out everywhere
						</Button>
						<Button
							type="button"
							size="sm"
							variant="destructive"
							disabled={busy}
							onClick={() => void credential("DELETE", undefined, "Remote access is off and the password was deleted.")}
						>
							Turn off and delete the password
						</Button>
					</div>
				)}
				{error && <p role="alert" className="text-xs text-destructive">{error}</p>}
				{notice && <p role="status" className="text-xs text-muted-foreground">{notice}</p>}
				{status === null && (
					<p className="text-xs text-muted-foreground/70">Could not read the current state.</p>
				)}
			</SettingsGroup>

			<SettingsGroup label="Address" testid="remote-access-address">
				<SettingsRow
					label="Allow remote access"
					hint={
						configured
							? "Pins the port below so a tunnel keeps working across restarts. Restart the app to apply."
							: "Set a password first — this switch alone opens nothing."
					}
					dimmed={!configured}
				>
					<Toggle
						checked={enabled}
						disabled={!configured}
						label="Allow remote access"
						onChange={(on) => onChange({ ...remoteAccess, enabled: on })}
					/>
				</SettingsRow>
				<SettingsRow
					label="Port"
					hint="The local port this app's server listens on. Your tunnel points at it."
					dimmed={!configured}
				>
					<Input
						className="w-28"
						inputMode="numeric"
						value={port}
						aria-label="Remote access port"
						aria-invalid={portValid ? undefined : true}
						disabled={!configured}
						onChange={(event) => setPort(event.target.value)}
						onBlur={() => {
							if (portValid) onChange({ ...remoteAccess, port: portNumber });
							else setPort(String(remoteAccess?.port ?? 3100));
						}}
					/>
				</SettingsRow>
				<SettingsRow
					label="Public host name"
					hint="The name the tunnel answers on, such as desktop.your-tailnet.ts.net. Needed so this server accepts requests sent to that name."
					dimmed={!configured}
				>
					<Input
						className="w-64"
						placeholder="desktop.your-tailnet.ts.net"
						value={hostname}
						aria-label="Public host name"
						aria-invalid={hostValid ? undefined : true}
						disabled={!configured}
						onChange={(event) => setHostname(event.target.value)}
						onBlur={() => {
							const next = hostname.trim().toLowerCase();
							if (next === "" || isRemoteAccessHostname(next)) {
								setHostname(next);
								onChange({ ...remoteAccess, hostname: next });
							} else setHostname(remoteAccess?.hostname ?? "");
						}}
					/>
				</SettingsRow>
				{!portValid && <p role="alert" className="text-xs text-destructive">{`The port must be between ${REMOTE_ACCESS_PORT_MIN} and ${REMOTE_ACCESS_PORT_MAX}.`}</p>}
				{!hostValid && <p role="alert" className="text-xs text-destructive">That is not a plain host name. Leave out the https:// and any port or path.</p>}
			</SettingsGroup>

			<SettingsGroup label="Before you open it up" testid="remote-access-warning">
				{/* Said plainly, in the place where the decision is made. A public
				    tunnel puts the provider keys and every transcript behind one
				    password, and a learner deserves to read that here rather than
				    find it out later. */}
				<ul className="list-disc space-y-1 pl-4 text-xs text-muted-foreground">
					<li>This computer must be awake and online. The browser reaches this server; nothing runs in a cloud.</li>
					<li>A public tunnel is reachable by anyone who learns the address. The password is the only thing in front of your sessions, saved keys and spending.</li>
					<li>Dictation, subscription sign-in and picking files need this desktop app. In a remote browser you can still paste a file path that exists on this computer.</li>
				</ul>
			</SettingsGroup>
		</>
	);
}
