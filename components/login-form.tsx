"use client";

/**
 * The remote-access sign-in form (remote-access wave, 2026-12-27). The one
 * screen an unauthenticated visitor is allowed to see, so it shows nothing
 * about the install beyond its name: no session titles, no model names, no
 * host names, and no hint about the password.
 *
 * It posts to /api/login, which is exempt from the gate and does its own
 * rate limiting. On success the server sets the session cookie and this
 * navigates to the page the visitor originally asked for.
 */

import { useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/** Mirrors api/login's own guard: only a path on this origin. A crafted
 *  `?next=https://elsewhere` must never become a navigation. */
function safeNext(value: string | null): string {
	if (!value || !value.startsWith("/") || value.startsWith("//") || value.includes("\\")) return "/";
	return value;
}

export function LoginForm({ configured }: { configured: boolean }) {
	const router = useRouter();
	const next = safeNext(useSearchParams().get("next"));
	const [password, setPassword] = useState("");
	const [error, setError] = useState<string | null>(null);
	const [busy, setBusy] = useState(false);

	async function submit(event: React.FormEvent) {
		event.preventDefault();
		if (busy) return;
		setBusy(true);
		setError(null);
		try {
			const response = await fetch("/api/login", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ password, next }),
			});
			const body = (await response.json().catch(() => null)) as { error?: string; next?: string } | null;
			if (!response.ok) {
				setError(body?.error ?? "Could not sign in.");
				setPassword("");
				return;
			}
			// A full load, not a client transition: every provider above the
			// router mounted while the gate was refusing, and the cleanest way
			// to put them in a signed-in state is to start the document again.
			window.location.assign(safeNext(body?.next ?? next));
		} catch {
			setError("Could not reach LearnHarness.");
		} finally {
			setBusy(false);
		}
	}

	if (!configured) {
		return (
			<div className="w-full max-w-sm space-y-3 text-sm">
				<h1 className="font-mono text-base font-medium">LearnHarness</h1>
				<p className="text-muted-foreground">
					Remote access is not set up on this LearnHarness, so there is nothing to sign in to.
				</p>
				<p className="text-muted-foreground">
					Open the desktop app on the machine that runs it, then turn on{" "}
					<span className="text-foreground">Settings → Remote access</span>.
				</p>
			</div>
		);
	}

	return (
		<form onSubmit={submit} className="w-full max-w-sm space-y-4">
			<div className="space-y-1">
				<h1 className="font-mono text-base font-medium">LearnHarness</h1>
				<p className="text-sm text-muted-foreground">Sign in to reach your sessions and graph.</p>
			</div>
			<div className="space-y-2">
				<label htmlFor="lh-password" className="text-sm font-medium">Password</label>
				<Input
					id="lh-password"
					type="password"
					autoComplete="current-password"
					autoFocus
					value={password}
					onChange={(event) => setPassword(event.target.value)}
					aria-invalid={error ? true : undefined}
					aria-describedby={error ? "lh-password-error" : undefined}
					disabled={busy}
				/>
				{/* Announced, not just shown: a wrong password must reach a
				    screen reader too. */}
				{error && <p id="lh-password-error" role="alert" className="text-sm text-destructive">{error}</p>}
			</div>
			<Button type="submit" disabled={busy || password.length === 0} className="w-full">
				{busy ? "Signing in…" : "Sign in"}
			</Button>
		</form>
	);
}
