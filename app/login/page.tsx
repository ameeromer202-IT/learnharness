/**
 * /login — the remote-access sign-in page (remote-access wave, 2026-12-27).
 * Reachable without a session by design (proxy.ts PUBLIC_PATHS); everything
 * else on the server is behind the gate while remote access is configured.
 *
 * It reads only ONE fact server-side: whether a password exists at all, so
 * someone who opens the public address of an install that never turned
 * remote access on is told that plainly instead of failing at a password box
 * that can never be satisfied.
 */

import { Suspense } from "react";
import { LoginForm } from "@/components/login-form";
import { remoteAccessConfigured } from "@/src/server";

export const dynamic = "force-dynamic";

export default function LoginPage() {
	return (
		<main className="flex min-h-dvh w-full items-center justify-center p-6">
			{/* useSearchParams needs a boundary. The fallback is the same frame
			    without the form, so the page never flashes empty. */}
			<Suspense fallback={<div className="w-full max-w-sm" />}>
				<LoginForm configured={remoteAccessConfigured()} />
			</Suspense>
		</main>
	);
}
