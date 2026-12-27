import { NextResponse, type NextRequest } from "next/server";
import { apiRequestRefusal, pageRequestRefusal, SIGN_IN_REFUSAL } from "./src/server/desktop-access.ts";
import { LOGIN_PATH } from "./src/server/web-access.ts";

/** Routes that must answer before anyone is signed in: the sign-in page
 * itself, the endpoint it posts to, and sign-out. Everything else behind the
 * gate. Kept as a set rather than a matcher exclusion because the API matcher
 * below already carries one negative lookahead and a second would be unreadable. */
const PUBLIC_PATHS = new Set<string>([LOGIN_PATH, "/api/login", "/api/logout"]);

/** Protects API methods, including SSE and spending/settings routes, and —
 * when remote access is configured — page requests too. Pages are not a thin
 * shell: app/chat/[id]/page.tsx server-renders the whole transcript into its
 * HTML, so leaving them open would publish lessons at a guessed chat id.
 * The one streamed document route enforces the identical all-method request
 * policy inside its handler, avoiding Next's silently truncated Proxy body clone.
 * No public callback or worker bypass: legitimate self-HTTP still needs the capability. */
export function proxy(request: NextRequest) {
	const { pathname } = request.nextUrl;
	if (PUBLIC_PATHS.has(pathname)) return NextResponse.next();

	if (pathname === "/api" || pathname.startsWith("/api/")) {
		const refusal = apiRequestRefusal(request);
		if (refusal) {
			// 401 for "you are not signed in" so the client can send the user to
			// the sign-in page; 403 stays the answer for every other refusal,
			// which signing in would not fix.
			return NextResponse.json(
				{ error: refusal },
				{ status: refusal === SIGN_IN_REFUSAL ? 401 : 403, headers: { "Cache-Control": "no-store" } },
			);
		}
		return NextResponse.next();
	}

	// A page. Only ever refused when remote access is configured; otherwise
	// pageRequestRefusal reports nothing and this is a pass-through.
	if (pageRequestRefusal(request)) {
		const destination = new URL(LOGIN_PATH, request.url);
		// Where to return to after signing in. Path and query only — never a
		// caller-supplied absolute URL, which would make this an open redirect.
		const target = `${pathname}${request.nextUrl.search}`;
		if (target !== "/") destination.searchParams.set("next", target);
		const response = NextResponse.redirect(destination);
		response.headers.set("Cache-Control", "no-store");
		return response;
	}
	return NextResponse.next();
}

export const config = {
	// Keep /api itself covered; exempt only the exact streamed endpoint, not
	// the documents subtree or other plugin routes. Must remain static literals.
	//
	// The third entry adds PAGES (remote-access wave, 2026-12-27). It excludes
	// `api` so the two API entries above remain the only API matchers — in
	// particular so the streamed-markdown exemption is not reinstated by a
	// broader pattern. Static assets stay out: they carry no learning records,
	// and the sign-in page needs its own CSS, JS and font to render at all.
	matcher: [
		"/api",
		"/api/((?!plugins/[^/]+/documents/markdown/?$).*)",
		"/((?!api|_next/static|_next/image|favicon.ico|icon.svg|fonts/).*)",
	],
};
