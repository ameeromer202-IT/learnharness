"use strict";

const HEADER = "x-learnharness-desktop";

/** Called for EVERY outgoing request, so redirects cannot carry the secret
 * to another origin. Never expose this function or its secret to preload.
 *
 * PATH SCOPE (remote-access wave, 2026-12-27): the header used to ride only
 * on /api, because only /api was gated. Pages are gated too now — they
 * server-render transcripts, so an API-only gate would publish lessons — and
 * the trusted window therefore needs the capability on page requests as
 * well. Narrowing by resource type was tried and rejected: a client-side
 * navigation arrives as an RSC fetch, not a main-frame document, so a
 * "documents only" rule would gate every in-app navigation out of its own
 * app. The path condition is gone; every OTHER condition is untouched.
 *
 * What still confines the secret, and does the actual work: the target must
 * be this shell's own origin, so a redirect elsewhere drops it; the request
 * must come from a trusted app window's main frame; and any initiator origin
 * must match too. The origin equality is the real boundary — the header only
 * ever reaches the loopback server this shell started, which is the one
 * process that knows the secret anyway. */
function desktopAPIHeaders(details, origin, secret, windows) {
	const headers = { ...details.requestHeaders };
	for (const name of Object.keys(headers)) if (name.toLowerCase() === HEADER) delete headers[name];
	if (!secret) return headers;
	try {
		const target = new URL(details.url);
		if (target.origin !== origin || target.username || target.password) return headers;
		const win = windows.find((candidate) => !candidate.isDestroyed() && candidate.webContents.id === details.webContentsId);
		if (!win || win.webContents.isDestroyed()) return headers;
		const contents = win.webContents;
		if (details.webContents && details.webContents !== contents) return headers;
		if (!details.frame || details.frame !== contents.mainFrame) return headers;
		if (new URL(contents.mainFrame.url).origin !== origin) return headers;
		if (details.initiatorOrigin !== undefined && details.initiatorOrigin !== origin) return headers;
		headers[HEADER] = secret;
	} catch { /* Missing/destroyed/navigated frames fail closed. */ }
	return headers;
}
module.exports = { desktopAPIHeaders, HEADER };
