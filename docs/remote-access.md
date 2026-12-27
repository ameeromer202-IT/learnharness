# Remote access

Open LearnHarness in a browser on another machine — from work, a laptop, a
phone — instead of remoting into the computer that runs it.

These guides follow [the repository source](README.md#about-these-docs).

## What this is

LearnHarness is a Next.js app with an Electron window around it. The desktop
app already runs that server on `127.0.0.1`; remote access puts a password in
front of it and lets a tunnel reach it over HTTPS.

**There is one copy of your data and nothing syncs.** The browser talks to the
same server, reading the same files, as the desktop app on your desk. Open a
session remotely and the desktop window shows the same session. That is the
whole design: no second instance, no cloud copy, no merge conflicts.

Two consequences follow, and both are real:

- **That computer must be awake and online.** Close the lid and remote access
  goes with it. This replaces remoting into the machine, not the machine.
- **A public tunnel is public.** Anyone who learns the address reaches the
  sign-in page. The password is the only thing in front of your sessions, your
  saved provider keys, and your ability to spend money on model calls. Use a
  long passphrase, not a short password.

Remote access is **off** until you deliberately turn it on. With no password
set, nothing in this guide is running.

## Set it up

### 1. Set a password

In the desktop app: **Settings → Remote access → Password**. At least 8
characters; a long passphrase is much better, because this one may face the
open internet.

Setting or replacing the password also signs out every browser that was
already signed in.

### 2. Turn it on and pin the port

Same panel, under **Address**:

- Switch **Allow remote access** on.
- Set **Port** to a free local port, for example `3100`.

Then **restart the app**. The port is pinned because the server otherwise takes
whatever port the operating system hands it, which changes on every launch — a
tunnel pointed at last launch's port would find nothing. Pinning the port does
not expose anything by itself: the server still listens on `127.0.0.1` only.

### 3. Point Tailscale at it

Funnel gives you a public HTTPS address on port 443, with a real certificate,
and needs no open ports on your router. Run this on the computer that runs
LearnHarness:

```bash
tailscale funnel --bg --https=443 3100
```

```bash
tailscale funnel status
```

The first command prints the address, of the form
`https://<machine>.<tailnet>.ts.net`.

Notes from Tailscale's own documentation:

- Funnel requires MagicDNS, HTTPS certificates for your tailnet, and a `funnel`
  node attribute in the tailnet policy. The CLI offers to add these the first
  time you run it.
- Funnel can only listen publicly on **443, 8443 or 10000**. The local port it
  forwards to — `3100` above — is unrestricted.
- Public DNS can take up to ten minutes to catch up with a new name.

To stop serving it:

```bash
tailscale funnel --https=443 3100 off
```

If you would rather keep it off the public internet entirely, `tailscale serve`
takes the same arguments and exposes the app only to devices signed into your
tailnet. That is strictly safer — but it needs the Tailscale client installed
on whatever machine you want to browse from, which many workplaces do not
allow. Everything else in this guide is unchanged.

### 4. Tell LearnHarness its public name

Back in **Settings → Remote access → Public host name**, enter the name Funnel
printed, with no `https://` and no port:

```
desktop.your-tailnet.ts.net
```

Then **restart the app** once more.

This is needed because the server refuses host names it does not recognise, as
a defence against DNS rebinding — a page on another site resolving its own
name to your loopback address to talk to your server. Only `localhost` and IP
addresses are trusted by default. Adding the name here passes it to the server
as `LH_ALLOWED_HOSTS`.

### 5. Check it

Open the address in a browser on another machine. You should get a bare
sign-in page — no sidebar, no sessions, nothing but a password box. Sign in,
and the app loads with your sessions and graph.

Start a short teaching turn and watch it stream. Streaming is the thing most
worth checking: LearnHarness streams turns over Server-Sent Events, and
Tailscale's documentation does not state whether its proxy buffers responses.
If text arrives in one lump at the end of a turn rather than progressively,
that is what went wrong — the app is working and the tunnel is buffering.

## While it is on

- **Sign out everywhere** rotates the session-signing secret, so every browser
  needs the password again. Use it if a device is lost. The password itself is
  unchanged.
- **Turn off and delete the password** ends remote access and destroys the
  credential. Sessions die with it.
- Signing out in a remote browser clears that browser's cookie only.

Sessions last 30 days and renew as you use them. The cookie is `HttpOnly`,
`Secure` and `SameSite=Lax`, so no page script can read it and no other site
can ride it.

## Layering a second gate

The in-app password works behind anything, which is the point of putting it in
the app rather than the tunnel. If you want a second, independent layer:

- Tailscale's own ACLs decide which devices may reach a `serve` address at all.
- A Funnel address is public by design and has no identity layer of its own, so
  for defence in depth put it behind `serve` plus tailnet ACLs instead, and
  accept the client requirement.

Either way, keep the password on. A gate that lives only outside the app stops
protecting it the moment something else can reach the port.

## What does not work in a remote browser

These need the desktop window, and the interface hides them rather than
offering something that will fail:

- **Attaching files** with the paperclip or by dragging them in. A message
  carries a file's *path* and the agent reads it from disk, so a file picked on
  the machine you are browsing from means nothing here. The composer says so
  and offers the one thing that does work: paste a full path that exists on
  the computer running LearnHarness.
- **Dictation**, including on-device Parakeet.
- **Subscription sign-in** for ChatGPT, GitHub Copilot and Grok. Remote
  callback routing is not implemented
  ([development](development.md#subscription-connections-in-webdev)).
- **In-app updates** and the native window chrome.

Teaching, practice, the knowledge graph, settings and provider keys all work
normally.

## Running without the desktop app

A headless server honours the same gate. Set a password in the desktop app
first — or on the same data directory — then:

```bash
LH_ALLOWED_HOSTS=desktop.your-tailnet.ts.net npm start -- -H 127.0.0.1 --port 3100
```

Run **one** server per data directory. Two processes writing the same chat
files, graph ledgers and credential refreshes is not supported; see
[safe local work](development.md#safe-local-work).

## If something is wrong

| What you see | What it usually is |
| --- | --- |
| "This host name is not allowed" | The public host name is missing or misspelt in Settings, or the app has not been restarted since you set it. |
| The sign-in page says remote access is not set up | No password is stored. Set one in the desktop app. |
| "Too many attempts" | The failed-attempt backoff. Wait a moment; it clears after 15 quiet minutes or an app restart. |
| Funnel shows the app but the address 404s publicly | DNS has not caught up yet. Give it up to ten minutes. |
| Signed in, but turns arrive all at once | The tunnel is buffering the event stream, not the app. |
| The desktop window asks you to sign in | It should never need to. Report it — the window holds a per-launch capability of its own and is meant to bypass the password entirely. |

## How it works

For maintainers:

- `src/server/web-access.ts` — the credential, the scrypt password check, the
  HMAC-signed session cookie, and the sign-in backoff.
- `src/server/desktop-access.ts` — the gate. A request is allowed when it
  carries the trusted window's per-launch header **or** a valid session. A
  session-authorized request is still held to the Host and same-origin checks.
- `proxy.ts` — applies the gate to the API and to pages. Pages are included
  because `app/chat/[id]/page.tsx` server-renders a whole transcript into its
  HTML, so an API-only gate would publish lessons at a guessed chat id.
- `src/store/auth.ts` — the credential, reserved in `auth.json` (mode 0600)
  beside the provider keys, never projected into the environment. The
  non-secret half (on, port, host name) is a `remoteAccess` section in
  `settings.json`.
- `electron/main.cjs` — pins the port and passes the host name through.

The gate deliberately does **not** key off the `Host` header. Tailscale's
documentation does not say whether Funnel preserves the original host when it
proxies to `127.0.0.1`, and an access gate must not rest on undocumented proxy
behaviour. Capability presence is the whole rule.

This is a single-user gate, not multi-user hosting. There is one password and
one session secret for the install, because there is one learner and one set of
records behind it. Per-user isolation is not implemented.
