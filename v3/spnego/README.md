---
id: spnego
---

# SPNEGO Kerberos Authentication Middleware for Fiber

![Release](https://img.shields.io/github/v/tag/gofiber/contrib?filter=*spnego*)
[![Discord](https://img.shields.io/discord/704680098577514527?style=flat&label=%F0%9F%92%AC%20discord&color=00ACD7)](https://gofiber.io/discord)
![Test](https://github.com/gofiber/contrib/workflows/Test%20spnego/badge.svg)

This middleware provides SPNEGO (Simple and Protected GSSAPI Negotiation Mechanism) authentication for [Fiber](https://github.com/gofiber/fiber) applications, enabling Kerberos authentication for HTTP requests and inspired by [gokrb5](https://github.com/jcmturner/gokrb5)

## Features

- Kerberos authentication via SPNEGO mechanism, with mutual authentication when the client asks for it
- Replay protection, with a pluggable store for services that run as several processes
- Channel bindings, to refuse tickets relayed from another TLS endpoint
- Restrictions on client realms and encryption types
- Flexible keytab lookup system
- Support for dynamic keytab retrieval from various sources
- Integration with Fiber context for authenticated identity storage
- Group-based authorization from Active Directory's PAC, with no extra parsing
- Optional sessions, so an authenticated client is not revalidated per request
- Keytab principal, clock skew and host-address controls
- Hooks for success, rejection and failure, for metrics and audit
- Configurable logging

## Version Compatibility

This middleware is compatible with:

- **Fiber v3**

## Installation

```bash
# For Fiber v3
go get github.com/gofiber/contrib/v3/spnego
```

## Usage

```go
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/gofiber/contrib/v3/spnego"
	"github.com/gofiber/contrib/v3/spnego/utils"
	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/log"
)

func main() {
	app := fiber.New()
	// Create a configuration with a keytab lookup function
	// For testing, you can create a mock keytab file using utils.NewMockKeytab
	// In production, use a real keytab file
	// A temporary directory keeps key material out of the working directory.
	tempDir, err := os.MkdirTemp("", "spnego-example")
	if err != nil {
		panic(fmt.Errorf("create temp dir failed: %w", err))
	}
	// panic rather than log.Fatalf below: Fatalf calls os.Exit, which would
	// skip these deferred cleanups and leave the keytab on disk.
	defer func() { _ = os.RemoveAll(tempDir) }()
	keytabPath := filepath.Join(tempDir, "temp-sso.keytab")

	_, clean, err := utils.NewMockKeytab(
		utils.WithPrincipal("HTTP/sso1.example.com"),
		utils.WithRealm("EXAMPLE.LOCAL"),
		utils.WithFilename(keytabPath),
		utils.WithPairs(utils.EncryptTypePair{
			Version:     2,
			EncryptType: 18,
			CreateTime:  time.Now(),
		}),
	)
	if err != nil {
		panic(fmt.Errorf("create mock keytab failed: %w", err))
	}
	defer clean()
	keytabLookup, err := spnego.NewKeytabFileLookupFunc(keytabPath)
	if err != nil {
		panic(fmt.Errorf("create keytab lookup failed: %w", err))
	}
	
	// Create the middleware
	authMiddleware, err := spnego.New(spnego.Config{
		KeytabLookup: keytabLookup,
	})
	if err != nil {
		panic(fmt.Errorf("create middleware failed: %w", err))
	}

	// Apply the middleware to protected routes
	app.Use("/protected", authMiddleware)

	// Access authenticated identity
	app.Get("/protected/resource", func(c fiber.Ctx) error {
		identity, ok := spnego.GetAuthenticatedIdentityFromContext(c)
		if !ok {
			return c.Status(fiber.StatusUnauthorized).SendString("Unauthorized")
		}
		return c.SendString(fmt.Sprintf("Hello, %s!", identity.UserName()))
	})

	log.Info("Starting server on :3000")
	if err := app.Listen(":3000"); err != nil {
		panic(fmt.Errorf("start server failed: %w", err))
	}
}
```

## Dynamic Keytab Lookup

The middleware is designed with extensibility in mind, allowing keytab retrieval from various sources beyond static files:

> **`KeytabLookup` is called on every request the middleware handles, authenticated or not.** The lookup runs before the ticket is examined, so a client that presents no credentials at all still drives one call per request — size any rate limit or timeout for traffic you do not control. It also sits in the request hot path, so a lookup that contacts an external system adds its latency, and its failure modes, to every request. If you fetch from a database, a secrets manager, or a remote service, cache the result and refresh it out of band (on a TTL or a rotation event), and apply a bounded timeout.
>
> `NewKeytabFileLookupFunc` already does this: it caches the merged keytab and re-reads the files only when one of them changes size, modification time or identity, so rotating a keytab on disk still takes effect without paying for a parse per request. What it does still pay is one `stat` per keytab file per request, which is what makes a rotation — or a revocation — take effect on the next request rather than after some interval. If that cost matters more to you than immediacy, supply your own `KeytabLookup` that re-reads on a timer.
>
> Change detection compares each file's size, modification time and identity. On Unix that means replacing a keytab by rename is picked up even when the staging tool preserved the timestamp of a same-sized file, because identity there is the inode. On Windows it is the creation time, which is a hint rather than a dependable identity — NTFS file tunneling can restore a replaced file's creation time, and some filesystems report none — and on other platforms there is no identity at all; both fall back to size and modification time.
>
> Detection is not exact even on Unix: an in-place rewrite that keeps the same size and lands within one filesystem timestamp tick looks unchanged, since the file's identity does not change either. Rotating by rename avoids that case on Unix. Elsewhere, where identity cannot be relied on, make sure the replacement differs in size or modification time.
>
> A keytab that reads but does not parse is treated as a rotation caught mid-write: the last keytab that parsed cleanly keeps being served, and a retry runs at most once a second while the fault lasts. That cover expires after 30 seconds — long enough to absorb a half-written file, short enough that a rotation to a permanently corrupt keytab surfaces as an error instead of silently keeping superseded keys alive. Entering the degraded state logs a warning, expiry logs an error, and recovery logs an all-clear at warning level too, so a deployment filtering below warnings still sees each alert close. Each is emitted once per episode rather than per request, and an episode can only begin when the files on disk change, so the rate follows rotations rather than request volume. Note that the lines are not ordered against each other across concurrent requests: an all-clear can occasionally print above the warning it clears, so match them on content rather than on arrival order. The lines are written after the reload lock is released, so a blocking log sink cannot queue every other authenticated request behind it — though the request that triggered the transition does wait for the write, as it would for any log call. A keytab that cannot be read at all — deleted, unmounted, replaced by something unreadable — is reported as an error instead of being masked by the cache.

Note that revoking a keytab with `chmod` alone is not dependable: on Unix it makes the cache re-read the file, which fails only if the process lost read access, and elsewhere it goes unnoticed. Remove or replace the file to revoke it.

A `KeytabLookupFunc` is any function returning a `*keytab.Keytab`, so the source is yours to choose:

```go
// Example: Retrieve keytab from a database
func dbKeytabLookup() (*keytab.Keytab, error) {
    // Your database lookup logic here
    // ...
    return keytabFromDatabase, nil
}

// Example: Retrieve keytab from a remote service
func remoteKeytabLookup() (*keytab.Keytab, error) {
    // Your remote service call logic here
    // ...
    return keytabFromRemote, nil
}
```

> **Whatever error your lookup returns is logged and passed to `OnError`, so it must not carry anything secret.** That is easy to get wrong with a keytab: gokrb5's length checks interpolate the whole buffer they were handed, which for a single-principal keytab is the entire key. So `return keytab.Load(path)` writes that key to your logs whenever a file ends earlier than its own headers say — which is exactly what a rotation caught mid-write looks like.
>
> Only the parse cause has to go. Reading the file is where the diagnostics worth keeping are — a missing file, a permission change — and none of that carries the contents, so separate the two rather than flattening both into one message:
>
> ```go
> raw, err := os.ReadFile(path)
> if err != nil {
>     return nil, fmt.Errorf("reading %s: %w", path, err)
> }
> kt := keytab.New()
> if err := kt.Unmarshal(raw); err != nil {
>     return nil, fmt.Errorf("%s did not parse (%d bytes read)", path, len(raw))
> }
> ```
>
> `NewKeytabFileLookupFunc` already does this, which is the other reason to prefer it over a hand-rolled file loader.

### Errors

A failed keytab lookup is answered with a bare `500`. The detail from `NewKeytabFileLookupFunc` names the keytab's path, and for a file it could not read the underlying OS error too — a file that read but did not parse reports only its length, for the reason above. A custom `KeytabLookupFunc` may report whatever it likes. None of it should reach an unauthenticated caller, so the response body carries only `Internal Server Error`.

The detail is logged at error level instead, throttled to one line per 30 seconds, so a persistent fault cannot be turned into a log flood by unauthenticated callers.

The status is always `500`: a `*fiber.Error` returned by your own `KeytabLookupFunc` deliberately does not set the response status, since an infrastructure fault reported as, say, `401` would make clients retry credentials against a server that cannot check them.

There are three sentinels, and all of them reach the `ErrorHandler` and `OnError` the same way, with the same sanitised body:

| Sentinel | Raised when |
| --- | --- |
| `ErrLookupKeytabFailed` | `KeytabLookup` returned an error, or no keytab |
| `ErrReplayCacheFailed` | `ReplayCache` returned an error |
| `ErrSPNEGOHandlerFailed` | `SessionManager` could not persist a session, or something panicked while authenticating |

The returned error still matches them, and the cause behind them, so an application `ErrorHandler` can tell each from any other 500.

```go
app := fiber.New(fiber.Config{
	ErrorHandler: func(c fiber.Ctx, err error) error {
		if errors.Is(err, spnego.ErrLookupKeytabFailed) ||
			errors.Is(err, spnego.ErrReplayCacheFailed) ||
			errors.Is(err, spnego.ErrSPNEGOHandlerFailed) {
			alertOnCall()
		}
		return fiber.DefaultErrorHandler(c, err)
	},
})
```

## API Reference

### `New(cfg Config) (fiber.Handler, error)`

Creates a new SPNEGO authentication middleware.

### `GetAuthenticatedIdentityFromContext(ctx FiberContext) (goidentity.Identity, bool)`

Retrieves the authenticated identity from the Fiber context. `FiberContext` is any type exposing `Locals(key any, value ...any) any`, which `fiber.Ctx` satisfies, so handlers call this as `GetAuthenticatedIdentityFromContext(c)`.

### `NewKeytabFileLookupFunc(keytabFiles ...string) (KeytabLookupFunc, error)`

Creates a new KeytabLookupFunc that loads keytab files, caching the merged result until a file changes on disk. At least one path is required and none may be empty — an unset environment variable is refused here rather than at every request.

### `NewSystemKeytabLookupFunc() (KeytabLookupFunc, error)`

Creates a KeytabLookupFunc for the host's system keytab: `$KRB5_KTNAME` when set, otherwise `/etc/krb5.keytab`.

MIT Kerberos writes `KRB5_KTNAME` as an optional `TYPE:residual` pair. The file-backed types (`FILE:`, `WRFILE:`) are accepted and stripped, and the known types that cannot be read as a file (`KEYRING:`, `MEMORY:`, `DIR:`, `ANY:`, `SRVTAB:`) are rejected at construction with `ErrUnsupportedKeytabResidualType` rather than being treated as a literal path that fails on every request.

A prefix matching no known type is taken as part of the filename, since a relative path may legitimately contain a colon. A typo such as `FIEL:/etc/krb5.keytab` is therefore resolved as a path and fails when the file cannot be found — at construction if `FallbackToSystemKeytab` is set, otherwise on the first request.

Note that this resolves a *keytab*, not a credential cache. Accepting a SPNEGO ticket requires the service's long-term keys, so a client credential cache (`KRB5CCNAME`) cannot be used to authenticate incoming requests.

### `TLSServerEndPoint(cert *x509.Certificate) ([]byte, error)`

Computes the `tls-server-end-point` channel binding (RFC 5929) of a server's certificate, for `Config.ChannelBindings`. See [Channel bindings](#channel-bindings).

## Configuration

The `Config` struct supports the following fields:

- `Next`: A `func(fiber.Ctx) bool` that, when it returns true, skips authentication for that request — useful for health probes and CORS preflights (optional)
- `KeytabLookup`: A function that retrieves the keytab (required, unless `FallbackToSystemKeytab` is set)
- `Log`: A `*log.Logger` receiving a line for every request whose credentials were accepted or refused (optional, defaults to no logging). See [Logging](#logging).
- `UseFiberLogger`: Send those lines to Fiber's default logger when `Log` is nil (optional, defaults to `false`)
- `Unauthorized`: A `func(fiber.Ctx) error` invoked when a presented Kerberos ticket is rejected, in place of SPNEGO's own rejection response (optional)
- `FallbackToSystemKeytab`: Load the system keytab when `KeytabLookup` is nil, instead of rejecting the configuration (optional, defaults to `false`). The resolved keytab is loaded once during `New`, so a misconfigured host fails at startup rather than on every request.
- `KeytabPrincipal`: Pin which principal's key decrypts an incoming ticket, out of a keytab holding several (optional, defaults to `""` — the ticket names it). See [Restricting the accepted principal](#restricting-the-accepted-principal).
- `MaxClockSkew`: How far a client's clock may be from this host's (optional, defaults to `0`, for the 5 minutes RFC 4120 recommends). A negative value is rejected by `New`.
- `DisablePACDecoding`: Leave Active Directory's PAC unread and unverified (optional, defaults to `false` — the PAC *is* decoded). Decoding is what populates the group SIDs behind `Identity.Authorized`, so only disable it on a service that never inspects groups.
- `RequireHostAddress`: Reject a ticket that carries no host addresses (optional, defaults to `false`)
- `AllowedRealms`: The realms whose clients may sign in (optional, defaults to `nil` — no restriction). See [Clients from other realms](#clients-from-other-realms).
- `TransitedRealms`: Realms that a ticket from another realm may have come through, besides those the domain hierarchy implies (optional, defaults to `nil`). See [Clients from other realms](#clients-from-other-realms).
- `RequireAES`: Refuse tickets encrypted with RC4 or triple DES, or that carry a session key for them (optional, defaults to `false` — whatever the keytab has a key for)
- `ChannelBindings`: A `func(fiber.Ctx) [][]byte` returning what a ticket may be bound to (optional, defaults to `nil` — bindings are ignored). See [Channel bindings](#channel-bindings).
- `RequireChannelBinding`: Refuse tickets that are not bound to one of `ChannelBindings` (optional, defaults to `false`)
- `ReplayCache`: Where used authenticators are remembered, so that a captured request cannot be sent again (optional, defaults to this process's memory). See [Replay protection](#replay-protection).
- `SessionManager`: A `service.SessionMgr` that stores the authenticated identity, so that later requests need no ticket (optional, defaults to `nil`). See [Sessions](#sessions).
- `OnSuccess`: A `func(fiber.Ctx, goidentity.Identity)` called once per authenticated request, before the rest of the chain (optional, defaults to `nil`)
- `OnReject`: A `func(fiber.Ctx, error)` called with the reason when a request's credentials are refused, just before the response (optional, defaults to `nil`). See [Observability](#observability).
- `OnError`: A `func(fiber.Ctx, error)` called when the middleware itself fails — a keytab lookup failure, or a replay cache or session store that cannot be reached — just before the response (optional, defaults to `nil`)

`ConfigDefault` records these defaults if you would rather start from it than from a zero `Config` — the two are equal. `New` applies them by treating a zero field as unset rather than by reading the variable, so copy it; mutating it changes nothing.

### Group-based authorization

Against Active Directory the middleware gives you more than a username. AD embeds a PAC in the ticket, the middleware verifies and decodes it by default, and the caller's group SIDs land on the identity — so authorization needs no extra parsing:

```go
const admins = "S-1-5-21-1004336348-1177238915-682003330-512"

app.Get("/admin", authMiddleware, func(c fiber.Ctx) error {
    identity, ok := spnego.GetAuthenticatedIdentityFromContext(c)
    if !ok || !identity.Authorized(admins) {
        return fiber.ErrForbidden
    }
    return c.SendString("Hello, " + identity.UserName())
})
```

`identity.AuthzAttributes()` returns every SID if you would rather match against a set. For the full AD payload — effective name, logon domain, primary group — type-assert to gokrb5's concrete type:

```go
if creds, ok := identity.(*credentials.Credentials); ok {
    ad := creds.GetADCredentials()
    log.Printf("%s logged on from %s", ad.EffectiveName, ad.LogonDomainName)
}
```

The PACs that MIT Kerberos issues by itself contain no groups, so on such a realm expect `AuthzAttributes()` to be empty and authorize on the principal name instead.

Every group makes the ticket longer. Fiber answers a request whose headers exceed `ReadBufferSize`, 8 KB by default, with `431`, so raise it if users in many groups cannot sign in.

### Restricting the accepted principal

Left unset, the ticket says which key decrypts it, so a ticket naming **any** principal in the keytab is accepted. That is the right behaviour for one service with one SPN, and the wrong one as soon as a keytab is merged from several: a client entitled to one of them gets into all of them.

`KeytabPrincipal` pins the key, so a ticket minted for a different principal fails to decrypt and is refused. Set it whenever the keytab covers more than the service sitting behind it.

```go
authMiddleware, err := spnego.New(spnego.Config{
    KeytabLookup:    keytabLookup,
    KeytabPrincipal: "HTTP/sso.example.com",
})
```

Give the principal without a realm. The realm comes from the ticket, and `New` rejects a value containing an `@` rather than letting it look effective.

### Clients from other realms

If your realm trusts another one, the users of that realm can sign in too. `UserName()` does not tell them apart: `alice` of `PARTNER.COM` and `alice` of `EXAMPLE.COM` are different people. Check `Domain()` along with the name, or list the realms you accept:

```go
authMiddleware, err := spnego.New(spnego.Config{
    KeytabLookup:  keytabLookup,
    AllowedRealms: []string{"EXAMPLE.COM"},
})
```

A ticket from another realm lists the realms it came through. RFC 4120 has the service check that list unless the KDC has done so, and Active Directory's KDCs do not. The middleware accepts the realms that lie between the client's and its own in the domain hierarchy, such as `CORP.COM` between `EU.CORP.COM` and `US.CORP.COM`. In a forest of several domain trees, tickets also come through the forest root, which may lie elsewhere. Name it in `TransitedRealms` if that happens to you. The log line and the error given to `OnReject` say which realm was refused.

### Channel bindings

Someone who gets a client to connect to them with a ticket for your service can forward that ticket and sign in as the client. Over TLS, the client can bind the ticket to the certificate it was shown, and `ChannelBindings` returns what to compare that with:

```go
cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
if err != nil {
    return err
}
binding, err := spnego.TLSServerEndPoint(cert.Leaf)
if err != nil {
    return err
}
authMiddleware, err := spnego.New(spnego.Config{
    KeytabLookup:    keytabLookup,
    ChannelBindings: func(fiber.Ctx) [][]byte { return [][]byte{binding} },
})
```

A ticket bound to anything else is refused. So is a ticket without a binding from a client that declares support for them, as Windows does, because that client was not talking to your TLS endpoint. Other clients may leave the binding out unless you set `RequireChannelBinding`. Many never send one, so check yours first.

If your service also listens without TLS, redirect to HTTPS there before this middleware runs. That listener has no certificate to compare with, so a forwarded ticket passes for an honest one, and a session begun there is good over TLS as well. Where people have to sign in without TLS, give that listener a middleware of its own, without `ChannelBindings` and with a separate session store.

Behind a proxy that terminates TLS, clients see the proxy's certificate, so compute the binding from that. While a certificate is being replaced, return the bindings of both.

### Replay protection

With each request a client sends an authenticator, which is good for that request only. The middleware remembers the ones it has seen for as long as they would be valid, in memory that all its instances in a process share.

A restart empties that memory. An authenticator made before the process started may have been used already, so it is refused with `KRB_AP_ERR_SKEW`. This turns a client whose clock is 10 seconds slow away for the first 10 seconds, and also the credentials in a request that caused the process to start, as on platforms that scale to zero. The opposite case stays open: the last requests of a client whose clock is ahead can be sent again after a restart, unless they are kept in a store that outlives the process.

Several processes that answer to one service principal need a store in common, or a request captured on its way to one of them can be sent to another. This applies to replicas behind a load balancer and to Fiber's `Prefork`. `ReplayCache` accepts any store that can add a key only if it is absent, in one atomic step:

```go
type redisReplays struct{ client *redis.Client }

func (r redisReplays) Add(ctx context.Context, id string, until time.Time) (bool, error) {
    return r.client.SetNX(ctx, "spnego:replay:"+id, 1, time.Until(until)).Result()
}
```

The clocks of the servers that share a store may be up to `MaxClockSkew` apart. If `Add` returns an error, the request is answered with a `500` and `ErrReplayCacheFailed`, since a replay cannot be ruled out.

### Sessions

With a `SessionManager`, a client authenticates once. The middleware stores the identity, and later requests of the session need neither a ticket nor a challenge. What this saves is mostly the client's work and the round trips: the server remembers the tickets it has opened, so accepting one again is cheap already.

It also changes the trust model. The session becomes a credential in its own right, so its identifier must be unguessable, bound to the client, and expired deliberately — a predictable session identifier is a full authentication bypass. The middleware ignores a session once the ticket that began it would have expired, or when its realm is not in `AllowedRealms`.

What the manager writes is replayed selectively. **Headers** — `Set-Cookie` included — reach the Fiber response once `New` has stored the session. The **body and status do not**, ever: they belong to the handler the request is being authenticated for. When `New` fails, the headers are dropped too, so a cookie never advertises a session that was not stored.

The request handed to your manager is built by this middleware rather than by `net/http`, so it carries only what a session store needs to make its decisions: method, host, remote address, cookies, **the `Authorization` header**, protocol, `URL.Scheme`, `TLS`, and the context. `Body` is `http.NoBody` — non-nil, so the usual `defer r.Body.Close()` is safe, but empty. `RequestURI` and the URL's path and query are deliberately absent, so do not key a session on them.

`Authorization` is credential material: the client's Kerberos ticket. Do not log or serialise `r.Header` wholesale from a manager.

Only `Flush` is provided beyond the `http.ResponseWriter` methods themselves, and it does nothing, since there is no connection behind this writer. Probe for anything else with comma-ok or `http.ResponseController`; a bare `w.(http.Hijacker)` panics, which fails the request.

`r.Context()` is Fiber's, so a deadline or a tracing span installed by middleware upstream reaches your store through the usual `QueryContext`. Do not expect more of it than the application put there: Fiber's context is `context.Background()` unless something calls `SetContext`, and Fiber does not cancel it when a client disconnects.

Its strings are yours to keep. Fiber hands out header and URI values as views into fasthttp's request buffer, and fasthttp pools those buffers across connections — so retaining one normally means reading back whichever client came next, not just more of the same one. This middleware copies them before building the request, so a manager that stores `r.Host` alongside a session records the host it actually saw. The copies are made only when `SessionManager` is set, since nothing else outlives the buffer.

The context is the one field that promise cannot cover, because its contents are the application's. `*fasthttp.RequestCtx` satisfies `context.Context`, so an app that does `c.SetContext(context.WithValue(c.RequestCtx(), k, v))` hands your manager a value chain reaching into the very buffer Fiber recycles. If you retain anything you pulled out of the context, copy it.

`Secure: r.TLS != nil` — the usual idiom — is reliable only where Fiber terminates TLS itself. Behind a TLS-terminating proxy the connection into Fiber is plaintext, so `TLS` is nil.

`URL.Scheme` is not a drop-in replacement: Fiber returns `http` regardless of `X-Forwarded-Proto` unless `Config.TrustProxy` is on **and** the peer matches `TrustProxyConfig`. So behind a proxy, both fields can say "not secure" for a connection the client made over HTTPS. Either configure `TrustProxy` for your proxy's address and then trust the scheme, or set `Secure` unconditionally if the service is only ever reached over HTTPS.

The two failure paths are not symmetric, which matters for monitoring. A manager whose `New` cannot persist fails the request: its error is logged on a throttle of its own, passed to `OnError` wrapped in `ErrSPNEGOHandlerFailed`, and kept from the client, who gets the same sanitised `Internal Server Error` as for a keytab failure. A manager whose `Get` fails is different: the request falls through to full ticket validation, so a broken read path degrades silently and is worth watching on the store's own side.

The error is quoted in the log and capped at 512 bytes, with a `(+N bytes)` suffix when there was more. Every string in the `spnego:` lines that the package did not write is treated that way — a manager's or replay cache's error, a `KeytabLookupFunc`'s, a keytab path — because a newline in any of them would otherwise start a line of its own under the `spnego:` prefix. Quoting is not redaction: it keeps text from forging log lines and bounds how much of it lands, but a secret inside the cap still reaches the log, which is why what your code returns is yours to keep clean.

gokrb5's own keytab parse errors are not quoted but dropped. They interpolate the whole file they were handed, and that file is key material: for a single-principal keytab the entire key fits inside the 512-byte cap, so quoting would have bounded it and logged it anyway. What is reported instead is the file's name, that it did not parse, and how many bytes were read — a rotation caught mid-write is short, a corrupt file usually is not.

### Observability

`OnSuccess`, `OnReject` and `OnError` are for metrics and audit; none can change the outcome.

```go
authMiddleware, err := spnego.New(spnego.Config{
    KeytabLookup: keytabLookup,
    OnSuccess: func(c fiber.Ctx, identity goidentity.Identity) {
        authSuccesses.Inc()
    },
    OnReject: func(c fiber.Ctx, err error) {
        code := "not Kerberos"
        var krbErr messages.KRBError
        if errors.As(err, &krbErr) {
            code = errorcode.Lookup(krbErr.ErrorCode)
        }
        authRejections.WithLabelValues(code).Inc()
    },
    OnError: func(c fiber.Ctx, err error) {
        authInternalErrors.Inc()
    },
})
```

The three do not cover every outcome, deliberately. `OnSuccess` fires only for a request that authenticated. `OnReject` fires only for credentials that were refused: a challenge, or a negotiation with a leg still to come, is neither. `OnError` fires only when the middleware itself fails; a refused ticket is not an internal error. What `OnReject` and `OnError` receive names principals, keytab paths and OS errors, so treat it as internal diagnostics rather than something to echo back.

`errorcode` is gokrb5's `iana/errorcode`, with the codes of RFC 4120. The usual causes of a rejection:

| `ErrorCode` | Usual cause |
| --- | --- |
| `KRB_AP_ERR_SKEW` | The clocks of the client and this host differ by more than `MaxClockSkew`, or by any amount [just after a start](#replay-protection) |
| `KRB_AP_ERR_NOKEY` | The keytab has no key of that encryption type for the principal in the ticket |
| `KRB_AP_ERR_BADKEYVER`, `KRB_AP_ERR_BAD_INTEGRITY` | The keytab is older or newer than the key the ticket was issued with |
| `KRB_AP_ERR_REPEAT` | The same request arrived twice, for example because a proxy retried it |
| `KRB_AP_PATH_NOT_ACCEPTED` | A realm that is not in `AllowedRealms`, or would have to be in `TransitedRealms` |

Errors that are not a `KRBError` concern the token around the ticket. The most common comes from a client that could not get a ticket and sends NTLM instead.

### Behind a reverse proxy

A ticket can be restricted to its client's addresses, and what the middleware compares them with is the connection's peer, which behind a proxy is the proxy rather than the client. A client presenting an address-restricted ticket will therefore be refused.

The middleware deliberately does **not** read `X-Forwarded-For` here: doing so would let a client choose the address its own ticket is validated against, which defeats the restriction entirely. If your clients use address-restricted tickets, terminate Kerberos at the edge or issue tickets without address restrictions.

A client whose first choice is another mechanism needs two or three requests to authenticate, which have to arrive over one connection. A proxy that spreads them over several breaks such a negotiation. Clients that send a Kerberos ticket straight away are not affected.

### Logging

`Log` and `UseFiberLogger` get a line for every request whose `Negotiate` token was accepted or refused, with the client's name or the reason. With a `SessionManager` there is also one for each session begun and each request served from one. The lines have no level. On a busy service that is a line per request, so enabling this is not cheap on authenticated traffic.

Leaving both unset keeps all of that off the log. Setting either one opts in, and note that neither honours Fiber's log level.

### Customizing the unauthorized response

```go
authMiddleware, err := spnego.New(spnego.Config{
	KeytabLookup: keytabLookup,
	Unauthorized: func(c fiber.Ctx) error {
		return c.Status(fiber.StatusUnauthorized).JSON(fiber.Map{
			"error": "kerberos authentication required",
		})
	},
})
```

**This handler runs only when Kerberos authentication is actually refused** — when a client presented a ticket the service rejected.

A `401` is sent in three different situations, and only one of them is a failure:

| WWW-Authenticate | Meaning | Reaches your handler |
|---|---|---|
| `Negotiate` (bare) | Opening challenge that starts the handshake | No |
| `Negotiate oRQwEqADCgEB…` | Continuation token: the negotiation goes on | No |
| `Negotiate oQcwBaADCgEC` | Ticket rejected | **Yes** |

These are the usual forms, and comparing strings will not tell them apart reliably. A reply that also carries a Kerberos message or a checksum is longer and starts differently. To a client that sends its Kerberos token without SPNEGO around it, a bare `Negotiate` is the rejection as well, and that one does reach your handler. (Success is signalled by `Negotiate oRQwEqADCgEA…`, or by a longer value that proves the server's identity to a client that asked for mutual authentication.)

The first two are steps in a negotiation that can still succeed. `curl --negotiate` and every major browser begin SPNEGO only when an untouched `401` arrives, so rewriting either one — changing the status to `403`, say — would stop authentication from ever completing. They are always passed straight through, and your handler never sees them.

The continuation value is also the answer to a `Negotiate` header that does not decode, or that carries the NTLM of a client without a Kerberos ticket. Those never reach your handler either. `OnReject` is called for them, with the reason.

The rejection response's headers are already set when your handler runs, so setting a status and body leaves them in place. Removing the `WWW-Authenticate` header will break negotiation.

## Requirements

- Fiber v3
- Kerberos infrastructure

## Standards

| | |
|---|---|
| RFC 4559 | `Negotiate` authentication, over as many requests as the client needs |
| RFC 4178 | SPNEGO, including the integrity check of the negotiation when Kerberos is not the client's first choice |
| RFC 4121 | Kerberos tokens, inside SPNEGO or bare, with mutual authentication |
| RFC 4120 | The checks that section 3.2.3 has a server make of a ticket and its authenticator |
| RFC 3962, RFC 8009 | AES encryption with SHA-1 and SHA-2. RC4 and triple DES work too, unless `RequireAES` is set |
| RFC 5929 | Channel bindings of the `tls-server-end-point` type, or any other that your application computes |

NTLM, user-to-user authentication and anonymous tickets are not supported. Delegated credentials are ignored.

## Notes

- Ensure your Kerberos infrastructure is properly configured
- The middleware handles the SPNEGO negotiation process
- Retrieve authenticated identities with `GetAuthenticatedIdentityFromContext`
