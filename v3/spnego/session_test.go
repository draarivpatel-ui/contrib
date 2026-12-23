package spnego

import (
	"bytes"
	"errors"
	golog "log"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/goidentity/v6"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

// A session is the identity a ticket proved, for as long as the ticket is good.
func TestASessionStandsInForItsTicket(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var identities []*credentials.Credentials
	sessions := &recordingSessionManager{}
	send := protectedApp(t, Config{
		KeytabLookup:   kdc.lookup,
		SessionManager: sessions,
		OnSuccess: func(_ fiber.Ctx, identity goidentity.Identity) {
			identities = append(identities, identity.(*credentials.Credentials))
		},
	})
	var until time.Time
	request := kdc.forge(t, withLogonInfo(t), func(f *forgery) { until = f.enc.EndTime })
	requireAccepted(t, send(request.header), "testuser1@"+testRealm)
	ctx := send("")
	requireAccepted(t, ctx, "testuser1@"+testRealm)
	require.Empty(t, wwwAuthenticate(ctx))
	require.Len(t, sessions.news, 1, "a session is not started again")

	require.Len(t, identities, 2)
	for _, identity := range identities {
		require.True(t, identity.Authenticated())
		require.WithinDuration(t, time.Now(), identity.AuthTime(), time.Minute)
		require.True(t, until.Equal(identity.ValidUntil()))
		require.Equal(t, "TEST", identity.GetADCredentials().LogonDomainName)
	}
	require.ElementsMatch(t, identities[0].AuthzAttributes(), identities[1].AuthzAttributes())
	require.Equal(t, identities[0].SessionID(), identities[1].SessionID())
}

// What the store hands back is believed no further than it can be: anything
// short of a live session leaves the request to prove itself.
func TestAnUnusableSessionIsNoSession(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	session := func(change func(*credentials.Credentials)) []byte {
		identity := credentials.NewFromPrincipalName(types.NewPrincipalName(1, "alice"), testRealm)
		identity.SetAuthenticated(true)
		identity.SetValidUntil(time.Now().Add(time.Hour))
		change(identity)
		stored, err := identity.Marshal()
		require.NoError(t, err)
		return stored
	}
	for name, tc := range map[string]struct {
		stored []byte
		good   bool
	}{
		"a live one":            {stored: session(func(*credentials.Credentials) {}), good: true},
		"none":                  {},
		"garbage":               {stored: []byte("garbage")},
		"one that never was":    {stored: session(func(c *credentials.Credentials) { c.SetAuthenticated(false) })},
		"one past its ticket's": {stored: session(func(c *credentials.Credentials) { c.SetValidUntil(time.Now().Add(-time.Second)) })},
	} {
		send := protectedApp(t, Config{
			KeytabLookup:   kdc.lookup,
			SessionManager: &recordingSessionManager{stored: tc.stored},
		})
		ctx := send("")
		if tc.good {
			requireAccepted(t, ctx, "alice@"+testRealm)
			continue
		}
		requireRejected(t, ctx)
		require.Equal(t, spnegoBareChallenge, wwwAuthenticate(ctx), name)
	}
	send := protectedApp(t, Config{
		KeytabLookup:   kdc.lookup,
		SessionManager: brokenReads{stale: session(func(*credentials.Credentials) {})},
	})
	requireRejected(t, send(""))
	requireAccepted(t, send(kdc.forge(t).header), "alice@"+testRealm)
}

// brokenReads is a store that can write and not read. What it returns with its
// error is not to be used.
type brokenReads struct{ stale []byte }

func (brokenReads) New(http.ResponseWriter, *http.Request, string, []byte) error { return nil }

func (b brokenReads) Get(*http.Request, string) ([]byte, error) {
	return b.stale, errors.New("timeout")
}

// Both calls to a manager come with the client's request, cookies included.
func TestASessionManagerSeesTheRequest(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	sessions := &recordingSessionManager{}
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, SessionManager: sessions})
	header := kdc.forge(t).header
	send(header, func(ctx *fasthttp.RequestCtx) {
		ctx.Request.Header.SetCookie("spnego-session", "opaque")
		ctx.SetRemoteAddr(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 40000})
	})
	require.Len(t, sessions.gets, 1)
	require.Len(t, sessions.news, 1)
	for _, seen := range []*http.Request{sessions.gets[0], sessions.news[0]} {
		cookie, err := seen.Cookie("spnego-session")
		require.NoError(t, err)
		require.Equal(t, "opaque", cookie.Value)
		require.Equal(t, header, seen.Header.Get(fiber.HeaderAuthorization))
		require.Equal(t, "192.0.2.7:40000", seen.RemoteAddr)
	}
	send("")
	require.Len(t, sessions.gets, 2)
	require.Empty(t, sessions.gets[1].Header, "nothing is made up that the client did not send")
}

// A line for each request that brings credentials, in the shape gokrb5 gave it.
func TestConfigLogSaysWhatBecameOfARequest(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var log bytes.Buffer
	sessions := &recordingSessionManager{}
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, SessionManager: sessions, Log: golog.New(&log, "", 0)})
	line := func(header string) string {
		log.Reset()
		send(header, func(ctx *fasthttp.RequestCtx) {
			ctx.SetRemoteAddr(&net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 40000})
		})
		return log.String()
	}
	require.Empty(t, line(""), "a request without credentials is not worth a line")
	require.Equal(t, "192.0.2.7:40000 - SPNEGO validation error: "+errNTLM.Error()+"\n",
		line(negotiateHeader([]byte("NTLMSSP\x00"))))

	accepted := line(kdc.forge(t).header)
	var identity credentials.Credentials
	require.NoError(t, identity.Unmarshal(sessions.stored))
	require.Equal(t, "192.0.2.7:40000 alice@"+testRealm+" - SPNEGO new session ("+identity.SessionID()+") created\n"+
		"192.0.2.7:40000 alice@"+testRealm+" - SPNEGO authentication succeeded\n", accepted)
	require.Equal(t, "192.0.2.7:40000 - SPNEGO request served under session "+identity.SessionID()+"\n", line(""))

	// The name is the client's KDC's to choose, and may not start a line here. Nor
	// may that of a Unix socket, which is the client's own choice.
	sessions.stored = nil
	log.Reset()
	send(negotiateHeader([]byte("NTLMSSP\x00")), func(ctx *fasthttp.RequestCtx) {
		ctx.SetRemoteAddr(&net.UnixAddr{Name: "/tmp/a\nroot", Net: "unix"})
	})
	require.Equal(t, `"/tmp/a\nroot" - SPNEGO validation error: `+errNTLM.Error()+"\n", log.String())
	forged := line(kdc.forge(t, func(f *forgery) {
		name := types.NewPrincipalName(1, "alice\nroot")
		f.enc.CName, f.authenticator.CName = name, name
	}).header)
	require.Contains(t, forged, `192.0.2.7:40000 "alice\nroot"@`+testRealm+" - SPNEGO authentication succeeded\n")
}

// slowSessions finds nothing, and takes long about it.
type slowSessions time.Duration

func (slowSessions) New(http.ResponseWriter, *http.Request, string, []byte) error { return nil }

func (s slowSessions) Get(*http.Request, string) ([]byte, error) {
	time.Sleep(time.Duration(s))
	return nil, nil
}

// Get may take long, and a replay held up there could outlast the memory of the
// request that it repeats. What counts is therefore the time after Get, which
// this client's clock is just not too far ahead of.
func TestARequestIsJudgedByTheTimeAfterTheSessionStore(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, SessionManager: slowSessions(100 * time.Millisecond)})
	made := time.Now().UTC().Add(defaultClockSkew + 50*time.Millisecond)
	requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
		f.authenticator.CTime, f.authenticator.Cusec = made, made.Nanosecond()/1000
	}).header), "alice@"+testRealm)
}
