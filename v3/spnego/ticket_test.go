package spnego

import (
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/goidentity/v6"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

// withLogonInfo puts a PAC with a user's groups in the ticket, as Active
// Directory does.
func withLogonInfo(tb testing.TB) func(*forgery) {
	tb.Helper()
	info := unhex(tb, testdata.MarshaledPAC_Kerb_Validation_Info)
	return withPAC(func(f *forgery) []byte {
		return f.kdc.signedPAC(tb, clientInfo("alice", f.enc.AuthTime), pacBuffer{pacLogonInfo, info})
	})
}

// Decoding a PAC takes gokrb5 thousands of allocations, and a browser presents
// the same ticket with every request for hours.
func TestATicketIsOpenedOnce(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	handler := protectedHandler(t, Config{KeytabLookup: kdc.lookup})
	first := kdc.forge(t, withLogonInfo(t))
	ctx := &fasthttp.RequestCtx{}
	require.Equal(t, fiber.StatusOK, benchmarkRequest(ctx, handler, first.header))

	const runs = 20
	headers := make(chan string, runs+1) // and one to warm up
	for range cap(headers) {
		headers <- kdc.forge(t, first.again).header
	}
	allocations := testing.AllocsPerRun(runs, func() {
		if status := benchmarkRequest(ctx, handler, <-headers); status != fiber.StatusOK {
			t.Error(status)
		}
	})
	require.Less(t, allocations, 200.0)
}

// What one request does to its identity stays with that request.
func TestIdentitiesFromOneTicketAreSeparate(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, OnSuccess: func(_ fiber.Ctx, identity goidentity.Identity) {
		creds := identity.(*credentials.Credentials)
		require.Equal(t, "testuser1", creds.UserName())
		require.Equal(t, []string{"alice"}, creds.CName().NameString)
		require.False(t, creds.Authorized("wheel"))
		ad := creds.GetADCredentials()
		require.Len(t, ad.GroupMembershipSIDs, 7)
		require.NotContains(t, ad.GroupMembershipSIDs, "wheel")

		ad.GroupMembershipSIDs[0] = "wheel"
		creds.CName().NameString[0] = "root"
		creds.AddAuthzAttribute("wheel")
		creds.SetUserName("root")
	}})
	request := kdc.forge(t, withLogonInfo(t))
	send(request.header)
	for range 2 {
		requireAccepted(t, send(kdc.forge(t, request.again).header), "root@"+testRealm)
	}
}

// Each request with a known ticket still has everything else to prove.
func TestAKnownTicketProvesNothingByItself(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	partner := newTestKDC(t, testEtype)
	partner.keytab.Entries[0].Principal.Realm = "PARTNER.TEST"
	partner.keytab.Entries[0].Key = newKey(t, testEtype)
	both := keytab.New()
	both.Entries = append(append(both.Entries, kdc.keytab.Entries...), partner.keytab.Entries...)

	var reason error
	send := protectedApp(t, Config{
		KeytabLookup: func() (*keytab.Keytab, error) { return both, nil },
		OnReject:     func(_ fiber.Ctx, err error) { reason = err },
	})
	request := kdc.forge(t)
	requireAccepted(t, send(request.header), "alice@"+testRealm)
	requireAccepted(t, send(kdc.forge(t, request.again).header), "alice@"+testRealm)

	stranger := newKey(t, testEtype)
	for name, tc := range map[string]struct {
		mutate func(*forgery)
		code   int32
	}{
		"the session key": {func(f *forgery) { f.authenticatorKey = &stranger }, errorcode.KRB_AP_ERR_BAD_INTEGRITY},
		"the name in it": {func(f *forgery) {
			f.authenticator.CName = types.NewPrincipalName(1, "bob")
		}, errorcode.KRB_AP_ERR_BADMATCH},
		"a good clock":         {func(f *forgery) { f.authenticator.CTime = f.authenticator.CTime.Add(-time.Hour) }, errorcode.KRB_AP_ERR_SKEW},
		"the same service":     {func(f *forgery) { f.sname.NameString = []string{"HTTP", "other.example.test"} }, errorcode.KRB_AP_ERR_NOKEY},
		"the same realm":       {func(f *forgery) { f.srealm = "PARTNER.TEST" }, errorcode.KRB_AP_ERR_BAD_INTEGRITY},
		"nothing user-to-user": {func(f *forgery) { f.apOptions = append(f.apOptions, flags.APOptionUseSessionKey) }, errorcode.KRB_AP_ERR_NO_TGT},
	} {
		requireRejected(t, send(kdc.forge(t, request.again, tc.mutate).header))
		var krbErr messages.KRBError
		require.ErrorAs(t, reason, &krbErr, name)
		require.Equal(t, tc.code, krbErr.ErrorCode, "%s: %v", name, reason)
	}
	requireRejected(t, send(request.header))
	require.ErrorContains(t, reason, "used before")
	requireAccepted(t, send(kdc.forge(t, request.again).header), "alice@"+testRealm)
}

// Taking a key out of the keytab ends the tickets under it.
func TestAKnownTicketNeedsItsKey(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	current := kdc.keytab
	send := protectedApp(t, Config{KeytabLookup: func() (*keytab.Keytab, error) { return current, nil }})
	request := kdc.forge(t)
	requireAccepted(t, send(request.header), "alice@"+testRealm)

	current = keytab.New()
	requireRejected(t, send(kdc.forge(t, request.again).header))

	replaced := kdc.keytab.Entries[0]
	replaced.Key = newKey(t, testEtype)
	current.Entries = append(current.Entries, replaced)
	requireRejected(t, send(kdc.forge(t, request.again).header))

	current = kdc.keytab
	requireAccepted(t, send(kdc.forge(t, request.again).header), "alice@"+testRealm)
}

// What a ticket is refused for the first time, it is refused for every time.
func TestARefusedTicketIsNotRemembered(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, AllowedRealms: []string{testRealm}})
	for name, mutate := range map[string]func(*forgery){
		"another realm's":   from("PARTNER.TEST", ""),
		"another client's":  withPAC(func(f *forgery) []byte { return kdc.signedPAC(t, clientInfo("bob", f.enc.AuthTime)) }),
		"past its end time": func(f *forgery) { f.enc.EndTime = f.enc.AuthTime.Add(-time.Hour) },
	} {
		t.Run(name, func(t *testing.T) {
			request := kdc.forge(t, mutate)
			requireRejected(t, send(request.header))
			requireRejected(t, send(kdc.forge(t, mutate, request.again).header))
		})
	}
}

func TestAKnownTicketExpires(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	acceptor := newIsolatedAcceptor(Config{})
	request := kdc.forge(t)
	require.NoError(t, kdc.judgeAt(t, acceptor, time.Now(), request.header).reason)
	later := time.Now().Add(2 * time.Hour)
	result := kdc.judgeAt(t, acceptor, later, kdc.forge(t, request.again, func(f *forgery) {
		f.authenticator.CTime = later.UTC().Truncate(time.Second)
	}).header)
	require.ErrorContains(t, result.reason, "good until")
	require.Nil(t, result.identity)
}
