package spnego

import (
	"testing"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/stretchr/testify/require"
)

// from puts the client in another realm, which reached this one through the
// realms given, without a KDC having checked the path.
func from(realm, through string) func(*forgery) {
	return func(f *forgery) {
		f.enc.CRealm, f.authenticator.CRealm = realm, realm
		f.enc.Transited = messages.TransitedEncoding{TRType: transitedDomainX500, Contents: []byte(through)}
	}
}

func TestAllowedRealms(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	for name, tc := range map[string]struct {
		allowed  []string
		client   string
		accepted bool
	}{
		"this realm by default":          {nil, testRealm, true},
		"another realm by default":       {nil, "PARTNER.TEST", true},
		"a realm on the list":            {[]string{testRealm, "PARTNER.TEST"}, "PARTNER.TEST", true},
		"a realm that is not":            {[]string{testRealm}, "PARTNER.TEST", false},
		"this realm when not on it":      {[]string{"PARTNER.TEST"}, testRealm, false},
		"realms differ in case, too":     {[]string{testRealm}, "example.test", false},
		"a realm below one on the list":  {[]string{testRealm}, "SALES.EXAMPLE.TEST", false},
		"an empty list, which is no one": {[]string{}, testRealm, false},
	} {
		t.Run(name, func(t *testing.T) {
			var reason error
			send := protectedApp(t, Config{
				KeytabLookup:  kdc.lookup,
				AllowedRealms: tc.allowed,
				OnReject:      func(_ fiber.Ctx, err error) { reason = err },
			})
			ctx := send(kdc.forge(t, from(tc.client, "")).header)
			if tc.accepted {
				requireAccepted(t, ctx, "alice@"+tc.client)
				return
			}
			requireRejected(t, ctx)
			var krbErr messages.KRBError
			require.ErrorAs(t, reason, &krbErr)
			require.Equal(t, errorcode.KRB_AP_PATH_NOT_ACCEPTED, krbErr.ErrorCode)
			require.Contains(t, krbErr.EText, tc.client)
		})
	}
}

// Sessions can outlive a restart, and with it the policy they began under.
func TestAllowedRealmsHoldForSessions(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	sessions := &recordingSessionManager{}
	cfg := Config{KeytabLookup: kdc.lookup, SessionManager: sessions}
	requireAccepted(t, protectedApp(t, cfg)(kdc.forge(t, from("PARTNER.TEST", "")).header), "alice@PARTNER.TEST")
	requireAccepted(t, protectedApp(t, cfg)(""), "alice@PARTNER.TEST")
	cfg.AllowedRealms = []string{testRealm}
	requireRejected(t, protectedApp(t, cfg)(""))
	cfg.AllowedRealms = []string{testRealm, "PARTNER.TEST"}
	requireAccepted(t, protectedApp(t, cfg)(""), "alice@PARTNER.TEST")
}

// The policy is what New was given, whatever becomes of the lists later.
func TestRealmListsAreCopied(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	allowed, transited := []string{"PARTNER.TEST"}, []string{"ROOT.TEST"}
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, AllowedRealms: allowed, TransitedRealms: transited})
	clear(allowed)
	clear(transited)
	requireAccepted(t, send(kdc.forge(t, from("PARTNER.TEST", "ROOT.TEST")).header), "alice@PARTNER.TEST")
}

// The root of an Active Directory forest need not lie on the way between two of
// its domains by name, and Windows leaves it to the service to know that.
func TestTransitedRealms(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var reason error
	send := func(trusted ...string) func(header string) bool {
		app := protectedApp(t, Config{
			KeytabLookup:    kdc.lookup,
			TransitedRealms: trusted,
			OnReject:        func(_ fiber.Ctx, err error) { reason = err },
		})
		return func(header string) bool { return app(header).Response.StatusCode() == fiber.StatusOK }
	}
	offPath := func() string { return kdc.forge(t, from("CONTOSO.TEST", "FOREST.CORP")).header }
	require.False(t, send()(offPath()))
	require.ErrorContains(t, reason, `"FOREST.CORP"`)
	require.ErrorContains(t, reason, "TransitedRealms", "the way out is part of the reason")
	require.False(t, send("OTHER.CORP")(offPath()))
	require.True(t, send("FOREST.CORP")(offPath()))
}

func TestRequireAES(t *testing.T) {
	for name, tc := range map[string]struct {
		service, session int32
		accepted         bool
	}{
		"AES with SHA-1":                    {etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.AES128_CTS_HMAC_SHA1_96, true},
		"AES with SHA-2":                    {etypeID.AES128_CTS_HMAC_SHA256_128, etypeID.AES256_CTS_HMAC_SHA384_192, true},
		"a ticket under RC4":                {etypeID.RC4_HMAC, etypeID.AES256_CTS_HMAC_SHA1_96, false},
		"a session key for RC4":             {etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.RC4_HMAC, false},
		"a session key for triple DES":      {etypeID.AES256_CTS_HMAC_SHA1_96, etypeID.DES3_CBC_SHA1_KD, false},
		"a session key of no type there is": {etypeID.AES256_CTS_HMAC_SHA1_96, 9999, false},
	} {
		t.Run(name, func(t *testing.T) {
			kdc := newTestKDC(t, tc.service)
			var reason error
			send := protectedApp(t, Config{
				KeytabLookup: kdc.lookup,
				RequireAES:   true,
				OnReject:     func(_ fiber.Ctx, err error) { reason = err },
			})
			ctx := send(kdc.forge(t, func(f *forgery) {
				if tc.session == 9999 {
					sealing := f.enc.Key
					f.enc.Key.KeyType, f.authenticatorKey = tc.session, &sealing
					return
				}
				f.enc.Key = newKey(t, tc.session)
			}).header)
			if tc.accepted {
				requireAccepted(t, ctx, "alice@"+testRealm)
				return
			}
			requireRejected(t, ctx)
			require.ErrorContains(t, reason, "RequireAES")
		})
	}
}

// A subkey is the client's choice, and all it does here is sign.
func TestRequireAESLeavesASubkeyBe(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, RequireAES: true})
	requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
		f.authenticator.SubKey = newKey(t, etypeID.RC4_HMAC)
	}).header), "alice@"+testRealm)
}
