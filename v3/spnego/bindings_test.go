package spnego

import (
	"encoding/binary"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
)

// bound is a client on a TLS channel with the given binding.
func bound(data string) func(*forgery) {
	return func(f *forgery) { f.bindings = bindingHash([]byte(data)) }
}

// bindingAware is a client that says it would have sent a binding if it had
// been on a TLS channel, as Windows and MIT Kerberos do: MS-KILE section 3.2.5.8.
func bindingAware(f *forgery) { withAPOptions(binary.LittleEndian.AppendUint32(nil, 0x4000))(f) }

func withAPOptions(options []byte) func(*forgery) {
	return func(f *forgery) {
		f.authenticator.AuthorizationData = append(f.authenticator.AuthorizationData, ifRelevant(f.tb,
			types.AuthorizationDataEntry{ADType: 141, ADData: []byte("something else")},
			types.AuthorizationDataEntry{ADType: 143, ADData: options}))
	}
}

func TestChannelBindings(t *testing.T) {
	const mine, renewed, other = "tls-server-end-point:mine", "tls-server-end-point:renewed", "tls-server-end-point:other"
	kdc := newTestKDC(t, testEtype)
	served := func(bindings ...string) func(fiber.Ctx) [][]byte {
		return func(fiber.Ctx) (data [][]byte) {
			for _, binding := range bindings {
				data = append(data, []byte(binding))
			}
			return data
		}
	}
	checked, required := Config{ChannelBindings: served(mine, renewed)}, Config{ChannelBindings: served(mine), RequireChannelBinding: true}
	unbound := func(*forgery) {}
	withoutChecksum := func(f *forgery) { f.checksum = &types.Checksum{} }

	const (
		accepted = ""
		missing  = "has no channel binding"
		foreign  = "is another endpoint's"
		unknown  = "the request's channel has none"
	)
	for name, tc := range map[string]struct {
		cfg    Config
		client []func(*forgery)
		reason string
	}{
		"this endpoint's":                         {checked, []func(*forgery){bound(mine)}, accepted},
		"this endpoint's other certificate":       {checked, []func(*forgery){bound(renewed)}, accepted},
		"this endpoint's, from an aware client":   {checked, []func(*forgery){bound(mine), bindingAware}, accepted},
		"another endpoint's":                      {checked, []func(*forgery){bound(other)}, foreign},
		"none":                                    {checked, []func(*forgery){unbound}, accepted},
		"none, without a GSS-API checksum":        {checked, []func(*forgery){withoutChecksum}, accepted},
		"none, from a client that knows of them":  {checked, []func(*forgery){bindingAware}, missing},
		"none, with other options":                {checked, []func(*forgery){withAPOptions([]byte{0, 0x80, 0, 0})}, accepted},
		"none, with options cut short":            {checked, []func(*forgery){withAPOptions([]byte{0, 0x40})}, accepted},
		"this endpoint's, required":               {required, []func(*forgery){bound(mine)}, accepted},
		"another endpoint's, required":            {required, []func(*forgery){bound(other)}, foreign},
		"none, required":                          {required, []func(*forgery){unbound}, missing},
		"none, without a GSS-API checksum either": {required, []func(*forgery){withoutChecksum}, missing},
		"any, on a channel that has none":         {Config{ChannelBindings: served()}, []func(*forgery){bound(other)}, accepted},
		"any, required on a channel without":      {Config{ChannelBindings: served(), RequireChannelBinding: true}, []func(*forgery){bound(mine)}, unknown},
		"any, when nobody checks":                 {Config{}, []func(*forgery){bound(other), bindingAware}, accepted},
	} {
		t.Run(name, func(t *testing.T) {
			var reason error
			tc.cfg.KeytabLookup = kdc.lookup
			tc.cfg.OnReject = func(_ fiber.Ctx, err error) { reason = err }
			ctx := protectedApp(t, tc.cfg)(kdc.forge(t, tc.client...).header)
			if tc.reason == accepted {
				requireAccepted(t, ctx, "alice@"+testRealm)
				return
			}
			requireRejected(t, ctx)
			var krbErr messages.KRBError
			require.ErrorAs(t, reason, &krbErr)
			require.Equal(t, errorcode.KRB_ERR_GENERIC, krbErr.ErrorCode)
			require.Contains(t, krbErr.EText, tc.reason)
		})
	}
}

// The last leg of a negotiation may bring no more than a MIC, and may come over
// another channel than the ticket did: a proxy may put requests that it received
// with TLS and without on one connection.
func TestTheLastLegIsHeldToItsOwnChannel(t *testing.T) {
	const mine, other = "tls-server-end-point:mine", "tls-server-end-point:other"
	kdc := newTestKDC(t, testEtype)
	plain, overTLS := [][]byte(nil), [][]byte{[]byte(mine)}
	for name, tc := range map[string]struct {
		client       func(*forgery)
		ticket, last [][]byte
		required     bool
		accepted     bool
	}{
		"this endpoint's, from here to TLS":     {client: bound(mine), last: overTLS, accepted: true},
		"another endpoint's, from here to TLS":  {client: bound(other), last: overTLS},
		"none, from here to TLS":                {client: bindingAware, last: overTLS},
		"this endpoint's, and back":             {client: bound(mine), ticket: overTLS, last: plain, accepted: true},
		"this endpoint's, required, and back":   {client: bound(mine), ticket: overTLS, last: plain, required: true},
		"this endpoint's, required, all of it":  {client: bound(mine), ticket: overTLS, last: overTLS, required: true, accepted: true},
		"another's, by a proxy that never says": {client: bound(other), accepted: true},
	} {
		t.Run(name, func(t *testing.T) {
			var channel [][]byte
			acceptor := newIsolatedAcceptor(Config{
				ChannelBindings:       func(fiber.Ctx) [][]byte { return channel },
				RequireChannelBinding: tc.required,
			})
			request := kdc.forge(t, ntlmFirst, askMutual, tc.client)
			leg := func(over [][]byte, header string) verdict {
				channel = over
				return kdc.judgeAt(t, acceptor, time.Now(), header)
			}
			require.Nil(t, leg(tc.ticket, request.opening(t)).identity)
			require.NoError(t, leg(tc.ticket, negotiateHeader(clientResp(t, request.mechToken, nil))).reason)
			last := leg(tc.last, negotiateHeader(clientResp(t, nil, clientMIC(t, request.subKey, request.mechTypes))))
			require.Equal(t, tc.accepted, last.identity != nil)
			require.Equal(t, tc.accepted, last.reason == nil)
		})
	}
}

// Whoever relays a ticket here may next try a service that does not check.
func TestARelayedAuthenticatorCountsAsUsed(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	relayed := kdc.forge(t, bound("tls-server-end-point:attacker"))
	checks := protectedApp(t, Config{
		KeytabLookup:    kdc.lookup,
		ChannelBindings: func(fiber.Ctx) [][]byte { return [][]byte{[]byte("tls-server-end-point:mine")} },
	})
	requireRejected(t, checks(relayed.header))
	requireRejected(t, protectedApp(t, Config{KeytabLookup: kdc.lookup})(relayed.header))
}

func TestRequiringChannelBindingsTakesSome(t *testing.T) {
	_, err := New(Config{KeytabLookup: newTestKDC(t, testEtype).lookup, RequireChannelBinding: true})
	require.ErrorIs(t, err, ErrConfigInvalidOfRequiredChannelBinding)
}
