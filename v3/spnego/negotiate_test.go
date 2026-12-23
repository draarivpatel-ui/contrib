package spnego

import (
	"bytes"
	"encoding/base64"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/gofiber/fiber/v3/middleware/adaptor"
	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

var oidNegoEx = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 30}

// ntlmFirst is a client that would rather speak NTLM. Its Kerberos token has to
// wait for the server to ask.
func ntlmFirst(f *forgery) {
	f.mechTypes = []asn1.ObjectIdentifier{oidNTLM, oidKRB5}
}

// opening is the client's first token with another mechanism's token in it.
func (f forged) opening(t *testing.T) string {
	t.Helper()
	var mechs []asn1.ObjectIdentifier
	_, err := asn1.Unmarshal(f.mechTypes, &mechs)
	require.NoError(t, err)
	return negotiateHeader(negTokenInit(t, mechs, []byte("NTLMSSP\x00"), nil))
}

// requireContinue checks a leg that asks the client for more.
func requireContinue(t *testing.T, ctx *fasthttp.RequestCtx, state spnego.NegState, mech asn1.ObjectIdentifier) spnego.NegTokenResp {
	t.Helper()
	requireRejected(t, ctx)
	resp := negTokenResp(t, ctx)
	require.Equal(t, state, spnego.NegState(resp.NegState))
	require.Equal(t, mech, resp.SupportedMech)
	return resp
}

// RFC 4178 section 5: Kerberos was not the client's first choice, so both sides
// have to show that nobody shortened the list on the way.
func TestNegotiatesKerberosAsASecondChoice(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	connect := protectedServer(t, Config{KeytabLookup: kdc.lookup})
	send := connect()
	request := kdc.forge(t, ntlmFirst)
	resp := requireContinue(t, send(request.opening(t)), spnego.NegStateRequestMIC, oidKRB5)
	require.Empty(t, resp.ResponseToken)
	require.Empty(t, resp.MechListMIC)

	mic := clientMIC(t, request.subKey, request.mechTypes)
	ctx := send(negotiateHeader(clientResp(t, request.mechToken, mic)))
	requireAccepted(t, ctx, "alice@"+testRealm)
	resp = negTokenResp(t, ctx)
	require.EqualValues(t, spnego.NegStateAcceptCompleted, resp.NegState)
	require.Empty(t, resp.SupportedMech, "RFC 4178 section 4.2.2: only in the first reply")
	require.Empty(t, resp.ResponseToken)
	requireServerMIC(t, request.subKey, request.mechTypes, resp.MechListMIC)
}

// The same with mutual authentication, which gives the server the last Kerberos
// token and so the client one more leg for its MIC.
func TestNegotiatesKerberosAsASecondChoiceWithMutualAuthentication(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	connect := protectedServer(t, Config{KeytabLookup: kdc.lookup})
	send := connect()
	request := kdc.forge(t, ntlmFirst, askMutual)
	requireContinue(t, send(request.opening(t)), spnego.NegStateRequestMIC, oidKRB5)

	resp := requireContinue(t, send(negotiateHeader(clientResp(t, request.mechToken, nil))), spnego.NegStateAcceptIncomplete, nil)
	requireAPRep(t, resp.ResponseToken, request)
	requireServerMIC(t, request.subKey, request.mechTypes, resp.MechListMIC)

	ctx := send(negotiateHeader(clientResp(t, nil, clientMIC(t, request.subKey, request.mechTypes))))
	requireAccepted(t, ctx, "alice@"+testRealm)
	require.Empty(t, wwwAuthenticate(ctx), "RFC 4178 section 5: the client already has everything")
}

// The session key signs when the client chose no subkey, RFC 4121 section 2.
func TestSignsWithTheSessionKeyWithoutASubkey(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	connect := protectedServer(t, Config{KeytabLookup: kdc.lookup})
	send := connect()
	request := kdc.forge(t, ntlmFirst, func(f *forgery) {
		f.authenticator.SubKey.KeyType, f.authenticator.SubKey.KeyValue = 0, nil
	})
	send(request.opening(t))
	mic := clientMIC(t, request.sessionKey, request.mechTypes)
	ctx := send(negotiateHeader(clientResp(t, request.mechToken, mic)))
	requireAccepted(t, ctx, "alice@"+testRealm)
	requireServerMIC(t, request.sessionKey, request.mechTypes, negTokenResp(t, ctx).MechListMIC)
}

// What the MIC is for: a list that reached the server without its first entry.
func TestRefusesAShortenedMechanismList(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	connect := protectedServer(t, Config{KeytabLookup: kdc.lookup})
	send := connect()
	sent := kdc.forge(t, func(f *forgery) { f.mechTypes = []asn1.ObjectIdentifier{oidNegoEx, oidNTLM, oidKRB5} })
	send(kdc.forge(t, ntlmFirst).opening(t))
	ctx := send(negotiateHeader(clientResp(t, sent.mechToken, clientMIC(t, sent.subKey, sent.mechTypes))))
	requireRejected(t, ctx)
	require.EqualValues(t, spnego.NegStateReject, negTokenResp(t, ctx).NegState)
}

// "If the mechListMIC is absent and required, the acceptor terminates": with
// the client sending the last Kerberos token, this was its chance.
func TestRefusesAMissingMIC(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	connect := protectedServer(t, Config{KeytabLookup: kdc.lookup})
	send := connect()
	request := kdc.forge(t, ntlmFirst)
	send(request.opening(t))
	ctx := send(negotiateHeader(clientResp(t, request.mechToken, nil)))
	requireRejected(t, ctx)
	require.EqualValues(t, spnego.NegStateReject, negTokenResp(t, ctx).NegState)
}

// The last leg carries nothing but a MIC, so everything rests on its being the
// right one, once, on the connection the ticket came in on.
func TestTheLastLegProvesPossessionOfTheKey(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	connect := protectedServer(t, Config{KeytabLookup: kdc.lookup})
	begin := func() (send func(string) *fasthttp.RequestCtx, mic string) {
		send = connect()
		request := kdc.forge(t, ntlmFirst, askMutual)
		send(request.opening(t))
		send(negotiateHeader(clientResp(t, request.mechToken, nil)))
		return send, negotiateHeader(clientResp(t, nil, clientMIC(t, request.subKey, request.mechTypes)))
	}

	send, mic := begin()
	requireRejected(t, connect()(mic))
	requireAccepted(t, send(mic), "alice@"+testRealm)
	requireRejected(t, send(mic))

	send, mic = begin()
	_, another := begin()
	requireRejected(t, send(another))
	requireRejected(t, send(mic))

	send, mic = begin()
	requireRejected(t, send(""))
	requireAccepted(t, send(mic), "alice@"+testRealm)

	// Tokens of an unknown kind start Kerberos over. If they kept the identity
	// waiting, a client could do so until long after its ticket had expired.
	send, mic = begin()
	unknown := kdc.forge(t, func(f *forgery) { f.mechTokenID = [2]byte{0x07, 0x07} })
	requireRejected(t, send(negotiateHeader(clientResp(t, unknown.mechToken, nil))))
	requireRejected(t, send(mic))
}

// Behind a proxy that puts several clients on one connection, a middleware may
// set the address of each. The MIC has to come from the one the ticket came from.
func TestTheLastLegComesFromTheSameAddress(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	client := &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7)}
	send := protectedServer(t, Config{KeytabLookup: kdc.lookup, Next: func(c fiber.Ctx) bool {
		c.RequestCtx().SetRemoteAddr(client)
		return false
	}})()
	request := kdc.forge(t, ntlmFirst, askMutual)
	send(request.opening(t))
	send(negotiateHeader(clientResp(t, request.mechToken, nil)))
	mic := negotiateHeader(clientResp(t, nil, clientMIC(t, request.subKey, request.mechTypes)))

	alice, other := client, &net.TCPAddr{IP: net.IPv4(192, 0, 2, 8)}
	client = other
	requireRejected(t, send(mic))
	client = alice
	requireAccepted(t, send(mic), "alice@"+testRealm)
}

// RFC 4178 section 5: "If the mechanism selected by the negotiation does not
// support integrity protection, then no mechlistMIC token is used." The client
// says so in the flags of its authenticator.
func TestExpectsNoMICWithoutIntegrityProtection(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	connect := protectedServer(t, Config{KeytabLookup: kdc.lookup})
	withoutIntegrity := func(f *forgery) { f.gssFlags &^= gssInteg }
	for _, mutate := range [][]func(*forgery){{ntlmFirst, withoutIntegrity}, {ntlmFirst, withoutIntegrity, askMutual}} {
		send := connect()
		request := kdc.forge(t, mutate...)
		requireContinue(t, send(request.opening(t)), spnego.NegStateRequestMIC, oidKRB5)
		ctx := send(negotiateHeader(clientResp(t, request.mechToken, nil)))
		requireAccepted(t, ctx, "alice@"+testRealm)
		resp := negTokenResp(t, ctx)
		require.EqualValues(t, spnego.NegStateAcceptCompleted, resp.NegState)
		require.Empty(t, resp.MechListMIC)
	}
}

// With Kerberos as the first choice a MIC is optional. One that is sent is
// checked all the same, and answered.
func TestChecksAnOptionalMIC(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	for _, mutate := range [][]func(*forgery){nil, {askMutual}} {
		request := kdc.forge(t, mutate...)
		sign := func(message []byte) string {
			return negotiateHeader(negTokenInit(t, []asn1.ObjectIdentifier{oidKRB5}, request.mechToken, clientMIC(t, request.subKey, message)))
		}
		ctx := send(sign(request.mechTypes))
		requireAccepted(t, ctx, "alice@"+testRealm)
		resp := negTokenResp(t, ctx)
		require.EqualValues(t, spnego.NegStateAcceptCompleted, resp.NegState)
		requireServerMIC(t, request.subKey, request.mechTypes, resp.MechListMIC)

		request = kdc.forge(t, mutate...)
		requireRejected(t, send(sign([]byte("another list"))))
	}
}

// RFC 8429 section 7 retires the MIC formats of RC4 and triple DES, so with
// their keys Kerberos can only be the first choice.
func TestCannotNegotiateWithLegacyKeys(t *testing.T) {
	kdc := newTestKDC(t, etypeID.RC4_HMAC)
	var reason error
	connect := protectedServer(t, Config{
		KeytabLookup: kdc.lookup,
		OnReject:     func(_ fiber.Ctx, err error) { reason = err },
	})
	for _, mutate := range [][]func(*forgery){{ntlmFirst}, {ntlmFirst, askMutual}} {
		send := connect()
		request := kdc.forge(t, mutate...)
		send(request.opening(t))
		requireRejected(t, send(negotiateHeader(clientResp(t, request.mechToken, clientMIC(t, request.subKey, request.mechTypes)))))
		require.ErrorIs(t, reason, errLegacyMIC)
	}
}

// RFC 4178 section 4.2.1: the token is optional, and a client that leaves it
// out is asked for it.
func TestAsksForATokenThatWasLeftOut(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	connect := protectedServer(t, Config{KeytabLookup: kdc.lookup})
	send := connect()
	ctx := send(kdc.forge(t, func(f *forgery) { f.noMechToken = true }).header)
	require.Equal(t, spnegoContinueNeeded, wwwAuthenticate(ctx))
	ctx = send(negotiateHeader(negTokenInit(t, []asn1.ObjectIdentifier{oidKRB5}, []byte{}, nil)))
	require.Equal(t, spnegoContinueNeeded, wwwAuthenticate(ctx), "an empty one is as good as none")

	request := kdc.forge(t, askMutual)
	ctx = send(negotiateHeader(clientResp(t, request.mechToken, nil)))
	requireAccepted(t, ctx, "alice@"+testRealm)
	resp := negTokenResp(t, ctx)
	require.EqualValues(t, spnego.NegStateAcceptCompleted, resp.NegState)
	require.Empty(t, resp.SupportedMech)
	requireAPRep(t, resp.ResponseToken, request)
	require.Empty(t, resp.MechListMIC, "neither side asked for one")
}

// A load balancer may deliver the second leg to a server that never saw the
// first. The Kerberos token stands by itself; a MIC over an unseen list does not.
func TestJudgesAFollowUpToAnotherServersNegotiation(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	request := kdc.forge(t)
	requireAccepted(t, send(negotiateHeader(clientResp(t, request.mechToken, nil))), "alice@"+testRealm)

	request = kdc.forge(t)
	mic := clientMIC(t, request.subKey, request.mechTypes)
	requireRejected(t, send(negotiateHeader(clientResp(t, request.mechToken, mic))))
	requireRejected(t, send(negotiateHeader(clientResp(t, nil, mic))))
	requireRejected(t, send(negotiateHeader(clientResp(t, nil, nil))))
}

// Windows lists its misspelt Kerberos first. RFC 4178 section 4.2.2: the answer
// names a mechanism from the list as the client spelt it.
func TestAnswersWithTheMechanismTheClientListed(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	windows := func(f *forgery) {
		f.mechTypes = []asn1.ObjectIdentifier{oidMSKRB5, oidKRB5, oidNegoEx, oidNTLM}
	}
	ctx := send(kdc.forge(t, windows).header)
	requireAccepted(t, ctx, "alice@"+testRealm)
	require.Equal(t, oidMSKRB5, negTokenResp(t, ctx).SupportedMech)

	request := kdc.forge(t, windows, askMutual)
	ctx = send(request.header)
	requireAccepted(t, ctx, "alice@"+testRealm)
	resp := negTokenResp(t, ctx)
	require.Equal(t, oidMSKRB5, resp.SupportedMech)
	requireAPRep(t, resp.ResponseToken, request)

	requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
		f.mechTypes, f.mechOID = []asn1.ObjectIdentifier{oidMSKRB5}, oidMSKRB5
	}).header), "alice@"+testRealm)
}

func TestRefusesAClientWithoutKerberos(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var reason error
	send := protectedApp(t, Config{
		KeytabLookup: kdc.lookup,
		OnReject:     func(_ fiber.Ctx, err error) { reason = err },
	})
	ctx := send(negotiateHeader(negTokenInit(t, []asn1.ObjectIdentifier{oidNTLM}, []byte("NTLMSSP\x00"), nil)))
	requireRejected(t, ctx)
	require.Equal(t, spnegoRejected, wwwAuthenticate(ctx))
	require.ErrorContains(t, reason, oidNTLM.String())

	// An identifier that ends in the middle of a number.
	mechs := explicit(t, 0, sequence(t, []byte{asn1.TagOID, 2, 0x2a, 0x86}))
	requireRejected(t, send(negotiateHeader(gssToken(t, oidSPNEGO, explicit(t, 0, sequence(t, mechs))))))
	require.ErrorContains(t, reason, "an unreadable list")
}

// A bare Kerberos token gets bare Kerberos back: its sender is not reading SPNEGO.
func TestAnswersARawKerberosTokenInKind(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	raw := func(f *forgery) { f.raw = true }
	token := func(ctx *fasthttp.RequestCtx) []byte {
		encoded, ok := bytes.CutPrefix([]byte(wwwAuthenticate(ctx)), []byte("Negotiate "))
		require.True(t, ok)
		token, err := base64.StdEncoding.DecodeString(string(encoded))
		require.NoError(t, err)
		return token
	}

	ctx := send(kdc.forge(t, raw).header)
	requireAccepted(t, ctx, "alice@"+testRealm)
	require.Empty(t, wwwAuthenticate(ctx), "nothing is owed without mutual authentication")

	request := kdc.forge(t, raw, askMutual)
	ctx = send(request.header)
	requireAccepted(t, ctx, "alice@"+testRealm)
	requireAPRep(t, token(ctx), request)

	expired := func(f *forgery) { f.enc.EndTime = time.Now().Add(-time.Hour) }
	ctx = send(kdc.forge(t, raw, expired).header)
	requireRejected(t, ctx)
	require.Equal(t, spnegoBareChallenge, wwwAuthenticate(ctx))

	ctx = send(kdc.forge(t, raw, expired, askMutual).header)
	requireRejected(t, ctx)
	krb5Message(t, token(ctx), [2]byte{0x03, 0x00})
}

// RFC 4121 section 4.1: a first token of an unknown kind is answered with a
// KRB_ERROR and the exchange goes on.
func TestAsksAgainAfterAnUnknownTokenID(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	unauthorized := false
	connect := protectedServer(t, Config{
		KeytabLookup: kdc.lookup,
		Unauthorized: func(c fiber.Ctx) error { unauthorized = true; return c.SendStatus(fiber.StatusUnauthorized) },
	})
	send := connect()
	ctx := send(kdc.forge(t, func(f *forgery) { f.mechTokenID = [2]byte{0x07, 0x07} }).header)
	requireContinue(t, ctx, spnego.NegStateAcceptIncomplete, oidKRB5)
	krbErr := krbError(t, ctx)
	require.Equal(t, errorcode.KRB_AP_ERR_MSG_TYPE, krbErr.ErrorCode)
	require.Empty(t, krbErr.Realm, "whoever sent this has not said which service it wants")
	require.False(t, unauthorized)

	request := kdc.forge(t)
	requireAccepted(t, send(negotiateHeader(clientResp(t, request.mechToken, nil))), "alice@"+testRealm)

	// What was settled before stays settled: that a MIC is due, and over what.
	goOn := func(mic func(forged) []byte) *fasthttp.RequestCtx {
		send, request := connect(), kdc.forge(t, ntlmFirst)
		send(request.opening(t))
		unknown := kdc.forge(t, func(f *forgery) { f.mechTokenID = [2]byte{0x07, 0x07} })
		requireContinue(t, send(negotiateHeader(clientResp(t, unknown.mechToken, nil))), spnego.NegStateAcceptIncomplete, nil)
		return send(negotiateHeader(clientResp(t, request.mechToken, mic(request))))
	}
	requireAccepted(t, goOn(func(r forged) []byte { return clientMIC(t, r.subKey, r.mechTypes) }), "alice@"+testRealm)
	require.False(t, unauthorized)
	requireRejected(t, goOn(func(forged) []byte { return nil }))
	require.True(t, unauthorized)
}

// A proxy may send several clients' requests over one connection, RFC 4559
// section 6. One that is half way through does not get to speak for the next.
func TestClientsOnOneConnectionStayApart(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	connect := protectedServer(t, Config{KeytabLookup: kdc.lookup})
	send := connect()
	alice := kdc.forge(t, ntlmFirst, askMutual)
	send(alice.opening(t))
	requireContinue(t, send(negotiateHeader(clientResp(t, alice.mechToken, nil))), spnego.NegStateAcceptIncomplete, nil)

	bob := kdc.forge(t, ntlmFirst, func(f *forgery) {
		name := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "bob")
		f.enc.CName, f.authenticator.CName = name, name
	})
	requireAccepted(t, send(negotiateHeader(clientResp(t, bob.mechToken, clientMIC(t, bob.subKey, bob.mechTypes)))), "bob@"+testRealm)
	requireRejected(t, send(""))
}

// net/http does not number its connections, so through Fiber's adaptor only the
// address tells one client from another.
func TestClientsBehindAnAdaptorStayApart(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	middleware, err := New(Config{KeytabLookup: kdc.lookup})
	require.NoError(t, err)
	app := fiber.New()
	app.Get("/", middleware, func(c fiber.Ctx) error { return c.SendString("authenticated") })
	server := httptest.NewServer(adaptor.FiberApp(app))
	t.Cleanup(server.Close)

	connect := func() func(header string) int {
		client := &http.Client{Transport: &http.Transport{}}
		t.Cleanup(client.CloseIdleConnections)
		return func(header string) int {
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			require.NoError(t, err)
			request.Header.Set(fiber.HeaderAuthorization, header)
			response, err := client.Do(request)
			require.NoError(t, err)
			_, err = io.Copy(io.Discard, response.Body) // or the connection is not used again
			require.NoError(t, err)
			require.NoError(t, response.Body.Close())
			return response.StatusCode
		}
	}
	signed := func() string {
		request := kdc.forge(t, ntlmFirst)
		return negotiateHeader(clientResp(t, request.mechToken, clientMIC(t, request.subKey, request.mechTypes)))
	}
	first, second := connect(), connect()
	require.Equal(t, fiber.StatusUnauthorized, first(kdc.forge(t, ntlmFirst).opening(t)))
	require.Equal(t, fiber.StatusUnauthorized, second(signed()), "it has begun no negotiation")
	require.Equal(t, fiber.StatusOK, first(signed()))
}

// RFC 4178 sections 4.2.1 and 4.2.2: reqFlags are ignored, and so are fields
// from a future version of the protocol.
func TestIgnoresFieldsItHasNoUseFor(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	future := explicit(t, 9, marshal(t, []byte("from the future")))
	request := kdc.forge(t)
	requireAccepted(t, send(negotiateHeader(gssToken(t, oidSPNEGO, explicit(t, 0, sequence(t,
		explicit(t, 0, request.mechTypes),
		explicit(t, 1, marshal(t, asn1.BitString{Bytes: []byte{0x40}, BitLength: 7})),
		explicit(t, 2, marshal(t, request.mechToken)),
		future,
	))))), "alice@"+testRealm)

	request = kdc.forge(t)
	requireAccepted(t, send(negotiateHeader(explicit(t, 1, sequence(t,
		explicit(t, 0, marshal(t, asn1.Enumerated(spnego.NegStateAcceptIncomplete))),
		explicit(t, 1, marshal(t, oidKRB5)),
		explicit(t, 2, marshal(t, request.mechToken)),
		future,
	)))), "alice@"+testRealm)
}

// Tokens that are not SPNEGO get the answer they always have: the mechanism
// this service speaks, and no word to Unauthorized.
func TestAsksAgainWhenATokenCannotBeRead(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	unauthorized := false
	var reason error
	send := protectedApp(t, Config{
		KeytabLookup: kdc.lookup,
		Unauthorized: func(c fiber.Ctx) error { unauthorized = true; return c.SendStatus(fiber.StatusUnauthorized) },
		OnReject:     func(_ fiber.Ctx, err error) { reason = err },
	})
	request := kdc.forge(t)
	for name, header := range map[string]string{
		"not base64":              "Negotiate !!!!",
		"base64 up to a point":    request.header + "!",
		"not a token":             negotiateHeader([]byte("hello")),
		"NTLM":                    negotiateHeader([]byte("NTLMSSP\x00\x01\x00\x00\x00")),
		"another GSS mechanism":   negotiateHeader(gssToken(t, oidNTLM, []byte("hello"))),
		"SPNEGO without a choice": negotiateHeader(gssToken(t, oidSPNEGO, nil)),
		"cut short":               negotiateHeader(request.token[:len(request.token)-1]),
		"with something after it": negotiateHeader(append(bytes.Clone(request.token), 0)),
		"a follow-up of nothing":  negotiateHeader(explicit(t, 1, []byte("hello"))),
	} {
		unauthorized, reason = false, nil
		ctx := send(header)
		requireRejected(t, ctx)
		require.Equal(t, spnegoContinueNeeded, wwwAuthenticate(ctx), name)
		require.False(t, unauthorized, name)
		require.Error(t, reason, name)
	}
	requireAccepted(t, send(request.header), "alice@"+testRealm)
}

// A Kerberos token inside SPNEGO that is anything else.
func TestRefusesAMechanismTokenThatIsNotKerberos(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	for name, token := range map[string][]byte{
		"text":                  []byte("hello"),
		"another mechanism's":   gssToken(t, oidNTLM, []byte("hello")),
		"no message after it":   gssToken(t, oidKRB5, nil),
		"SPNEGO within SPNEGO":  kdc.forge(t).token,
		"a message type of one": gssToken(t, oidKRB5, []byte{1}),
	} {
		ctx := send(negotiateHeader(negTokenInit(t, []asn1.ObjectIdentifier{oidKRB5}, token, nil)))
		requireRejected(t, ctx)
		require.Equal(t, spnegoRejected, wwwAuthenticate(ctx), name)
	}
}

// What a client says of itself is remembered between two legs, or ends up in the
// log, so there is a limit to how much it may say.
func TestRefusesAnEndlessMechanismList(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var reason error
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, OnReject: func(_ fiber.Ctx, err error) { reason = err }})
	for _, first := range []asn1.ObjectIdentifier{oidKRB5, oidNTLM} {
		ctx := send(kdc.forge(t, func(f *forgery) {
			f.mechTypes = []asn1.ObjectIdentifier{first}
			for i := range 100 {
				f.mechTypes = append(f.mechTypes, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, i})
			}
		}).header)
		requireRejected(t, ctx)
		require.Equal(t, spnegoRejected, wwwAuthenticate(ctx))
		require.Less(t, len(reason.Error()), 100)
	}
}

// A subkey that cannot sign is found out only once a MIC is due.
func TestRefusesASubkeyThatCannotSign(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var reason error
	connect := protectedServer(t, Config{
		KeytabLookup: kdc.lookup,
		OnReject:     func(_ fiber.Ctx, err error) { reason = err },
	})
	send := connect()
	request := kdc.forge(t, ntlmFirst, askMutual, func(f *forgery) {
		f.authenticator.SubKey.KeyValue = f.authenticator.SubKey.KeyValue[:5]
	})
	send(request.opening(t))
	requireRejected(t, send(negotiateHeader(clientResp(t, request.mechToken, nil))))
	require.ErrorContains(t, reason, "5-byte key")
}

// A negotiation left lying is forgotten, and its MIC with it.
func TestForgetsAnUnfinishedNegotiation(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	acceptor := newIsolatedAcceptor(Config{})
	now := time.Now()
	for wait, forgotten := range map[time.Duration]bool{pendingTimeout - time.Second: false, pendingTimeout + time.Second: true} {
		request := kdc.forge(t, ntlmFirst)
		kdc.judgeAt(t, acceptor, now, request.opening(t))
		mic := clientMIC(t, request.subKey, request.mechTypes)
		result := kdc.judgeAt(t, acceptor, now.Add(wait), negotiateHeader(clientResp(t, request.mechToken, mic)))
		if forgotten {
			require.ErrorIs(t, result.reason, errUnexpectedMIC)
			require.Nil(t, result.identity)
		} else {
			require.NoError(t, result.reason)
			require.NotNil(t, result.identity)
		}
	}
}

// RFC 9110 section 11.6.2 has one Authorization field in a request. With two, a
// proxy in front may have judged the other one.
func TestRefusesTwoSetsOfCredentials(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var reason error
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, OnReject: func(_ fiber.Ctx, err error) { reason = err }})
	ctx := send(kdc.forge(t).header, func(ctx *fasthttp.RequestCtx) {
		ctx.Request.Header.Add(fiber.HeaderAuthorization, "Basic YWxpY2U6c2VjcmV0")
	})
	requireRejected(t, ctx)
	require.Equal(t, spnegoRejected, wwwAuthenticate(ctx))
	require.ErrorIs(t, reason, errTwoCredentials)
}

// RFC 9110 section 11.6.1 lets a 401 offer several schemes, and another
// middleware may have offered its own before this one.
func TestLeavesOtherChallengesInPlace(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	ctx := send("", func(ctx *fasthttp.RequestCtx) {
		ctx.Response.Header.Add(fiber.HeaderWWWAuthenticate, `Basic realm="files"`)
	})
	var challenges []string
	for _, challenge := range ctx.Response.Header.PeekAll(fiber.HeaderWWWAuthenticate) {
		challenges = append(challenges, string(challenge))
	}
	require.Equal(t, []string{`Basic realm="files"`, spnegoBareChallenge}, challenges)
}

// RFC 9110 section 5.1 has field names match in any case, and an application can
// have Fiber leave them as they were sent: from HTTP/2, that is in lower case.
func TestFieldNamesMatchInAnyCase(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	middleware, err := New(Config{KeytabLookup: kdc.lookup})
	require.NoError(t, err)
	app := fiber.New(fiber.Config{DisableHeaderNormalizing: true})
	app.Get("/", middleware, func(c fiber.Ctx) error { return c.SendString("authenticated") })

	status := func(fields http.Header) int {
		request := httptest.NewRequest(fiber.MethodGet, "/", nil)
		maps.Copy(request.Header, fields)
		response, err := app.Test(request)
		require.NoError(t, err)
		require.NoError(t, response.Body.Close())
		return response.StatusCode
	}
	for _, name := range []string{"Authorization", "authorization", "AUTHORIZATION"} {
		require.Equal(t, fiber.StatusOK, status(http.Header{name: {kdc.forge(t).header}}), name)
	}
	for _, other := range []string{"Basic YWxpY2U6c2VjcmV0", ""} {
		require.Equal(t, fiber.StatusUnauthorized, status(http.Header{
			"Authorization": {kdc.forge(t).header},
			"authorization": {other},
		}), "a second field of %q", other)
	}
}

// queryCtx is an application's own context, which finds the credentials
// elsewhere: a browser cannot send Authorization when it opens a WebSocket.
type queryCtx struct{ fiber.Ctx }

func (c queryCtx) Get(key string, defaultValue ...string) string {
	if key == fiber.HeaderAuthorization {
		return c.Query("credentials")
	}
	return c.Ctx.Get(key, defaultValue...)
}

func TestReadsCredentialsThroughTheContext(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	middleware, err := New(Config{KeytabLookup: kdc.lookup})
	require.NoError(t, err)
	app := fiber.New()
	app.Get("/", func(c fiber.Ctx) error { return middleware(queryCtx{c}) }, func(c fiber.Ctx) error {
		return c.SendString("authenticated")
	})
	response, err := app.Test(httptest.NewRequest(fiber.MethodGet, "/?credentials="+url.QueryEscape(kdc.forge(t).header), nil))
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, fiber.StatusOK, response.StatusCode)
}

func TestChallengesOtherSchemes(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	for _, header := range []string{"", "Negotiate", "Negotiate ", "Basic YWxpY2U6c2VjcmV0", "Negotiated abcd", "Bearer Negotiate"} {
		ctx := send(header)
		requireRejected(t, ctx)
		require.Equal(t, spnegoBareChallenge, wwwAuthenticate(ctx), "%q", header)
	}
}
