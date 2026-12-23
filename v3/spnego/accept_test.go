package spnego

import (
	"bytes"
	"encoding/base64"
	golog "log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/goidentity/v6"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/addrtype"
	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/spnego"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

func requireAccepted(t *testing.T, ctx *fasthttp.RequestCtx, identity string) {
	t.Helper()
	require.Equal(t, fiber.StatusOK, ctx.Response.StatusCode())
	require.Equal(t, identity, string(ctx.Response.Body()))
}

func requireRejected(t *testing.T, ctx *fasthttp.RequestCtx) {
	t.Helper()
	require.Equal(t, fiber.StatusUnauthorized, ctx.Response.StatusCode())
	require.True(t, strings.HasPrefix(wwwAuthenticate(ctx), "Negotiate"),
		"RFC 9110 section 11.6.1: a 401 carries at least one challenge")
}

func wwwAuthenticate(ctx *fasthttp.RequestCtx) string {
	return string(ctx.Response.Header.Peek(fiber.HeaderWWWAuthenticate))
}

// negTokenResp decodes the SPNEGO reply the client was sent.
func negTokenResp(t *testing.T, ctx *fasthttp.RequestCtx) spnego.NegTokenResp {
	t.Helper()
	encoded, ok := strings.CutPrefix(wwwAuthenticate(ctx), "Negotiate ")
	require.True(t, ok, "expected a reply token, got %q", wwwAuthenticate(ctx))
	raw, err := base64.StdEncoding.DecodeString(encoded)
	require.NoError(t, err)
	var resp spnego.NegTokenResp
	require.NoError(t, resp.Unmarshal(raw))
	return resp
}

// What a client without a ticket sees has been the same since the first release:
// text that no browser takes for a page.
func TestA401IsPlainText(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	for _, header := range []string{"", "Negotiate !!!!", kdc.forge(t, func(f *forgery) { f.kvno = 9 }).header} {
		ctx := send(header, func(ctx *fasthttp.RequestCtx) {
			ctx.Response.Header.SetContentType("text/html") // by a middleware before this one
		})
		requireRejected(t, ctx)
		require.Equal(t, "Unauthorised.\n\n", string(ctx.Response.Body()))
		require.Equal(t, "text/plain; charset=utf-8", string(ctx.Response.Header.ContentType()))
		require.Equal(t, "nosniff", string(ctx.Response.Header.Peek(fiber.HeaderXContentTypeOptions)))
	}
}

func TestAcceptsAnHonestTicket(t *testing.T) {
	for _, etype := range allEtypes {
		kdc := newTestKDC(t, etype)
		send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
		requireAccepted(t, send(kdc.forge(t).header), "alice@"+testRealm)
	}
}

// RFC 4120 section 3.2.3: the name and the realm of the client are both
// compared, or a client in a trusted realm could claim to be from another.
func TestRefusesAClientClaimingAnotherRealm(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	requireRejected(t, send(kdc.forge(t, func(f *forgery) {
		f.enc.CRealm = "PARTNER.TEST"
		f.authenticator.CRealm = testRealm
	}).header))
}

func TestRefusesAClientClaimingAnotherName(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	requireRejected(t, send(kdc.forge(t, func(f *forgery) {
		f.authenticator.CName = types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "administrator")
	}).header))
}

func TestRefusesAReplay(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	header := kdc.forge(t).header
	requireAccepted(t, send(header), "alice@"+testRealm)
	requireRejected(t, send(header))
}

// The ticket's service name travels in the clear, so a replay cache keyed on it
// is evaded by rewriting it to any other name the same key answers to.
func TestRefusesAReplayUnderAnotherServiceName(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	kdc.alias("HTTP", "www.example.test")
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	captured := kdc.forge(t)
	requireAccepted(t, send(captured.header), "alice@"+testRealm)

	// Same length, so the rewrite needs no key and disturbs no DER length.
	renamed := bytes.Replace(captured.token, []byte("sso.example.test"), []byte("www.example.test"), 1)
	require.NotEqual(t, captured.token, renamed)
	requireRejected(t, send(negotiateHeader(renamed)))
}

func TestAcceptsOneOfManyConcurrentReplays(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	const attempts = 32
	for range 20 {
		header := kdc.forge(t).header
		var accepted atomic.Int32
		var ready, done sync.WaitGroup
		start := make(chan struct{})
		ready.Add(attempts)
		for range attempts {
			done.Go(func() {
				ready.Done()
				<-start
				if send(header).Response.StatusCode() == fiber.StatusOK {
					accepted.Add(1)
				}
			})
		}
		ready.Wait()
		close(start)
		done.Wait()
		require.EqualValues(t, 1, accepted.Load(), "an authenticator is good for one request")
	}
}

// RFC 4120 section 3.2.4: a client that asked for mutual authentication is owed
// an AP-REP carrying its own timestamp back, sealed with the session key.
func TestProvesTheServerToAClientThatAsks(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	request := kdc.forge(t, askMutual)
	ctx := send(request.header)
	requireAccepted(t, ctx, "alice@"+testRealm)

	resp := negTokenResp(t, ctx)
	require.EqualValues(t, spnego.NegStateAcceptCompleted, resp.NegState)
	require.NotEmpty(t, resp.ResponseToken, "no AP-REP: the client cannot tell this server from an impostor")
	requireAPRep(t, resp.ResponseToken, request)
}

// krb5Message unwraps a KRB5 context token, checking its framing and TOK_ID.
func krb5Message(t *testing.T, token []byte, tokenID [2]byte) []byte {
	t.Helper()
	var framed asn1.RawValue
	rest, err := asn1.Unmarshal(token, &framed)
	require.NoError(t, err)
	require.Empty(t, rest)
	require.Equal(t, asn1.ClassApplication, framed.Class)
	var mech asn1.ObjectIdentifier
	inner, err := asn1.Unmarshal(framed.Bytes, &mech)
	require.NoError(t, err)
	require.True(t, mech.Equal(oidKRB5), "RFC 4121 section 4.1 frames every context token with the mechanism")
	require.Equal(t, tokenID[:], inner[:2])
	return inner[2:]
}

// krbError is the KRB_ERROR a refused client was sent.
func krbError(t *testing.T, ctx *fasthttp.RequestCtx) messages.KRBError {
	t.Helper()
	var krbErr messages.KRBError
	require.NoError(t, krbErr.Unmarshal(krb5Message(t, negTokenResp(t, ctx).ResponseToken, [2]byte{0x03, 0x00})))
	return krbErr
}

// requireAPRep checks a KRB5 AP-REP token the way a client does.
func requireAPRep(t *testing.T, token []byte, request forged) {
	t.Helper()
	var rep messages.APRep
	require.NoError(t, rep.Unmarshal(krb5Message(t, token, [2]byte{0x02, 0x00})))
	plain, err := crypto.DecryptEncPart(rep.EncPart, request.sessionKey, keyusage.AP_REP_ENCPART)
	require.NoError(t, err)
	var part messages.EncAPRepPart
	require.NoError(t, part.Unmarshal(plain))
	require.True(t, part.CTime.Equal(request.ctime.Truncate(time.Second)), "the client's own ctime comes back")
	require.Equal(t, request.cusec, part.Cusec, "and its cusec")
}

// RFC 9110 section 11.1: the scheme is a case-insensitive token, and section
// 11.4 allows more than one space after it.
func TestReadsTheSchemeAsHTTPDefinesIt(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	for _, scheme := range []string{"Negotiate ", "negotiate ", "NEGOTIATE ", "Negotiate   "} {
		_, token, _ := strings.Cut(kdc.forge(t).header, " ")
		requireAccepted(t, send(scheme+token), "alice@"+testRealm)
	}
}

// RFC 4178 section 4.2.1 calls for one or more mechanisms. Reachable without
// credentials, so it must be the client's failure and not this server's.
func TestRefusesAnEmptyMechanismList(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var internal error
	send := protectedApp(t, Config{
		KeytabLookup: kdc.lookup,
		OnError:      func(_ fiber.Ctx, err error) { internal = err },
	})
	token := negTokenInit(t, []asn1.ObjectIdentifier{}, nil, nil)
	requireRejected(t, send(negotiateHeader(token)))
	require.NoError(t, internal)
}

// MIT krb5 1.20 and later put a PAC in every ticket that names the client and
// carries no logon information.
func TestAcceptsAPACWithoutLogonInformation(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	requireAccepted(t, send(kdc.forge(t, withPAC(func(f *forgery) []byte {
		return f.kdc.signedPAC(t, clientInfo("alice", f.enc.AuthTime))
	})).header), "alice@"+testRealm)
}

func withPAC(build func(*forgery) []byte) func(*forgery) {
	return func(f *forgery) {
		f.enc.AuthorizationData = types.AuthorizationData{
			ifRelevant(f.tb, types.AuthorizationDataEntry{ADType: adtype.ADWin2KPAC, ADData: build(f)}),
		}
	}
}

// RFC 4120 section 5.2.6: authorization data restricts a ticket, so an element
// this service does not understand means the ticket cannot be honoured.
func TestRefusesUnknownCriticalAuthorizationData(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	unknown := types.AuthorizationDataEntry{ADType: 9999, ADData: []byte("only on Tuesdays")}
	requireRejected(t, send(kdc.forge(t, func(f *forgery) {
		f.enc.AuthorizationData = types.AuthorizationData{unknown}
	}).header))
	requireRejected(t, send(kdc.forge(t, func(f *forgery) {
		f.authenticator.AuthorizationData = types.AuthorizationData{unknown}
	}).header))
	requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
		f.enc.AuthorizationData = types.AuthorizationData{ifRelevant(t, unknown)}
	}).header), "alice@"+testRealm)
}

// RFC 4120 section 2.7: a server that is not told the KDC vetted the realms a
// ticket passed through has to vet them itself.
func TestRefusesATicketThroughAnUnexpectedRealm(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	crossRealm := func(transited string, checked bool) func(*forgery) {
		return func(f *forgery) {
			f.enc.CRealm = "SALES.EXAMPLE.TEST"
			f.authenticator.CRealm = "SALES.EXAMPLE.TEST"
			f.enc.Transited = messages.TransitedEncoding{TRType: 1, Contents: []byte(transited)}
			if checked {
				types.SetFlag(&f.enc.Flags, flags.TransitedPolicyChecked)
			}
		}
	}
	requireRejected(t, send(kdc.forge(t, crossRealm("ROGUE.TEST", false)).header))
	requireAccepted(t, send(kdc.forge(t, crossRealm("ROGUE.TEST", true)).header), "alice@SALES.EXAMPLE.TEST")
	requireAccepted(t, send(kdc.forge(t, crossRealm("", false)).header), "alice@SALES.EXAMPLE.TEST")
	requireAccepted(t, send(kdc.forge(t, crossRealm("", false), func(f *forgery) {
		f.enc.CRealm, f.authenticator.CRealm = "EU.SALES.EXAMPLE.TEST", "EU.SALES.EXAMPLE.TEST"
		f.enc.Transited.Contents = []byte("SALES.EXAMPLE.TEST")
	}).header), "alice@EU.SALES.EXAMPLE.TEST")
}

// RFC 8062: anyone at all can get an anonymous ticket from a KDC that issues
// them, and this middleware vouches for who a client is.
func TestRefusesAnAnonymousTicket(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var reason error
	send := protectedApp(t, Config{
		KeytabLookup: kdc.lookup,
		OnReject:     func(_ fiber.Ctx, err error) { reason = err },
	})
	requireRejected(t, send(kdc.forge(t, func(f *forgery) {
		anonymous := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "WELLKNOWN/ANONYMOUS")
		f.enc.CName, f.authenticator.CName = anonymous, anonymous
		types.SetFlag(&f.enc.Flags, 16)
	}).header))
	require.ErrorContains(t, reason, "anonymous")
}

// The checks of RFC 4120 section 3.2.3, each under the error it names. A client
// that asked for mutual authentication is told which it was.
func TestRefusalsNameTheirReason(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	impostor := newTestKDC(t, testEtype)
	impostor.keytab.Entries[0].Key = newKey(t, testEtype)
	anotherKey := newKey(t, testEtype)
	unknown := types.AuthorizationDataEntry{ADType: 9999, ADData: []byte("only on Tuesdays")}
	now := time.Now().UTC()

	for name, tc := range map[string]struct {
		mutate func(*forgery)
		cfg    Config
		code   int32
	}{
		"another message type":            {mutate: func(f *forgery) { f.msgType = msgtype.KRB_AP_REP }, code: errorcode.KRB_AP_ERR_MSG_TYPE},
		"another protocol version":        {mutate: func(f *forgery) { f.version = 4 }, code: errorcode.KRB_AP_ERR_BADVERSION},
		"another ticket version":          {mutate: func(f *forgery) { f.ticketVersion = 4 }, code: errorcode.KRB_AP_ERR_BADVERSION},
		"another authenticator version":   {mutate: func(f *forgery) { f.authenticator.AVNO = 4 }, code: errorcode.KRB_AP_ERR_BADVERSION},
		"user to user":                    {mutate: func(f *forgery) { f.apOptions = append(f.apOptions, flags.APOptionUseSessionKey) }, code: errorcode.KRB_AP_ERR_NO_TGT},
		"a service not in the keytab":     {mutate: func(f *forgery) { f.sname.NameString = []string{"HTTP", "other.example.test"} }, code: errorcode.KRB_AP_ERR_NOKEY},
		"a realm not in the keytab":       {mutate: func(f *forgery) { f.srealm = "OTHER.TEST" }, code: errorcode.KRB_AP_ERR_NOKEY},
		"a key version not in the keytab": {mutate: func(f *forgery) { f.kvno = testKVNO + 1 }, code: errorcode.KRB_AP_ERR_BADKEYVER},
		"a ticket sealed by another":      {mutate: func(f *forgery) { f.kdc = impostor }, code: errorcode.KRB_AP_ERR_BAD_INTEGRITY},
		"an authenticator by another":     {mutate: func(f *forgery) { f.authenticatorKey = &anotherKey }, code: errorcode.KRB_AP_ERR_BAD_INTEGRITY},
		"another client name":             {mutate: func(f *forgery) { f.authenticator.CName.NameString = []string{"root"} }, code: errorcode.KRB_AP_ERR_BADMATCH},
		"another client realm":            {mutate: func(f *forgery) { f.authenticator.CRealm = "OTHER.TEST" }, code: errorcode.KRB_AP_ERR_BADMATCH},
		"a ticket for another address": {mutate: func(f *forgery) {
			f.enc.CAddr = types.HostAddresses{{AddrType: addrtype.IPv4, Address: []byte{192, 0, 2, 1}}}
		}, code: errorcode.KRB_AP_ERR_BADADDR},
		"no address when one is required": {cfg: Config{RequireHostAddress: true}, code: errorcode.KRB_AP_ERR_BADADDR},
		"only a NetBIOS name when an address is required": {cfg: Config{RequireHostAddress: true}, mutate: func(f *forgery) {
			f.enc.CAddr = types.HostAddresses{netBIOSName}
		}, code: errorcode.KRB_AP_ERR_BADADDR},
		"a NetBIOS name and another address": {mutate: func(f *forgery) {
			f.enc.CAddr = types.HostAddresses{netBIOSName, {AddrType: addrtype.IPv4, Address: []byte{192, 0, 2, 1}}}
		}, code: errorcode.KRB_AP_ERR_BADADDR},
		"a slow clock": {mutate: func(f *forgery) { f.authenticator.CTime = now.Add(-6 * time.Minute) }, code: errorcode.KRB_AP_ERR_SKEW},
		"a fast clock": {mutate: func(f *forgery) { f.authenticator.CTime = now.Add(6 * time.Minute) }, code: errorcode.KRB_AP_ERR_SKEW},
		"a clock off by more than allowed": {
			cfg:    Config{MaxClockSkew: time.Minute},
			mutate: func(f *forgery) { f.authenticator.CTime = now.Add(-2 * time.Minute) }, code: errorcode.KRB_AP_ERR_SKEW,
		},
		"more microseconds than a second": {mutate: func(f *forgery) { f.authenticator.Cusec = 1_000_000 }, code: errorcode.KRB_ERR_GENERIC},
		"a ticket marked invalid":         {mutate: func(f *forgery) { types.SetFlag(&f.enc.Flags, flags.Invalid) }, code: errorcode.KRB_AP_ERR_TKT_NYV},
		"a postdated ticket":              {mutate: func(f *forgery) { f.enc.StartTime = now.Add(10 * time.Minute) }, code: errorcode.KRB_AP_ERR_TKT_NYV},
		"a ticket from the future": {mutate: func(f *forgery) {
			f.enc.StartTime, f.enc.AuthTime = time.Time{}, now.Add(10*time.Minute)
		}, code: errorcode.KRB_AP_ERR_TKT_NYV},
		"an expired ticket": {mutate: func(f *forgery) { f.enc.EndTime = now.Add(-10 * time.Minute) }, code: errorcode.KRB_AP_ERR_TKT_EXPIRED},
		"a transited realm": {mutate: func(f *forgery) {
			f.enc.Transited = messages.TransitedEncoding{TRType: 1, Contents: []byte("ROGUE.TEST")}
		}, code: errorcode.KRB_AP_PATH_NOT_ACCEPTED},
		"an unreadable transited field": {mutate: func(f *forgery) {
			f.enc.Transited = messages.TransitedEncoding{TRType: 1, Contents: []byte(`A\`)}
		}, code: errorcode.KRB_AP_PATH_NOT_ACCEPTED},
		"an unknown transited encoding": {mutate: func(f *forgery) {
			f.enc.Transited = messages.TransitedEncoding{TRType: 2, Contents: []byte("EXAMPLE.TEST")}
		}, code: errorcode.KRB_AP_PATH_NOT_ACCEPTED},
		"unknown authorization data": {mutate: func(f *forgery) { f.enc.AuthorizationData = types.AuthorizationData{unknown} }, code: errorcode.KRB_ERR_GENERIC},
		"AND-OR, which RFC 4120 section 5.2.6.3 says to reject": {mutate: func(f *forgery) {
			f.enc.AuthorizationData = types.AuthorizationData{{ADType: adtype.ADAndOr, ADData: []byte{0x30, 0}}}
		}, code: errorcode.KRB_ERR_GENERIC},
		"authorization data that does not decode": {mutate: func(f *forgery) {
			f.enc.AuthorizationData = types.AuthorizationData{{ADType: adtype.ADIfRelevant, ADData: []byte("not DER")}}
		}, code: errorcode.KRB_ERR_GENERIC},
		"a PAC that was tampered with": {mutate: withPAC(func(f *forgery) []byte {
			pac := f.kdc.signedPAC(t, clientInfo("alice", f.enc.AuthTime))
			pac[len(pac)-50] ^= 1
			return pac
		}), code: errorcode.KRB_AP_ERR_MODIFIED},
		"a PAC of another client": {mutate: withPAC(func(f *forgery) []byte {
			return f.kdc.signedPAC(t, clientInfo("administrator", f.enc.AuthTime))
		}), code: errorcode.KRB_AP_ERR_BADMATCH},
		"a checksum cut short": {mutate: func(f *forgery) {
			f.checksum = &types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: append([]byte{16, 0, 0, 0}, make([]byte, 19)...)}
		}, code: errorcode.KRB_AP_ERR_INAPP_CKSUM},
		"a checksum with a longer binding": {mutate: func(f *forgery) {
			f.checksum = &types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: append([]byte{17, 0, 0, 0}, make([]byte, 21)...)}
		}, code: errorcode.KRB_AP_ERR_INAPP_CKSUM},
		"a checksum that does not verify": {mutate: func(f *forgery) {
			f.checksum = &types.Checksum{CksumType: chksumtype.HMAC_SHA1_96_AES256, Checksum: make([]byte, 12)}
		}, code: errorcode.KRB_AP_ERR_MODIFIED},
		"a checksum type unfit for the key": {mutate: func(f *forgery) {
			f.checksum = &types.Checksum{CksumType: chksumtype.RSA_MD5, Checksum: make([]byte, 16)}
		}, code: errorcode.KRB_AP_ERR_INAPP_CKSUM},
	} {
		t.Run(name, func(t *testing.T) {
			var log bytes.Buffer
			tc.cfg.KeytabLookup, tc.cfg.Log = kdc.lookup, golog.New(&log, "", 0)
			send := protectedApp(t, tc.cfg)
			mutate := []func(*forgery){askMutual}
			if tc.mutate != nil {
				mutate = append(mutate, tc.mutate)
			}
			ctx := send(kdc.forge(t, mutate...).header)
			requireRejected(t, ctx)
			require.EqualValues(t, spnego.NegStateReject, negTokenResp(t, ctx).NegState)
			krbErr := krbError(t, ctx)
			require.Equal(t, errorcode.Lookup(tc.code), errorcode.Lookup(krbErr.ErrorCode))
			require.Empty(t, krbErr.EText, "the details are for the operator")
			require.WithinDuration(t, time.Now(), krbErr.STime, 2*time.Second, "a client whose clock is off corrects it from this")
			require.Contains(t, log.String(), "SPNEGO validation error: "+strings.TrimSuffix(krbErr.Error(), " "))
		})
	}
}

// RFC 4120 section 5.9.1: what is known of the request goes back with the error.
func TestErrorsIdentifyTheRequest(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	expired := kdc.forge(t, askMutual, func(f *forgery) { f.enc.EndTime = time.Now().Add(-time.Hour) })
	krbErr := krbError(t, send(expired.header))
	require.Equal(t, "alice", krbErr.CName.PrincipalNameString())
	require.Equal(t, testRealm, krbErr.CRealm)
	require.Equal(t, testSPN, krbErr.SName.PrincipalNameString())
	require.Equal(t, testRealm, krbErr.Realm)
	require.True(t, expired.ctime.Truncate(time.Second).Equal(krbErr.CTime))
	require.Equal(t, expired.cusec, krbErr.Cusec)

	unread := krbError(t, send(kdc.forge(t, askMutual, func(f *forgery) { f.kvno = 9 }).header))
	require.Empty(t, unread.CRealm, "nothing vouched for the client yet")
	require.True(t, unread.CTime.IsZero())

	stranger := newKey(t, testEtype)
	stolen := krbError(t, send(kdc.forge(t, askMutual, func(f *forgery) { f.authenticatorKey = &stranger }).header))
	require.Empty(t, stolen.CRealm, "a ticket without its key is no reason to say whose it is")
	require.Empty(t, stolen.CName.NameString)
}

// Behind these a client cannot be told anything, because what would identify it
// did not decode, or could not be used.
func TestRefusesWhatOpensButMakesNoSense(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	short := newTestKDC(t, testEtype)
	short.keytab.Entries[0].Key.KeyValue = short.keytab.Entries[0].Key.KeyValue[:5]
	sealing := newKey(t, testEtype)

	for name, tc := range map[string]struct {
		lookup KeytabLookupFunc
		mutate func(*forgery)
		reason string
	}{
		"a service key cut short": {
			lookup: short.lookup,
			reason: "the service key is unusable: 5-byte key where 32 are needed",
		},
		"a ticket that does not decode": {
			mutate: func(f *forgery) { f.ticketPlain = []byte("not DER") },
			reason: "the ticket does not decode",
		},
		"a session key cut short": {
			mutate: func(f *forgery) { f.enc.Key.KeyValue, f.authenticatorKey = make([]byte, 5), &sealing },
			reason: "the session key is unusable: 5-byte key where 32 are needed",
		},
		"a session key of an unknown type": {
			mutate: func(f *forgery) { f.enc.Key.KeyType, f.authenticatorKey = 9999, &sealing },
			reason: "the session key is unusable: encryption type 9999 is not supported",
		},
		"an authenticator that does not decode": {
			mutate: func(f *forgery) { f.authenticatorPlain = []byte("not DER") },
			reason: "the authenticator does not decode",
		},
	} {
		t.Run(name, func(t *testing.T) {
			var reason error
			cfg := Config{KeytabLookup: kdc.lookup, OnReject: func(_ fiber.Ctx, err error) { reason = err }}
			if tc.lookup != nil {
				cfg.KeytabLookup = tc.lookup
			}
			mutate := func(f *forgery) {
				if tc.mutate != nil {
					tc.mutate(f)
				}
			}
			ctx := protectedApp(t, cfg)(kdc.forge(t, mutate).header)
			requireRejected(t, ctx)
			require.Equal(t, spnegoRejected, wwwAuthenticate(ctx))
			require.ErrorContains(t, reason, tc.reason)
			var krbErr messages.KRBError
			require.ErrorAs(t, reason, &krbErr)
			require.Equal(t, errorcode.KRB_ERR_GENERIC, krbErr.ErrorCode)
		})
	}
}

// KeytabPrincipal names the key for a ticket whose own service name the keytab
// does not list.
func TestKeytabPrincipalNamesTheKey(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	alias := func(f *forgery) { f.sname.NameString = []string{"HTTP", "www.example.test"} }
	requireRejected(t, protectedApp(t, Config{KeytabLookup: kdc.lookup})(kdc.forge(t, alias).header))
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, KeytabPrincipal: testSPN})
	requireAccepted(t, send(kdc.forge(t, alias).header), "alice@"+testRealm)
}

// A keytab in the format from before MIT Kerberos 1.14 holds the low 8 bits of
// a key's version, and an account whose password was changed often is past them.
func TestFindsAKeyByItsTruncatedVersion(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	truncated := func(f *forgery) { f.kvno = 256 + testKVNO }
	requireAccepted(t, send(kdc.forge(t, truncated).header), "alice@"+testRealm)

	// The version as it stands comes first.
	decoy := kdc.keytab.Entries[0]
	decoy.Key = newKey(t, testEtype)
	kdc.keytab.Entries[0].KVNO = 256 + testKVNO
	kdc.keytab.Entries = append(kdc.keytab.Entries, decoy)
	requireAccepted(t, send(kdc.forge(t, truncated).header), "alice@"+testRealm)
}

// Without mutual authentication the client waits for no reply token, and MIT
// Kerberos sends it none either.
func TestRefusesPlainlyWithoutMutualAuthentication(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	ctx := send(kdc.forge(t, func(f *forgery) { f.kvno = 9 }).header)
	requireRejected(t, ctx)
	require.Equal(t, spnegoRejected, wwwAuthenticate(ctx))
}

// Clocks may differ by the skew and not by more, RFC 4120 section 3.2.3, and the
// ticket's own times are given the same leeway.
func TestAllowsForTheClockSkewInFull(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	const skew = 2 * time.Minute
	acceptor := newIsolatedAcceptor(Config{MaxClockSkew: skew})
	now := time.Now().UTC().Truncate(time.Second)
	for name, off := range map[string]func(*forgery, time.Duration){
		"a slow clock":              func(f *forgery, by time.Duration) { f.authenticator.CTime = now.Add(-by) },
		"a fast clock":              func(f *forgery, by time.Duration) { f.authenticator.CTime = now.Add(by) },
		"a ticket good from now on": func(f *forgery, by time.Duration) { f.enc.StartTime = now.Add(by) },
		"a ticket good until now":   func(f *forgery, by time.Duration) { f.enc.EndTime = now.Add(-by) },
	} {
		judge := func(by time.Duration) verdict {
			return kdc.judgeAt(t, acceptor, now, kdc.forge(t, func(f *forgery) {
				f.authenticator.CTime, f.authenticator.Cusec = now, 0
				off(f, by)
			}).header)
		}
		require.NoError(t, judge(skew).reason, name)
		require.Error(t, judge(skew+time.Second).reason, name)
	}
	// The microseconds count, too.
	for cusec, accepted := range map[int]bool{0: true, 1: false, 999_999: false} {
		result := kdc.judgeAt(t, acceptor, now, kdc.forge(t, func(f *forgery) {
			f.authenticator.CTime, f.authenticator.Cusec = now.Add(skew), cusec
		}).header)
		require.Equal(t, accepted, result.identity != nil, "%d", cusec)
	}
	require.NoError(t, kdc.judgeAt(t, acceptor, now, kdc.forge(t, func(f *forgery) { f.authenticator.Cusec = 999_999 }).header).reason)
}

func TestAcceptsATicketForTheAddressItCameFrom(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, RequireHostAddress: true})
	for _, tc := range []struct {
		peer    string
		address types.HostAddress
	}{
		{"192.0.2.7", types.HostAddress{AddrType: addrtype.IPv4, Address: []byte{192, 0, 2, 7}}},
		{"2001:db8::7", types.HostAddress{AddrType: addrtype.IPv6, Address: net.ParseIP("2001:db8::7")}},
	} {
		request := kdc.forge(t, func(f *forgery) {
			f.enc.CAddr = types.HostAddresses{{AddrType: addrtype.IPv4, Address: []byte{198, 51, 100, 1}}, tc.address}
		})
		requireAccepted(t, send(request.header, func(ctx *fasthttp.RequestCtx) {
			ctx.SetRemoteAddr(&net.TCPAddr{IP: net.ParseIP(tc.peer), Port: 40000})
		}), "alice@"+testRealm)
	}
}

var netBIOSName = types.HostAddress{AddrType: addrtype.NetBios, Address: []byte("DESKTOP-1      \x20")}

// Windows gives its NetBIOS name for an address, and MIT's KDC copies that into
// the ticket. A peer cannot be told by it, so where it stands alone MIT's
// libraries take the ticket for one without addresses.
func TestANetBIOSNameIsNoAddress(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
		f.enc.CAddr = types.HostAddresses{netBIOSName}
	}).header), "alice@"+testRealm)
}

// A Unix socket has no address to compare, which matters only to a ticket that
// names one.
func TestAPeerWithoutAnAddress(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	overSocket := func(ctx *fasthttp.RequestCtx) {
		ctx.SetRemoteAddr(&net.UnixAddr{Name: "/run/sso.sock", Net: "unix"})
	}
	requireAccepted(t, send(kdc.forge(t).header, overSocket), "alice@"+testRealm)
	requireRejected(t, send(kdc.forge(t, func(f *forgery) {
		f.enc.CAddr = types.HostAddresses{{AddrType: addrtype.IPv4, Address: []byte{0, 0, 0, 0}}, {AddrType: addrtype.IPv6}}
	}).header, overSocket))
}

// Authenticator checksums an honest client may send: none at all, as Windows
// has done, or one over no data, as Samba does.
func TestAcceptsAuthenticatorsWithoutAGSSChecksum(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
		f.checksum = &types.Checksum{}
	}).header), "alice@"+testRealm)
	requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
		sum, err := keyedChecksum(f.enc.Key, keyusage.AP_REQ_AUTHENTICATOR_CHKSUM)
		require.NoError(t, err)
		f.checksum = &types.Checksum{CksumType: chksumtype.HMAC_SHA1_96_AES256, Checksum: sum}
	}).header), "alice@"+testRealm)
	// RFC 4121 section 4.1.1: unknown flags and trailing octets are ignored.
	requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
		value := append([]byte{16, 0, 0, 0}, make([]byte, 16)...)
		value = append(value, 0, 0, 0, 0x80, 'e', 'x', 't')
		f.checksum = &types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: value}
	}).header), "alice@"+testRealm)
}

// Elements that RFC 4120 lets a service leave alone.
func TestIgnoresAuthorizationDataMeantForOthers(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	for _, kind := range []int32{adtype.ADKDCIssued, adtype.ADMandatoryForKDC, 96 /* CAMMAC, RFC 7751 */} {
		requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
			f.enc.AuthorizationData = types.AuthorizationData{{ADType: kind, ADData: []byte("anything")}}
		}).header), "alice@"+testRealm)
	}
}

// A PAC is taken from the ticket alone. The authenticator is the client's own
// words, and a PAC in it would let the client name its own groups.
func TestIgnoresAPACInTheAuthenticator(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	requireAccepted(t, send(kdc.forge(t, func(f *forgery) {
		f.authenticator.AuthorizationData = types.AuthorizationData{
			ifRelevant(t, types.AuthorizationDataEntry{ADType: adtype.ADWin2KPAC, ADData: []byte("mine")}),
		}
	}).header), "alice@"+testRealm)
}

// Outside AD-IF-RELEVANT a PAC counts for as much as inside it.
func TestReadsAPACThatIsNotWrapped(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	bare := func(client string) func(*forgery) {
		return func(f *forgery) {
			f.enc.AuthorizationData = types.AuthorizationData{
				{ADType: adtype.ADWin2KPAC, ADData: kdc.signedPAC(t, clientInfo(client, f.enc.AuthTime))},
			}
		}
	}
	requireAccepted(t, send(kdc.forge(t, bare("alice")).header), "alice@"+testRealm)
	requireRejected(t, send(kdc.forge(t, bare("administrator")).header))
}

func TestRefusesTwoPACs(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup})
	for _, wrap := range []func(types.AuthorizationDataEntry) types.AuthorizationDataEntry{
		func(pac types.AuthorizationDataEntry) types.AuthorizationDataEntry { return ifRelevant(t, pac) },
		func(pac types.AuthorizationDataEntry) types.AuthorizationDataEntry { return pac },
	} {
		requireRejected(t, send(kdc.forge(t, func(f *forgery) {
			pac := types.AuthorizationDataEntry{ADType: adtype.ADWin2KPAC, ADData: kdc.signedPAC(t, clientInfo("alice", f.enc.AuthTime))}
			f.enc.AuthorizationData = types.AuthorizationData{wrap(pac), wrap(pac)}
		}).header))
	}
}

// DisablePACDecoding is the way past a PAC this service cannot verify.
func TestDisablePACDecodingLeavesThePACUnread(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	send := protectedApp(t, Config{KeytabLookup: kdc.lookup, DisablePACDecoding: true})
	requireAccepted(t, send(kdc.forge(t, withPAC(func(*forgery) []byte { return []byte("garbage") })).header), "alice@"+testRealm)
}

func TestActiveDirectoryGroupsReachTheIdentity(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var identity *credentials.Credentials
	send := protectedApp(t, Config{
		KeytabLookup: kdc.lookup,
		OnSuccess:    func(_ fiber.Ctx, id goidentity.Identity) { identity = id.(*credentials.Credentials) },
	})
	const domainUsers = "S-1-5-21-3167651404-3865080224-2280184895-513"
	requireAccepted(t, send(kdc.forge(t, withLogonInfo(t)).header), "testuser1@"+testRealm)
	require.True(t, identity.Authorized(domainUsers))
	require.Equal(t, "Test1 User1", identity.DisplayName())
	require.Equal(t, "TEST", identity.GetADCredentials().LogonDomainName)
}
