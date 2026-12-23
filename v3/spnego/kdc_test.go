package spnego

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"net"
	"slices"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/asn1tools"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"github.com/valyala/fasthttp/fasthttputil"
)

const (
	testRealm = "EXAMPLE.TEST"
	testSPN   = "HTTP/sso.example.test"
	testKVNO  = 3
)

// The WWW-Authenticate values that carry no Kerberos token.
const (
	spnegoBareChallenge  = "Negotiate"
	spnegoContinueNeeded = "Negotiate oRQwEqADCgEBoQsGCSqGSIb3EgECAg=="
	spnegoAccepted       = "Negotiate oRQwEqADCgEAoQsGCSqGSIb3EgECAg=="
	spnegoRejected       = "Negotiate oQcwBaADCgEC"
)

// GSS context flags, RFC 4121 section 4.1.1.1.
const (
	gssReplay   = 4
	gssSequence = 8
)

var (
	oidKRB5   = gssapi.OIDKRB5.OID()
	oidMSKRB5 = gssapi.OIDMSLegacyKRB5.OID()
	oidSPNEGO = gssapi.OIDSPNEGO.OID()
	oidNTLM   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 2, 2, 10}
)

// testKDC issues tickets for its services the way a KDC would, so acceptance is
// exercised end to end without one, hostile and malformed requests included.
type testKDC struct {
	etype  int32
	keytab *keytab.Keytab
}

func newTestKDC(tb testing.TB, etype int32, spns ...string) *testKDC {
	tb.Helper()
	if len(spns) == 0 {
		spns = []string{testSPN}
	}
	kt := keytab.New()
	for _, spn := range spns {
		require.NoError(tb, kt.AddEntry(spn, testRealm, "service password", time.Now(), testKVNO, etype))
	}
	return &testKDC{etype: etype, keytab: kt}
}

// alias adds a second name for the first service's key, as every SPN registered
// on one Active Directory account has.
func (k *testKDC) alias(components ...string) {
	entry := k.keytab.Entries[0]
	entry.Principal.Components = components
	entry.Principal.NumComponents = int16(len(components))
	k.keytab.Entries = append(k.keytab.Entries, entry)
}

func (k *testKDC) lookup() (*keytab.Keytab, error) { return k.keytab, nil }

func (k *testKDC) serviceKey(tb testing.TB) types.EncryptionKey {
	tb.Helper()
	return k.keytab.Entries[0].Key
}

// forgery is one client request before it is sealed. Left alone it is what an
// honest client sends; a test changes the one field it is about.
type forgery struct {
	tb  testing.TB
	kdc *testKDC

	// The ticket's cleartext half, which nothing authenticates.
	ticketVersion int
	sname         types.PrincipalName
	srealm        string
	kvno          int

	enc           messages.EncTicketPart
	authenticator types.Authenticator
	// These two replace what is sealed, whatever the fields above say.
	ticketPlain        []byte
	authenticatorPlain []byte
	// ticket is one sealed before, to be presented again.
	ticket *types.EncryptedData
	// authenticatorKey seals the authenticator in place of the session key.
	authenticatorKey *types.EncryptionKey

	version   int
	msgType   int
	apOptions []int

	gssFlags uint32
	bindings [16]byte
	// checksum replaces the RFC 4121 checksum built from the two fields above.
	checksum *types.Checksum

	mechTypes   []asn1.ObjectIdentifier
	mechOID     asn1.ObjectIdentifier
	mechTokenID [2]byte
	mechListMIC []byte
	noMechToken bool
	raw         bool
}

// forged is a sealed request, with what a client would remember to check the
// reply against.
type forged struct {
	header     string
	token      []byte
	mechToken  []byte
	mechTypes  []byte
	ticket     types.EncryptedData
	sessionKey types.EncryptionKey
	subKey     types.EncryptionKey
	ctime      time.Time
	cusec      int
}

// forge builds a request, letting each mutation change it before it is sealed.
func (k *testKDC) forge(tb testing.TB, mutations ...func(*forgery)) forged {
	tb.Helper()
	sessionKey := newKey(tb, k.etype)
	subKey := newKey(tb, k.etype)

	client := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	now := time.Now().UTC().Truncate(time.Second)
	authenticator, err := types.NewAuthenticator(testRealm, client)
	require.NoError(tb, err)
	authenticator.SubKey = subKey

	ticketFlags := types.NewKrbFlags()
	types.SetFlags(&ticketFlags, []int{flags.Initial, flags.PreAuthent})
	f := &forgery{
		tb:            tb,
		kdc:           k,
		ticketVersion: 5,
		sname: types.PrincipalName{
			NameType:   nametype.KRB_NT_SRV_INST,
			NameString: slices.Clone(k.keytab.Entries[0].Principal.Components),
		},
		srealm: testRealm,
		kvno:   testKVNO,
		enc: messages.EncTicketPart{
			Flags:     ticketFlags,
			Key:       sessionKey,
			CRealm:    testRealm,
			CName:     client,
			AuthTime:  now.Add(-time.Minute),
			StartTime: now.Add(-time.Minute),
			EndTime:   now.Add(time.Hour),
		},
		authenticator: authenticator,
		version:       5,
		msgType:       msgtype.KRB_AP_REQ,
		gssFlags:      gssReplay | gssSequence | gssInteg,
		mechTypes:     []asn1.ObjectIdentifier{oidKRB5},
		mechOID:       oidKRB5,
		mechTokenID:   [2]byte{0x01, 0x00},
	}
	for _, mutate := range mutations {
		mutate(f)
	}
	return f.seal()
}

// again presents the ticket of an earlier request, as a client does for as long
// as it is good. The authenticator is a new one.
func (f forged) again(next *forgery) {
	next.ticket, next.enc.Key = &f.ticket, f.sessionKey
}

// askMutual makes the client ask the server to prove itself.
func askMutual(f *forgery) {
	f.apOptions = append(f.apOptions, flags.APOptionMutualRequired)
	f.gssFlags |= gssMutual
}

func (f *forgery) seal() forged {
	f.tb.Helper()
	out := forged{
		sessionKey: f.enc.Key,
		subKey:     f.authenticator.SubKey,
		ctime:      f.authenticator.CTime,
		cusec:      f.authenticator.Cusec,
		mechTypes:  marshal(f.tb, f.mechTypes),
	}
	if f.ticket == nil {
		if f.ticketPlain == nil {
			f.ticketPlain = asn1tools.AddASNAppTag(marshal(f.tb, f.enc), asnAppTag.EncTicketPart)
		}
		out.ticket = encrypt(f.tb, f.ticketPlain, f.kdc.serviceKey(f.tb), keyusage.KDC_REP_TICKET, f.kvno)
		f.ticket = &out.ticket
	}
	out.mechToken = gssToken(f.tb, f.mechOID, append(f.mechTokenID[:], f.sealAPReq()...))
	if f.raw {
		out.token = out.mechToken
	} else {
		mechToken := out.mechToken
		if f.noMechToken {
			mechToken = nil
		}
		out.token = negTokenInit(f.tb, f.mechTypes, mechToken, f.mechListMIC)
	}
	out.header = negotiateHeader(out.token)
	return out
}

func (f *forgery) sealAPReq() []byte {
	f.tb.Helper()
	ticket := messages.Ticket{TktVNO: f.ticketVersion, Realm: f.srealm, SName: f.sname, EncPart: *f.ticket}

	if f.checksum != nil {
		f.authenticator.Cksum = *f.checksum
	} else {
		value := binary.LittleEndian.AppendUint32(nil, uint32(len(f.bindings)))
		value = append(value, f.bindings[:]...)
		value = binary.LittleEndian.AppendUint32(value, f.gssFlags)
		f.authenticator.Cksum = types.Checksum{CksumType: chksumtype.GSSAPI, Checksum: value}
	}
	if f.authenticatorPlain == nil {
		var err error
		f.authenticatorPlain, err = f.authenticator.Marshal()
		require.NoError(f.tb, err)
	}

	options := types.NewKrbFlags()
	types.SetFlags(&options, f.apOptions)
	authenticatorKey := f.enc.Key
	if f.authenticatorKey != nil {
		authenticatorKey = *f.authenticatorKey
	}
	req := messages.APReq{
		PVNO:                   f.version,
		MsgType:                f.msgType,
		APOptions:              options,
		Ticket:                 ticket,
		EncryptedAuthenticator: encrypt(f.tb, f.authenticatorPlain, authenticatorKey, keyusage.AP_REQ_AUTHENTICATOR, 0),
	}
	b, err := req.Marshal()
	require.NoError(f.tb, err)
	return b
}

// newKey makes a random key. Not types.GenerateEncryptionKey, which sizes an
// aes256-cts-hmac-sha384-192 key at 24 bytes instead of 32.
func newKey(tb testing.TB, etype int32) types.EncryptionKey {
	tb.Helper()
	et, err := crypto.GetEtype(etype)
	require.NoError(tb, err)
	size := et.GetKeyByteSize()
	if etype == etypeID.AES256_CTS_HMAC_SHA384_192 {
		size = 32
	}
	key := make([]byte, size)
	_, err = rand.Read(key)
	require.NoError(tb, err)
	return types.EncryptionKey{KeyType: etype, KeyValue: key}
}

func marshal(tb testing.TB, v any) []byte {
	tb.Helper()
	b, err := asn1.Marshal(v)
	require.NoError(tb, err)
	return b
}

func encrypt(tb testing.TB, plain []byte, key types.EncryptionKey, usage uint32, kvno int) types.EncryptedData {
	tb.Helper()
	ed, err := crypto.GetEncryptedData(plain, key, usage, kvno)
	require.NoError(tb, err)
	return ed
}

// gssToken applies the initial-token framing of RFC 2743 section 3.1.
func gssToken(tb testing.TB, mech asn1.ObjectIdentifier, inner []byte) []byte {
	tb.Helper()
	return marshal(tb, asn1.RawValue{
		Class: asn1.ClassApplication, Tag: 0, IsCompound: true,
		Bytes: append(marshal(tb, mech), inner...),
	})
}

func explicit(tb testing.TB, tag int, content []byte) []byte {
	tb.Helper()
	return marshal(tb, asn1.RawValue{
		Class: asn1.ClassContextSpecific, Tag: tag, IsCompound: true, Bytes: content,
	})
}

func sequence(tb testing.TB, elements ...[]byte) []byte {
	tb.Helper()
	return marshal(tb, asn1.RawValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: bytes.Join(elements, nil)})
}

// negTokenInit builds an initial SPNEGO token. A nil mechToken or MIC is left out.
func negTokenInit(tb testing.TB, mechs []asn1.ObjectIdentifier, mechToken, mic []byte) []byte {
	tb.Helper()
	fields := [][]byte{explicit(tb, 0, marshal(tb, mechs))}
	if mechToken != nil {
		fields = append(fields, explicit(tb, 2, marshal(tb, mechToken)))
	}
	if mic != nil {
		fields = append(fields, explicit(tb, 3, marshal(tb, mic)))
	}
	return gssToken(tb, oidSPNEGO, explicit(tb, 0, sequence(tb, fields...)))
}

// negotiateHeader is an Authorization header with the token in it.
func negotiateHeader(token []byte) string {
	return "Negotiate " + base64.StdEncoding.EncodeToString(token)
}

// clientResp builds a client's follow-up token, a NegTokenResp. Nil fields are
// left out.
func clientResp(tb testing.TB, responseToken, mic []byte) []byte {
	tb.Helper()
	var fields [][]byte
	if responseToken != nil {
		fields = append(fields, explicit(tb, 2, marshal(tb, responseToken)))
	}
	if mic != nil {
		fields = append(fields, explicit(tb, 3, marshal(tb, mic)))
	}
	return explicit(tb, 1, sequence(tb, fields...))
}

type pacBuffer struct {
	kind uint32
	data []byte
}

// layOutPAC assembles buffers into a PAC, reporting where each one landed.
func layOutPAC(buffers ...pacBuffer) (pac []byte, offsets []int) {
	pac = binary.LittleEndian.AppendUint32(nil, uint32(len(buffers)))
	pac = binary.LittleEndian.AppendUint32(pac, 0)
	var body []byte
	for _, b := range buffers {
		offset := 8 + 16*len(buffers) + len(body)
		offsets = append(offsets, offset)
		pac = binary.LittleEndian.AppendUint32(pac, b.kind)
		pac = binary.LittleEndian.AppendUint32(pac, uint32(len(b.data)))
		pac = binary.LittleEndian.AppendUint64(pac, uint64(offset))
		body = append(body, b.data...)
		for len(body)%8 != 0 {
			body = append(body, 0)
		}
	}
	return append(pac, body...), offsets
}

// signedPAC lays out a PAC and signs it with the service key, as a KDC does.
func (k *testKDC) signedPAC(tb testing.TB, buffers ...pacBuffer) []byte {
	tb.Helper()
	return signPAC(tb, k.serviceKey(tb), kdcSignature(uint32(chksumtype.HMAC_SHA1_96_AES256), 12), buffers...)
}

// kdcSignature stands in for the signature that only the KDC can check.
func kdcSignature(kind uint32, size int) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, kind), bytes.Repeat([]byte{0xAA}, size)...)
}

// signPAC signs a PAC with the service key. All of the two signatures but their
// types is zero meanwhile.
func signPAC(tb testing.TB, key types.EncryptionKey, byKDC []byte, buffers ...pacBuffer) []byte {
	tb.Helper()
	et, err := crypto.GetEtype(key.KeyType)
	require.NoError(tb, err)
	byService := binary.LittleEndian.AppendUint32(nil, uint32(et.GetHashID()))
	byService = append(byService, make([]byte, et.GetHMACBitLength()/8)...)
	blank := make([]byte, len(byKDC))
	copy(blank, byKDC[:4])
	pac, offsets := layOutPAC(append(slices.Clone(buffers),
		pacBuffer{pacServerChecksum, byService}, pacBuffer{pacKDCChecksum, blank})...)
	sum, err := et.GetChecksumHash(key.KeyValue, pac, keyusage.KERB_NON_KERB_CKSUM_SALT)
	require.NoError(tb, err)
	copy(pac[offsets[len(buffers)]+4:], sum)
	copy(pac[offsets[len(buffers)+1]:], byKDC)
	return pac
}

// clientInfo is the PAC_CLIENT_INFO naming who the PAC was issued for.
func clientInfo(name string, authTime time.Time) pacBuffer {
	fileTime := uint64(authTime.Unix()+11644473600) * 10_000_000
	data := binary.LittleEndian.AppendUint64(nil, fileTime)
	encoded := utf16.Encode([]rune(name))
	data = binary.LittleEndian.AppendUint16(data, uint16(2*len(encoded)))
	for _, unit := range encoded {
		data = binary.LittleEndian.AppendUint16(data, unit)
	}
	return pacBuffer{pacClientInfo, data}
}

// ifRelevant wraps authorization data the way a KDC delivers a PAC.
func ifRelevant(tb testing.TB, elements ...types.AuthorizationDataEntry) types.AuthorizationDataEntry {
	tb.Helper()
	return types.AuthorizationDataEntry{
		ADType: adtype.ADIfRelevant,
		ADData: marshal(tb, types.AuthorizationData(elements)),
	}
}

// protectedHandler fronts one route with the middleware. The route answers with
// the identity it was given.
func protectedHandler(tb testing.TB, cfg Config) fasthttp.RequestHandler {
	tb.Helper()
	middleware, err := New(cfg)
	require.NoError(tb, err)
	app := fiber.New()
	app.Get("/authenticate", middleware, func(c fiber.Ctx) error {
		identity, ok := GetAuthenticatedIdentityFromContext(c)
		if !ok {
			return c.SendString("no identity")
		}
		return c.SendString(identity.UserName() + "@" + identity.Domain())
	})
	return app.Handler()
}

// protectedApp returns a function that sends one request bearing the given
// Authorization header.
func protectedApp(tb testing.TB, cfg Config) func(header string, decorate ...func(*fasthttp.RequestCtx)) *fasthttp.RequestCtx {
	tb.Helper()
	handler := protectedHandler(tb, cfg)
	return func(header string, decorate ...func(*fasthttp.RequestCtx)) *fasthttp.RequestCtx {
		ctx := &fasthttp.RequestCtx{}
		ctx.Request.Header.SetMethod(fiber.MethodGet)
		ctx.Request.SetRequestURI("/authenticate")
		if header != "" {
			ctx.Request.Header.Set(fiber.HeaderAuthorization, header)
		}
		for _, d := range decorate {
			d(ctx)
		}
		handler(ctx)
		return ctx
	}
}

// newIsolatedAcceptor is for tests that make up the time. The replay cache that
// all middlewares share would take it for a jump of the clock.
func newIsolatedAcceptor(cfg Config) *acceptor {
	a := newAcceptor(cfg)
	a.replays = new(replayMemory)
	a.replays.cover(a.skew)
	return a
}

// judgeAt has an acceptor judge credentials with its clock at now.
func (k *testKDC) judgeAt(tb testing.TB, acceptor *acceptor, now time.Time, header string) verdict {
	tb.Helper()
	ctx := fiber.New().AcquireCtx(&fasthttp.RequestCtx{})
	ctx.Request().Header.Set(fiber.HeaderAuthorization, header)
	result, failure := attempt{acceptor: acceptor, ctx: ctx, keytab: k.keytab, now: now}.judge()
	require.Nil(tb, failure)
	return result
}

// oneClient is a listener whose connections all come from one address, as two
// from one port to two listeners of a server may.
type oneClient struct{ net.Listener }

func (l oneClient) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	return oneClientConn{conn}, err
}

type oneClientConn struct{ net.Conn }

func (oneClientConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 7), Port: 40000}
}

// protectedServer is protectedApp over real connections, which an exchange of
// several legs is bound to. Each call to connect opens another one.
func protectedServer(tb testing.TB, cfg Config) (connect func() func(header string) *fasthttp.RequestCtx) {
	tb.Helper()
	listener := fasthttputil.NewInmemoryListener()
	server := &fasthttp.Server{Handler: protectedHandler(tb, cfg)}
	served := make(chan error, 1)
	go func() { served <- server.Serve(oneClient{listener}) }()
	tb.Cleanup(func() {
		require.NoError(tb, listener.Close())
		require.NoError(tb, <-served)
	})
	return func() func(string) *fasthttp.RequestCtx {
		client := &fasthttp.HostClient{
			Addr:     "sso.example.test",
			Dial:     func(string) (net.Conn, error) { return listener.Dial() },
			MaxConns: 1,
		}
		return func(header string) *fasthttp.RequestCtx {
			tb.Helper()
			ctx := &fasthttp.RequestCtx{}
			ctx.Request.SetRequestURI("http://sso.example.test/authenticate")
			if header != "" {
				ctx.Request.Header.Set(fiber.HeaderAuthorization, header)
			}
			require.NoError(tb, client.DoTimeout(&ctx.Request, &ctx.Response, 10*time.Second))
			return ctx
		}
	}
}

const testEtype = etypeID.AES256_CTS_HMAC_SHA1_96
