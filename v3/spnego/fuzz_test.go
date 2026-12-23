package spnego

import (
	"testing"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
)

// Anyone may send a token. Whatever is in it, the answer is a 401: a panic would
// be a 500, and nobody can come up with a ticket by accident.
func FuzzToken(f *testing.F) {
	kdc := newTestKDC(f, testEtype)
	stranger := newTestKDC(f, testEtype)
	stranger.keytab.Entries[0].Key = newKey(f, testEtype)
	for _, mutate := range []func(*forgery){
		func(*forgery) {},
		askMutual,
		ntlmFirst,
		func(f *forgery) { f.raw = true },
		func(f *forgery) { f.noMechToken = true },
		func(f *forgery) { f.mechListMIC = []byte("mic") },
	} {
		f.Add(stranger.forge(f, mutate).token)
	}
	f.Add(clientResp(f, []byte("token"), []byte("mic")))
	f.Add(negTokenInit(f, []asn1.ObjectIdentifier{}, nil, nil))
	f.Add([]byte("NTLMSSP\x00"))
	handler := protectedHandler(f, Config{KeytabLookup: kdc.lookup})
	f.Fuzz(func(t *testing.T, token []byte) {
		require.Equal(t, fiber.StatusUnauthorized, benchmarkRequest(&fasthttp.RequestCtx{}, handler, negotiateHeader(token)))
	})
}

// Anyone with a ticket may write what they like into the authenticator.
func FuzzAuthenticator(f *testing.F) {
	kdc := newTestKDC(f, testEtype)
	for _, mutate := range []func(*forgery){
		func(*forgery) {},
		func(f *forgery) { f.checksum = &types.Checksum{} },
		bindingAware,
	} {
		var plain []byte
		kdc.forge(f, mutate, func(f *forgery) {
			var err error
			plain, err = f.authenticator.Marshal()
			require.NoError(f.tb, err)
		})
		f.Add(plain)
	}
	handler := protectedHandler(f, Config{
		KeytabLookup:    kdc.lookup,
		ChannelBindings: func(fiber.Ctx) [][]byte { return [][]byte{[]byte("tls-server-end-point:mine")} },
	})
	f.Fuzz(func(t *testing.T, plain []byte) {
		header := kdc.forge(t, askMutual, func(f *forgery) { f.authenticatorPlain = plain }).header
		require.NotEqual(t, fiber.StatusInternalServerError, benchmarkRequest(&fasthttp.RequestCtx{}, handler, header))
	})
}

// A ticket is the KDC's work, and so less likely to be hostile. It is parsed
// with the same care.
func FuzzTicket(f *testing.F) {
	kdc := newTestKDC(f, testEtype)
	key := kdc.serviceKey(f)
	client := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	issued := time.Unix(1_800_000_000, 0)
	pac := kdc.signedPAC(f, clientInfo("alice", issued))
	f.Add([]byte{}, pac, "EDU,MIT.,ATHENA.,WASHINGTON.EDU,CS.")
	f.Add([]byte{0x63, 0x80}, pac[:40], "/COM/HP,/APOLLO,, \\/A,")
	f.Fuzz(func(_ *testing.T, plain, pac []byte, transited string) {
		_, _ = parseTicketPart(plain)
		if buffers, ok := splitPAC(pac); ok {
			_, _, _ = pacSignature(buffers.serverChecksum)
			_ = pacIsFor(buffers.clientInfo, client, issued)
		}
		_, _ = readPAC(pac, key, client, issued)
		_, _ = vetTransited("DEV.EXAMPLE.TEST", testRealm, transited, nil)
	})
}
