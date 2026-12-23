package spnego

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/gssapi"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
)

// clientMIC is a mechListMIC as gokrb5 makes one.
func clientMIC(tb testing.TB, key types.EncryptionKey, message []byte) []byte {
	tb.Helper()
	token := gssapi.MICToken{SndSeqNum: 7, Payload: message}
	require.NoError(tb, token.SetChecksum(key, keyusage.GSSAPI_INITIATOR_SIGN))
	b, err := token.Marshal()
	require.NoError(tb, err)
	return b
}

// requireServerMIC checks a mechListMIC the way a client does.
func requireServerMIC(tb testing.TB, key types.EncryptionKey, message, mic []byte) {
	tb.Helper()
	var token gssapi.MICToken
	require.NoError(tb, token.Unmarshal(mic, true))
	require.Zero(tb, token.Flags&gssapi.MICTokenFlagAcceptorSubkey, "this acceptor asserts no subkey")
	token.Payload = message
	ok, err := token.Verify(key, keyusage.GSSAPI_ACCEPTOR_SIGN)
	require.NoError(tb, err)
	require.True(tb, ok)
}

func TestMICsAgreeWithGokrb5(t *testing.T) {
	message := []byte("the mechanism list")
	for _, etype := range allEtypes[:4] {
		key := newKey(t, etype)
		require.NoError(t, verifyMIC(key, message, clientMIC(t, key, message)))
		mic, err := signMIC(key, 42, message)
		require.NoError(t, err)
		requireServerMIC(t, key, message, mic)
	}
}

func TestRefusesAWrongMIC(t *testing.T) {
	key := newKey(t, testEtype)
	message := []byte("the mechanism list")
	good := clientMIC(t, key, message)
	require.NoError(t, verifyMIC(key, message, good))

	require.ErrorIs(t, verifyMIC(newKey(t, testEtype), message, good), errBadMIC, "another key")
	require.ErrorIs(t, verifyMIC(key, []byte("a shorter list"), good), errBadMIC, "another message")
	reflected, err := signMIC(key, 7, message)
	require.NoError(t, err)
	require.ErrorIs(t, verifyMIC(key, message, reflected), errBadMIC, "this service's own MIC sent back")
	// These verify, and say of themselves that they are something else.
	for name, flags := range map[string]byte{
		"from an acceptor":    gssapi.MICTokenFlagSentByAcceptor,
		"of a sealed message": gssapi.MICTokenFlagSealed,
		"by the wrong subkey": gssapi.MICTokenFlagAcceptorSubkey,
	} {
		require.ErrorIs(t, verifyMIC(key, message, flaggedMIC(t, key, message, flags)), errBadMIC, name)
	}
	for i := range good {
		altered := slices.Clone(good)
		altered[i] ^= 0x01
		require.ErrorIs(t, verifyMIC(key, message, altered), errBadMIC, "byte %d", i)
	}
	for length := range good {
		require.ErrorIs(t, verifyMIC(key, message, good[:length]), errBadMIC, "length %d", length)
	}
}

// flaggedMIC is a client's MIC with the flags given.
func flaggedMIC(t *testing.T, key types.EncryptionKey, message []byte, flags byte) []byte {
	t.Helper()
	header := micHeader(flags, 7)
	sum, err := keyedChecksum(key, keyusage.GSSAPI_INITIATOR_SIGN, message, header)
	require.NoError(t, err)
	return append(header, sum...)
}

// RFC 4121 section 4.2.2: "The receiver MUST ignore unknown flags."
func TestIgnoresUnknownMICFlags(t *testing.T) {
	key, message := newKey(t, testEtype), []byte("the mechanism list")
	for flag := byte(0x08); flag != 0; flag <<= 1 {
		require.NoError(t, verifyMIC(key, message, flaggedMIC(t, key, message, flag)), "%#02x", flag)
		require.ErrorIs(t, verifyMIC(key, message, flaggedMIC(t, key, message, flag|gssapi.MICTokenFlagSealed)), errBadMIC, "%#02x", flag)
	}
}

// The token formats of RFC 1964 and RFC 4757, which RFC 8429 section 7 says
// not to implement.
func TestLegacyMICFormatsAreUnsupported(t *testing.T) {
	for _, etype := range []int32{etypeID.RC4_HMAC, etypeID.DES3_CBC_SHA1_KD} {
		key := newKey(t, etype)
		require.ErrorIs(t, verifyMIC(key, []byte("list"), clientMIC(t, key, []byte("list"))), errLegacyMIC)
		_, err := signMIC(key, 0, []byte("list"))
		require.ErrorIs(t, err, errLegacyMIC)
	}
}

// RFC 4121 section 4.1.1.2: no addresses, so four zero words, then the data.
func TestBindingHash(t *testing.T) {
	data := []byte("tls-server-end-point:certificate hash")
	want := md5.Sum(append([]byte{
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		byte(len(data)), 0, 0, 0,
	}, data...))
	require.Equal(t, want, bindingHash(data))
}

// RFC 5929 section 4.1.
func TestTLSServerEndPoint(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	certificate := func(algorithm x509.SignatureAlgorithm, key any, public any) *x509.Certificate {
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), SignatureAlgorithm: algorithm}
		raw, err := x509.CreateCertificate(rand.Reader, template, template, public, key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(raw)
		require.NoError(t, err)
		return cert
	}
	sha256Of := func(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
	sha384Of := func(b []byte) []byte { h := sha512.Sum384(b); return h[:] }
	sha512Of := func(b []byte) []byte { h := sha512.Sum512(b); return h[:] }

	for name, tc := range map[string]struct {
		cert *x509.Certificate
		hash func([]byte) []byte
	}{
		"RSA SHA-256":     {certificate(x509.SHA256WithRSA, rsaKey, &rsaKey.PublicKey), sha256Of},
		"RSA SHA-384":     {certificate(x509.SHA384WithRSA, rsaKey, &rsaKey.PublicKey), sha384Of},
		"RSA-PSS SHA-512": {certificate(x509.SHA512WithRSAPSS, rsaKey, &rsaKey.PublicKey), sha512Of},
		"ECDSA SHA-384":   {certificate(x509.ECDSAWithSHA384, ecKey, &ecKey.PublicKey), sha384Of},
		// "if the certificate's signatureAlgorithm uses [...] either MD5 or
		// SHA-1, then use SHA-256". crypto/x509 no longer signs with either.
		"RSA SHA-1": {&x509.Certificate{Raw: []byte("der"), SignatureAlgorithm: x509.SHA1WithRSA}, sha256Of},
		"RSA MD5":   {&x509.Certificate{Raw: []byte("der"), SignatureAlgorithm: x509.MD5WithRSA}, sha256Of},
	} {
		binding, err := TLSServerEndPoint(tc.cert)
		require.NoError(t, err, name)
		require.Equal(t, append([]byte("tls-server-end-point:"), tc.hash(tc.cert.Raw)...), binding, name)
	}

	_, err = TLSServerEndPoint(certificate(x509.PureEd25519, edKey, edKey.Public()))
	require.ErrorContains(t, err, "Ed25519", "RFC 5929 leaves an algorithm without a single hash undefined")
}
