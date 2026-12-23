package spnego

import (
	"bytes"
	"crypto"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // RFC 4121 section 4.1.1.2 fixes MD5 for channel bindings
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/types"
	cryptoasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// mechanism is an object identifier's DER contents, compared without decoding.
type mechanism string

const (
	mechSPNEGO mechanism = "\x2b\x06\x01\x05\x05\x02"
	mechKRB5   mechanism = "\x2a\x86\x48\x86\xf7\x12\x01\x02\x02"
	// mechMSKRB5 is KRB5 with one digit lost to a 16-bit overflow in Windows
	// 2000, which Windows still lists first.
	mechMSKRB5 mechanism = "\x2a\x86\x48\x82\xf7\x12\x01\x02\x02"
)

// kerberosMechanism returns the constant that oid spells, or "" for another
// mechanism, so that nothing holds on to the request's buffer.
func kerberosMechanism(oid []byte) mechanism {
	switch mechanism(oid) {
	case mechKRB5:
		return mechKRB5
	case mechMSKRB5:
		return mechMSKRB5
	default:
		return ""
	}
}

// tokenID says which message a KRB5 context token carries, RFC 4121 section 4.1.
type tokenID uint16

const (
	tokenAPReq    tokenID = 0x0100
	tokenAPRep    tokenID = 0x0200
	tokenKRBError tokenID = 0x0300
)

// frameToken applies the framing of RFC 2743 section 3.1 to a KRB5 message.
func frameToken(mech mechanism, id tokenID, message []byte) []byte {
	return element(applicationTag(0),
		element(cryptoasn1.OBJECT_IDENTIFIER, []byte(mech)),
		[]byte{byte(id >> 8), byte(id)},
		message,
	)
}

// MIC tokens, RFC 4121 section 4.2.6.1.
const (
	micHeaderSize     = 16
	micSentByAcceptor = 0x01
	// micKnownFlags are those that RFC 4121 section 4.2.2 gives a meaning.
	micKnownFlags = 0x07
)

var (
	errBadMIC    = errors.New("the mechListMIC does not verify")
	errLegacyMIC = errors.New("the mechListMIC formats of RC4 and triple DES are not supported")
)

func micHeader(flags byte, seqNumber uint64) []byte {
	return binary.BigEndian.AppendUint64([]byte{0x04, 0x04, flags, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}, seqNumber)
}

// signMIC is this acceptor's GSS_GetMIC.
func signMIC(key types.EncryptionKey, seqNumber uint32, message []byte) ([]byte, error) {
	if _, ok := aesProfileFor(key.KeyType); !ok {
		return nil, errLegacyMIC
	}
	header := micHeader(micSentByAcceptor, uint64(seqNumber))
	sum, err := keyedChecksum(key, keyusage.GSSAPI_ACCEPTOR_SIGN, message, header)
	if err != nil {
		return nil, err
	}
	return append(header, sum...), nil
}

// verifyMIC checks a MIC made by the client. Its sequence number is left alone:
// a mechListMIC is used once, with the exchange that made its key.
func verifyMIC(key types.EncryptionKey, message, token []byte) error {
	if _, ok := aesProfileFor(key.KeyType); !ok {
		return errLegacyMIC
	}
	if len(token) < micHeaderSize {
		return errBadMIC
	}
	header, sum := token[:micHeaderSize], token[micHeaderSize:]
	// With none of the known flags the client made it, over no subkey of this
	// acceptor's. The others are to be ignored.
	if !bytes.Equal(header[:8], micHeader(header[2]&^micKnownFlags, 0)[:8]) {
		return errBadMIC
	}
	want, err := keyedChecksum(key, keyusage.GSSAPI_INITIATOR_SIGN, message, header)
	if err != nil || !hmac.Equal(want, sum) {
		return errBadMIC
	}
	return nil
}

// bindingHash is the Bnd field for bindings that name no addresses, which is
// how RFC 5554 maps a channel binding onto GSS-API.
func bindingHash(data []byte) [md5.Size]byte {
	message := make([]byte, 16, 20+len(data))
	message = binary.LittleEndian.AppendUint32(message, uint32(len(data))) //nolint:gosec // a certificate hash
	return md5.Sum(append(message, data...))                               //nolint:gosec // see the import
}

// TLSServerEndPoint is the tls-server-end-point channel binding of RFC 5929 for
// the certificate a TLS endpoint presents, for use in Config.ChannelBindings.
// Behind a proxy that terminates TLS, that is the proxy's certificate.
func TLSServerEndPoint(cert *x509.Certificate) ([]byte, error) {
	var hash crypto.Hash
	switch cert.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA, x509.ECDSAWithSHA1,
		x509.SHA256WithRSA, x509.SHA256WithRSAPSS, x509.ECDSAWithSHA256:
		hash = crypto.SHA256
	case x509.SHA384WithRSA, x509.SHA384WithRSAPSS, x509.ECDSAWithSHA384:
		hash = crypto.SHA384
	case x509.SHA512WithRSA, x509.SHA512WithRSAPSS, x509.ECDSAWithSHA512:
		hash = crypto.SHA512
	default:
		return nil, fmt.Errorf("RFC 5929 defines no tls-server-end-point for a %s certificate", cert.SignatureAlgorithm)
	}
	h := hash.New()
	h.Write(cert.Raw)
	return h.Sum([]byte("tls-server-end-point:")), nil
}
