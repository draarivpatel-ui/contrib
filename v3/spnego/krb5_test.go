package spnego

import (
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/jcmturner/gokrb5/v8/iana/addrtype"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
)

// apReqBytes is the bare KRB_AP_REQ of a forged request.
func apReqBytes(t *testing.T, request forged) []byte {
	t.Helper()
	var framed asn1.RawValue
	_, err := asn1.Unmarshal(request.mechToken, &framed)
	require.NoError(t, err)
	var mech asn1.ObjectIdentifier
	inner, err := asn1.Unmarshal(framed.Bytes, &mech)
	require.NoError(t, err)
	return inner[2:]
}

// openForged decrypts both halves of a request with the production sealer.
func openForged(t *testing.T, kdc *testKDC, request forged) (req apReq, ticket, authenticator []byte) {
	t.Helper()
	req, err := parseAPReq(apReqBytes(t, request))
	require.NoError(t, err)
	s, err := newSealer(kdc.serviceKey(t), keyusage.KDC_REP_TICKET)
	require.NoError(t, err)
	ticket, err = s.open(req.ticket.cipher)
	require.NoError(t, err)
	s, err = newSealer(request.sessionKey, keyusage.AP_REQ_AUTHENTICATOR)
	require.NoError(t, err)
	authenticator, err = s.open(req.authenticator.cipher)
	require.NoError(t, err)
	return req, ticket, authenticator
}

// Every field, optional ones included, against gokrb5's encoder.
func TestDecodesWhatGokrb5Encodes(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	var want *forgery
	request := kdc.forge(t, func(f *forgery) {
		want = f
		f.apOptions = []int{flags.APOptionMutualRequired}
		types.SetFlag(&f.enc.Flags, flags.TransitedPolicyChecked)
		f.enc.Transited = messages.TransitedEncoding{TRType: 1, Contents: []byte("EDU,MIT.")}
		f.enc.RenewTill = f.enc.EndTime.Add(time.Hour)
		f.enc.CAddr = types.HostAddresses{{AddrType: addrtype.IPv4, Address: []byte{192, 0, 2, 1}}}
		f.enc.AuthorizationData = types.AuthorizationData{{ADType: 1, ADData: []byte("ticket")}}
		f.authenticator.AuthorizationData = types.AuthorizationData{{ADType: 1, ADData: []byte("authenticator")}}
	})
	req, ticketBytes, authenticatorBytes := openForged(t, kdc, request)

	require.True(t, req.mutual)
	require.False(t, req.useSessionKey)
	require.Equal(t, testRealm, req.realm)
	require.Equal(t, want.sname, req.sname)
	require.Equal(t, int32(testEtype), req.ticket.etype)
	require.EqualValues(t, testKVNO, req.ticket.kvno)
	require.Zero(t, req.authenticator.kvno, "a session key has no version")

	ticket, err := parseTicketPart(ticketBytes)
	require.NoError(t, err)
	require.True(t, ticket.flags.has(flags.TransitedPolicyChecked))
	require.False(t, ticket.flags.has(flags.Invalid))
	require.Equal(t, want.enc.Key, ticket.key)
	require.Equal(t, want.enc.CRealm, ticket.crealm)
	require.Equal(t, want.enc.CName, ticket.cname)
	require.EqualValues(t, 1, ticket.transitedType)
	require.Equal(t, "EDU,MIT.", ticket.transited)
	require.True(t, want.enc.AuthTime.Equal(ticket.authTime))
	require.True(t, want.enc.StartTime.Equal(ticket.startTime))
	require.True(t, want.enc.EndTime.Equal(ticket.endTime))
	require.Equal(t, []types.HostAddress(want.enc.CAddr), ticket.addresses)
	require.Equal(t, want.enc.AuthorizationData, ticket.authData)

	auth, err := parseAuthenticator(authenticatorBytes)
	require.NoError(t, err)
	require.Equal(t, want.authenticator.CRealm, auth.crealm)
	require.Equal(t, want.authenticator.CName, auth.cname)
	require.Equal(t, want.authenticator.Cksum, *auth.checksum)
	require.EqualValues(t, want.authenticator.Cusec, auth.cusec)
	require.True(t, want.authenticator.CTime.Truncate(time.Second).Equal(auth.ctime))
	require.Equal(t, want.authenticator.SubKey, auth.subKey)
	require.EqualValues(t, want.authenticator.SeqNumber, auth.seqNumber)
	require.Equal(t, want.authenticator.AuthorizationData, auth.authData)
}

// Every field that RFC 4120 marks OPTIONAL, left out.
func TestDecodesMessagesWithoutOptionalFields(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	key := sequence(t, explicit(t, 0, marshal(t, 18)), explicit(t, 1, marshal(t, []byte("key"))))
	realm := generalString(t, testRealm)
	name := sequence(t, explicit(t, 0, marshal(t, 1)), explicit(t, 1, sequence(t, generalString(t, "alice"))))
	stamp := generalizedTime(t, now)

	ticket, err := parseTicketPart(application(t, asnAppTag.EncTicketPart, sequence(t,
		explicit(t, 0, marshal(t, types.NewKrbFlags())),
		explicit(t, 1, key), explicit(t, 2, realm), explicit(t, 3, name),
		explicit(t, 4, sequence(t, explicit(t, 0, marshal(t, 0)), explicit(t, 1, marshal(t, []byte{})))),
		explicit(t, 5, stamp), explicit(t, 7, stamp),
	)))
	require.NoError(t, err)
	require.True(t, ticket.startTime.IsZero())
	require.Empty(t, ticket.addresses)
	require.Empty(t, ticket.authData)

	auth, err := parseAuthenticator(application(t, asnAppTag.Authenticator, sequence(t,
		explicit(t, 0, marshal(t, 5)), explicit(t, 1, realm), explicit(t, 2, name),
		explicit(t, 4, marshal(t, 7)), explicit(t, 5, stamp),
	)))
	require.NoError(t, err)
	require.Nil(t, auth.checksum)
	require.Empty(t, auth.subKey.KeyValue)
	require.Zero(t, auth.seqNumber)
	require.Empty(t, auth.authData)
}

// RFC 4120 section 1.5.1: a request MUST NOT be declined because of a field
// added to a message.
func TestIgnoresFieldsItDoesNotKnow(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	req, err := parseAPReq(apReqBytes(t, kdc.forge(t)))
	require.NoError(t, err)

	var outer, inner asn1.RawValue
	_, err = asn1.Unmarshal(apReqBytes(t, kdc.forge(t)), &outer)
	require.NoError(t, err)
	_, err = asn1.Unmarshal(outer.Bytes, &inner)
	require.NoError(t, err)
	extended := sequence(t, inner.Bytes, explicit(t, 9, marshal(t, 1)))
	again, err := parseAPReq(application(t, asnAppTag.APREQ, extended))
	require.NoError(t, err)
	require.Equal(t, req.sname, again.sname)
}

// RFC 4120 section 5.2.4 makes these unsigned. Windows has sent them signed,
// and a read-only domain controller sets the high bits of a key version.
func TestReadsUnsignedNumbersInEitherSign(t *testing.T) {
	sealedWith := func(kvno any) []byte {
		return sequence(t, explicit(t, 0, marshal(t, 18)), explicit(t, 1, marshal(t, kvno)),
			explicit(t, 2, marshal(t, []byte("cipher"))))
	}
	for _, encoded := range []any{int64(0xFFFF0003), int32(-65533)} {
		d := newDER(sealedWith(encoded))
		require.Equal(t, uint32(0xFFFF0003), d.sealed().kvno)
		require.False(t, *d.bad)
	}
	d := newDER(sealedWith(int64(1) << 32))
	d.sealed()
	require.True(t, *d.bad, "past 32 bits it is neither")
}

func TestRefusesTruncatedMessages(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	request := kdc.forge(t)
	_, ticket, authenticator := openForged(t, kdc, request)
	for name, tc := range map[string]struct {
		message []byte
		parse   func([]byte) error
	}{
		"AP-REQ":        {apReqBytes(t, request), func(b []byte) error { _, err := parseAPReq(b); return err }},
		"EncTicketPart": {ticket, func(b []byte) error { _, err := parseTicketPart(b); return err }},
		"Authenticator": {authenticator, func(b []byte) error { _, err := parseAuthenticator(b); return err }},
	} {
		require.NoError(t, tc.parse(tc.message), name)
		for length := range tc.message {
			require.Error(t, tc.parse(tc.message[:length]), "%s cut to %d bytes", name, length)
		}
	}
}

func generalString(t *testing.T, s string) []byte {
	t.Helper()
	return marshal(t, asn1.RawValue{Tag: asn1.TagGeneralString, Bytes: []byte(s)})
}

func generalizedTime(t *testing.T, at time.Time) []byte {
	t.Helper()
	return marshal(t, asn1.RawValue{Tag: asn1.TagGeneralizedTime, Bytes: []byte(at.Format("20060102150405Z"))})
}

func application(t *testing.T, tag int, content []byte) []byte {
	t.Helper()
	return marshal(t, asn1.RawValue{Class: asn1.ClassApplication, Tag: tag, IsCompound: true, Bytes: content})
}
