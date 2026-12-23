package spnego

import (
	"bytes"
	"fmt"
	"time"

	"github.com/jcmturner/gokrb5/v8/iana"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	cryptoasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// refuse is why credentials were turned down, under the RFC 4120 section 7.5.9
// code the client is owed. The text is for this service's own diagnostics.
func refuse(code int32, format string, args ...any) error {
	return messages.KRBError{
		PVNO:      iana.PVNO,
		MsgType:   msgtype.KRB_ERROR,
		ErrorCode: code,
		EText:     fmt.Sprintf(format, args...),
	}
}

// sealed is an EncryptedData, RFC 4120 section 5.2.9.
type sealed struct {
	etype int32
	// kvno is zero when the message named no version.
	kvno   uint32
	cipher []byte
}

func (d der) sealed() (s sealed) {
	seq := d.sequence()
	s.etype = seq.field(0).word()
	if kvno, ok := seq.optional(1); ok {
		s.kvno = uint32(kvno.word()) //nolint:gosec // see word
	}
	s.cipher = seq.field(2).octets()
	return s
}

func (d der) principal() (name types.PrincipalName) {
	seq := d.sequence()
	name.NameType = seq.field(0).word()
	for parts := seq.field(1).sequence(); parts.more(); {
		part := parts.next(cryptoasn1.GeneralString)
		name.NameString = append(name.NameString, string(part.rest))
	}
	return name
}

// encryptionKey copies the key, which outlives the message it came in.
func (d der) encryptionKey() (key types.EncryptionKey) {
	seq := d.sequence()
	key.KeyType = seq.field(0).word()
	key.KeyValue = bytes.Clone(seq.field(1).octets())
	return key
}

func (d der) checksum() *types.Checksum {
	seq := d.sequence()
	return &types.Checksum{CksumType: seq.field(0).word(), Checksum: seq.field(1).octets()}
}

// hostAddresses copies them, for the same reason.
func (d der) hostAddresses() (addresses []types.HostAddress) {
	for list := d.sequence(); list.more(); {
		seq := list.next(cryptoasn1.SEQUENCE)
		addresses = append(addresses, types.HostAddress{AddrType: seq.field(0).word(), Address: bytes.Clone(seq.field(1).octets())})
	}
	return addresses
}

func (d der) authorizationData() (elements types.AuthorizationData) {
	for list := d.sequence(); list.more(); {
		seq := list.next(cryptoasn1.SEQUENCE)
		elements = append(elements, types.AuthorizationDataEntry{ADType: seq.field(0).word(), ADData: seq.field(1).octets()})
	}
	return elements
}

// apReq is the cleartext of a KRB_AP_REQ and of the ticket in it, RFC 4120
// sections 5.5.1 and 5.3. Nothing vouches for any of it yet.
type apReq struct {
	mutual        bool
	useSessionKey bool
	realm         string
	sname         types.PrincipalName
	ticket        sealed
	authenticator sealed
}

// parseAPReq reports a wrong message type and then a wrong version by name, in
// the order of RFC 4120 section 3.2.3.
func parseAPReq(b []byte) (req apReq, err error) {
	d := newDER(b)
	seq := d.only(applicationTag(asnAppTag.APREQ)).sequence()
	version, msgType := seq.field(0).integer(), seq.field(1).integer()
	options := seq.field(2).flags()
	req.useSessionKey = options.has(flags.APOptionUseSessionKey)
	req.mutual = options.has(flags.APOptionMutualRequired)

	ticket := seq.field(3).only(applicationTag(asnAppTag.Ticket)).sequence()
	ticketVersion := ticket.field(0).integer()
	req.realm = ticket.field(1).text()
	req.sname = ticket.field(2).principal()
	req.ticket = ticket.field(3).sealed()

	req.authenticator = seq.field(4).sealed()
	switch {
	case *d.bad:
		return req, refuse(errorcode.KRB_AP_ERR_MSG_TYPE, "the request does not decode as a KRB_AP_REQ")
	case msgType != msgtype.KRB_AP_REQ:
		return req, refuse(errorcode.KRB_AP_ERR_MSG_TYPE, "message type %d", msgType)
	case version != iana.PVNO || ticketVersion != iana.PVNO:
		return req, refuse(errorcode.KRB_AP_ERR_BADVERSION, "protocol version %d, ticket version %d", version, ticketVersion)
	default:
		return req, nil
	}
}

// ticketPart is what the KDC sealed for this service, RFC 4120 section 5.3.
type ticketPart struct {
	flags         flagSet
	key           types.EncryptionKey
	crealm        string
	cname         types.PrincipalName
	transitedType int32
	transited     string
	authTime      time.Time
	// startTime is zero when the ticket is good from authTime on.
	startTime time.Time
	endTime   time.Time
	addresses []types.HostAddress
	authData  types.AuthorizationData
}

// parseTicketPart ignores what follows the message, as triple DES pads it.
func parseTicketPart(b []byte) (ticket ticketPart, err error) {
	d := newDER(b)
	seq := d.next(applicationTag(asnAppTag.EncTicketPart)).sequence()
	ticket.flags = seq.field(0).flags()
	ticket.key = seq.field(1).encryptionKey()
	ticket.crealm = seq.field(2).text()
	ticket.cname = seq.field(3).principal()
	transited := seq.field(4).sequence()
	ticket.transitedType = transited.field(0).word()
	ticket.transited = string(transited.field(1).octets())
	ticket.authTime = seq.field(5).time()
	if start, ok := seq.optional(6); ok {
		ticket.startTime = start.time()
	}
	ticket.endTime = seq.field(7).time()
	seq.optional(8) // renew-till is between the client and the KDC
	if addresses, ok := seq.optional(9); ok {
		ticket.addresses = addresses.hostAddresses()
	}
	if elements, ok := seq.optional(10); ok {
		ticket.authData = elements.authorizationData()
	}
	if *d.bad {
		return ticket, refuse(errorcode.KRB_ERR_GENERIC, "the ticket does not decode")
	}
	return ticket, nil
}

// authenticator is what the client sealed to prove it holds the session key,
// RFC 4120 section 5.5.1.
type authenticator struct {
	version int64
	crealm  string
	cname   types.PrincipalName
	// checksum is nil when the client sent none.
	checksum *types.Checksum
	cusec    int64
	ctime    time.Time
	// subKey is empty when the client chose none.
	subKey    types.EncryptionKey
	seqNumber uint32
	authData  types.AuthorizationData
}

func parseAuthenticator(b []byte) (auth authenticator, err error) {
	d := newDER(b)
	seq := d.next(applicationTag(asnAppTag.Authenticator)).sequence()
	auth.version = seq.field(0).integer()
	auth.crealm = seq.field(1).text()
	auth.cname = seq.field(2).principal()
	if checksum, ok := seq.optional(3); ok {
		auth.checksum = checksum.checksum()
	}
	auth.cusec = seq.field(4).integer()
	auth.ctime = seq.field(5).time()
	if subKey, ok := seq.optional(6); ok {
		auth.subKey = subKey.encryptionKey()
	}
	if seqNumber, ok := seq.optional(7); ok {
		auth.seqNumber = uint32(seqNumber.word()) //nolint:gosec // see word
	}
	if elements, ok := seq.optional(8); ok {
		auth.authData = elements.authorizationData()
	}
	if *d.bad {
		return auth, refuse(errorcode.KRB_ERR_GENERIC, "the authenticator does not decode")
	}
	return auth, nil
}
