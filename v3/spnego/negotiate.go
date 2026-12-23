package spnego

import (
	"bytes"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/valyala/fasthttp"
	cryptoasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// negotiateScheme names the authentication scheme, and by itself is the
// challenge that opens it, RFC 4559 section 4.1.
const negotiateScheme = "Negotiate"

const (
	// maxMechList bounds what a client has remembered between two requests, or
	// logged. Real lists are shorter than a tenth of this.
	maxMechList = 512
	// maxPending is how many unfinished negotiations are remembered at least.
	maxPending = 2048
	// pendingTimeout is how long a client has for its next leg.
	pendingTimeout = time.Minute
)

var (
	errTwoCredentials = errors.New("the request carries more than one Authorization field")
	errMissingMIC     = errors.New("the client left out the mechListMIC it was asked for")
	errUnexpectedMIC  = errors.New("the mechListMIC is for a negotiation this server does not remember")
	errNotKerberos    = errors.New("the mechanism token is not a Kerberos one")
	errNTLM           = errors.New("the token is NTLM, which is not supported: the client could not get a Kerberos ticket")
	errUnreadable     = errors.New("the token does not decode as SPNEGO or Kerberos")
)

// negState is the acceptor's answer, RFC 4178 section 4.2.2.
type negState uint8

const (
	negAcceptCompleted negState = iota
	negAcceptIncomplete
	negReject
	negRequestMIC
)

// negInit is a client's first token, RFC 4178 section 4.2.1.
type negInit struct {
	// mechList is the DER of the MechTypeList, which is what the MICs cover.
	mechList []byte
	// mech is the first Kerberos on the list, or "".
	mech mechanism
	// preferred is whether nothing on the list comes before mech.
	preferred bool
	token     []byte
	mic       []byte
}

func (d der) negInit() (init negInit) {
	seq := d.sequence()
	mechTypes := seq.field(0)
	init.mechList = mechTypes.rest
	first := true
	for list := mechTypes.sequence(); list.more(); first = false {
		mech := kerberosMechanism(list.next(cryptoasn1.OBJECT_IDENTIFIER).rest)
		if init.mech == "" && mech != "" {
			init.mech, init.preferred = mech, first
		}
	}
	seq.optional(1) // reqFlags, which an acceptor MUST ignore
	if token, ok := seq.optional(2); ok {
		init.token = token.octets()
	}
	if mic, ok := seq.optional(3); ok {
		init.mic = mic.octets()
	}
	return init
}

// negResp is a client's later token, RFC 4178 section 4.2.2.
type negResp struct {
	token []byte
	mic   []byte
}

func (d der) negResp() (resp negResp) {
	seq := d.sequence()
	// The state and the mechanism are not the client's to decide.
	seq.optional(0)
	seq.optional(1)
	if token, ok := seq.optional(2); ok {
		resp.token = token.octets()
	}
	if mic, ok := seq.optional(3); ok {
		resp.mic = mic.octets()
	}
	return resp
}

// krb5Token is a KRB5 context token taken apart, RFC 4121 section 4.1.
type krb5Token struct {
	mech    mechanism
	id      tokenID
	message []byte
}

func parseKRB5Token(b []byte) (token krb5Token, ok bool) {
	d := newDER(b)
	framed := d.only(applicationTag(0))
	token.mech = kerberosMechanism(framed.next(cryptoasn1.OBJECT_IDENTIFIER).rest)
	d.check(token.mech != "" && framed.rest.ReadUint16((*uint16)(&token.id)))
	token.message = framed.rest
	return token, !*d.bad
}

// answer is what a client is sent back.
type answer struct {
	// raw is set for a client that sent Kerberos without SPNEGO around it, and
	// expects the same.
	raw   bool
	state negState
	// mech belongs in the first answer only.
	mech  mechanism
	token []byte
	mic   []byte
}

// header is the WWW-Authenticate value that carries the answer.
func (r answer) header() string {
	token := r.token
	if !r.raw {
		token = r.negTokenResp()
	}
	if len(token) == 0 {
		return negotiateScheme
	}
	return negotiateScheme + " " + base64.StdEncoding.EncodeToString(token)
}

func (r answer) negTokenResp() []byte {
	var mech, token, mic []byte
	if r.mech != "" {
		mech = element(contextTag(1), element(cryptoasn1.OBJECT_IDENTIFIER, []byte(r.mech)))
	}
	if r.token != nil {
		token = element(contextTag(2), element(cryptoasn1.OCTET_STRING, r.token))
	}
	if r.mic != nil {
		mic = element(contextTag(3), element(cryptoasn1.OCTET_STRING, r.mic))
	}
	state := element(contextTag(0), element(cryptoasn1.ENUM, []byte{byte(r.state)}))
	return element(contextTag(1), element(cryptoasn1.SEQUENCE, state, mech, token, mic))
}

// verdict is how a request's credentials were judged.
type verdict struct {
	// identity is the client, nil unless it has proved who it is.
	identity *credentials.Credentials
	// header is the WWW-Authenticate value to answer with, "" for none.
	header string
	// reason is why credentials were refused, nil when there were none or a leg
	// is still to come.
	reason error
	// refused says the exchange is over, where otherwise the client may go on.
	refused bool
}

// refusal ends an exchange. The Kerberos token goes to a client that waits for
// one; for the others, RFC 4178 has the state say it all.
func refusal(reply answer, reason error, token []byte) verdict {
	reply.state, reply.token, reply.mic = negReject, token, nil
	if token == nil {
		reply.mech = ""
	}
	return verdict{header: reply.header(), reason: reason, refused: true}
}

// unreadable answers a token that is no part of an exchange with the mechanism
// that would be.
func unreadable(reason error) verdict {
	return verdict{header: answer{state: negAcceptIncomplete, mech: mechKRB5}.header(), reason: reason}
}

// negotiateToken returns the token in an Authorization field, RFC 9110 section
// 11.4: a scheme in either case, one space or more, and the token.
func negotiateToken(field string) string {
	const size = len(negotiateScheme)
	if len(field) <= size || field[size] != ' ' || !strings.EqualFold(field[:size], negotiateScheme) {
		return ""
	}
	return strings.Trim(field[size:], " ")
}

// countAuthorization counts the Authorization fields, empty ones too. It goes
// through them all because fasthttp's PeekAll misses a name in lower case when
// the application sets DisableHeaderNormalizing.
func countAuthorization(header *fasthttp.RequestHeader) int {
	n := 0
	for name := range header.All() {
		if bytes.EqualFold(name, []byte(fiber.HeaderAuthorization)) {
			n++
		}
	}
	return n
}

// judge reads the credentials in the request and answers them.
func (a attempt) judge() (verdict, *fault) {
	if countAuthorization(&a.ctx.RequestCtx().Request.Header) > 1 {
		return refusal(answer{}, errTwoCredentials, nil), nil
	}
	encoded := negotiateToken(a.ctx.Get(fiber.HeaderAuthorization))
	if encoded == "" {
		return verdict{header: negotiateScheme}, nil
	}
	token, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return unreadable(fmt.Errorf("the token does not decode: %w", err)), nil
	}

	d := newDER(token)
	if d.rest.PeekASN1Tag(contextTag(1)) {
		if resp := d.only(contextTag(1)).negResp(); !*d.bad {
			return a.followUp(resp)
		}
		return unreadable(errUnreadable), nil
	}
	if _, ok := parseKRB5Token(token); ok {
		return a.establish(negotiation{}, token, nil, answer{raw: true})
	}
	if bytes.HasPrefix(token, []byte("NTLMSSP\x00")) {
		return unreadable(errNTLM), nil
	}
	framed := d.only(applicationTag(0))
	mech := framed.next(cryptoasn1.OBJECT_IDENTIFIER).rest
	init := framed.only(contextTag(0)).negInit()
	if *d.bad || mechanism(mech) != mechSPNEGO {
		return unreadable(errUnreadable), nil
	}
	return a.begin(init)
}

// begin answers a client's first token. RFC 4178 section 3.1: the first
// mechanism on its list that this service has is the one.
func (a attempt) begin(init negInit) (verdict, *fault) {
	if len(init.mechList) > maxMechList {
		return refusal(answer{}, fmt.Errorf("the client's mechanism list takes %d bytes", len(init.mechList)), nil), nil
	}
	if init.mech == "" {
		return refusal(answer{}, fmt.Errorf("the client offers no Kerberos, only %s", spellOut(init.mechList)), nil), nil
	}
	reply := answer{mech: init.mech}
	n := negotiation{mechList: init.mechList, micRequired: !init.preferred}
	if init.preferred && len(init.token) > 0 {
		return a.establish(n, init.token, init.mic, reply)
	}
	reply.state = negAcceptIncomplete
	if n.micRequired {
		reply.state = negRequestMIC
	}
	a.pending.put(a.connection(), n.keep(a.now))
	return verdict{header: reply.header()}, nil
}

// spellOut makes a mechanism list readable for the log.
func spellOut(mechList []byte) string {
	var mechs []asn1.ObjectIdentifier
	if _, err := asn1.Unmarshal(mechList, &mechs); err != nil {
		return "an unreadable list"
	}
	return fmt.Sprint(mechs)
}

// followUp answers a client's later token.
func (a attempt) followUp(resp negResp) (verdict, *fault) {
	n, remembered := a.pending.take(a.connection())
	if remembered && a.now.After(n.expires) {
		n, remembered = negotiation{}, false
	}
	switch {
	case len(resp.token) == 0 && n.identity != nil:
		err := verifyMIC(n.key, n.mechList, resp.mic)
		if err == nil {
			// The ticket may have come over another channel than this leg.
			err = a.checkChannel(n.channel)
		}
		if err != nil {
			return refusal(answer{}, err, nil), nil
		}
		return verdict{identity: n.identity}, nil
	case resp.mic != nil && !remembered:
		return refusal(answer{}, errUnexpectedMIC, nil), nil
	default:
		return a.establish(n, resp.token, resp.mic, answer{})
	}
}

// establish has Kerberos judge a mechanism token, and exchanges the MICs that
// protect the choice of Kerberos, RFC 4178 section 5.
func (a attempt) establish(n negotiation, token, mic []byte, reply answer) (verdict, *fault) {
	krb5, ok := parseKRB5Token(token)
	if !ok {
		return refusal(reply, errNotKerberos, nil), nil
	}
	if krb5.id != tokenAPReq {
		return a.askAgain(n, krb5, reply), nil
	}
	x, err := a.accept(krb5.message)
	if failure, ok := errors.AsType[*fault](err); ok {
		return verdict{}, failure
	}
	if err != nil {
		return refusal(reply, err, x.explain(krb5.mech, err)), nil
	}

	key := x.contextKey()
	if x.gssFlags&gssInteg == 0 {
		// Without integrity protection there are no MICs.
		n.micRequired = false
	}
	if mic != nil {
		err = verifyMIC(key, n.mechList, mic)
	} else if n.micRequired && !x.mutual() {
		// The client had the last word, and this was it.
		err = errMissingMIC
	}
	if err != nil {
		return refusal(reply, err, nil), nil
	}
	if x.mutual() {
		message, err := x.apRep()
		if err != nil {
			return verdict{}, &fault{kind: ErrSPNEGOHandlerFailed, cause: err}
		}
		reply.token = frameToken(krb5.mech, tokenAPRep, message)
	}
	if mic != nil || n.micRequired {
		if reply.mic, err = signMIC(key, x.seqNumber, n.mechList); err != nil {
			return refusal(reply, err, nil), nil
		}
	}
	identity := x.identity()
	if n.micRequired && mic == nil {
		n.identity, n.key, n.channel = identity, key, x.channel
		a.pending.put(a.connection(), n.keep(a.now))
		reply.state = negAcceptIncomplete
		return verdict{header: reply.header()}, nil
	}
	reply.state = negAcceptCompleted
	if reply.raw && reply.token == nil {
		return verdict{identity: identity}, nil
	}
	return verdict{identity: identity, header: reply.header()}, nil
}

// askAgain answers a KRB5 token of an unknown kind, which RFC 4121 section 4.1
// has met with a KRB_ERROR and another chance. Kerberos starts over with that, so
// only what was said of the mechanisms is kept.
func (a attempt) askAgain(n negotiation, krb5 krb5Token, reply answer) verdict {
	a.pending.put(a.connection(), negotiation{mechList: n.mechList, micRequired: n.micRequired}.keep(a.now))
	x := &exchange{now: a.now}
	reply.state, reply.token = negAcceptIncomplete, x.krbError(krb5.mech, errorcode.KRB_AP_ERR_MSG_TYPE)
	return verdict{
		header: reply.header(),
		reason: refuse(errorcode.KRB_AP_ERR_MSG_TYPE, "the Kerberos token is of type %#04x", uint16(krb5.id)),
	}
}

// explain is the KRB_ERROR token for a refusal, or nil for a client that does
// not wait for a token: one that did not ask for mutual authentication has
// finished its side, and would only choke on it.
func (x *exchange) explain(mech mechanism, reason error) []byte {
	if krbErr, ok := errors.AsType[messages.KRBError](reason); ok && x.mutual() {
		return x.krbError(mech, krbErr.ErrorCode)
	}
	return nil
}

// connection tells clients apart: by fasthttp's number for the connection and by
// their address, which a middleware may have learned from a proxy.
//
// An adaptor gives every request a new number and does not count the requests of
// a connection, so behind one the address has to do. Where another middleware has
// taken the port off that, all clients of a host are one.
type connection struct {
	id   uint64
	peer netip.AddrPort
}

func (a attempt) connection() (c connection) {
	ctx := a.ctx.RequestCtx()
	if peer, ok := ctx.RemoteAddr().(*net.TCPAddr); ok {
		c.peer = peer.AddrPort()
	}
	if ctx.ConnRequestNum() > 0 || c.peer.Port() == 0 {
		c.id = ctx.ConnID()
	}
	return c
}

// negotiation is what has to be remembered between two legs of an exchange on
// one connection. It never lets anyone in by itself, for a proxy may put several
// clients on a connection: whatever comes next has to be proof enough.
type negotiation struct {
	mechList []byte
	// micRequired is set when Kerberos was not the client's first choice.
	micRequired bool
	// identity is set when all that is missing is the client's MIC under key. The
	// request that brings it has to come over the client's channel, too.
	identity *credentials.Credentials
	key      types.EncryptionKey
	channel  channel
	expires  time.Time
}

// keep readies a negotiation for being remembered, apart from the request it
// was read from.
func (n negotiation) keep(now time.Time) negotiation {
	n.mechList = bytes.Clone(n.mechList)
	n.expires = now.Add(pendingTimeout)
	return n
}
