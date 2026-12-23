package spnego

import (
	"bytes"
	"crypto/hmac"
	"crypto/md5" //nolint:gosec // RFC 4121 section 4.1.1.2 fixes MD5 for channel bindings
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"log"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/gofiber/fiber/v3"
	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana"
	"github.com/jcmturner/gokrb5/v8/iana/addrtype"
	"github.com/jcmturner/gokrb5/v8/iana/adtype"
	"github.com/jcmturner/gokrb5/v8/iana/asnAppTag"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/flags"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/msgtype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/types"
	cryptoasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

const (
	// defaultClockSkew is the recommendation of RFC 4120 section 8.2.
	defaultClockSkew = 5 * time.Minute
	// flagAnonymous marks a ticket that names no one, RFC 8062 section 3.
	flagAnonymous = 16
	// adCAMMAC is an authorization data type of RFC 7751, which lets a service
	// leave it alone.
	adCAMMAC = 96
	// adAPOptions holds what a client says of itself in its authenticator, and
	// optionCBT that it knows of channel bindings, MS-KILE section 3.2.5.8.
	adAPOptions = 143
	optionCBT   = 0x4000
	// gssMutual and gssInteg are GSS_C_MUTUAL_FLAG and GSS_C_INTEG_FLAG, RFC 4121
	// section 4.1.1.1.
	gssMutual = 2
	gssInteg  = 32
	// maxTickets is how many opened tickets are remembered at least. One takes up
	// 1 to 2 KB, and 64 bytes more for each group its client is in.
	maxTickets = 512
)

// acceptor judges credentials: what New was told, and what requests share.
type acceptor struct {
	cfg Config
	// log is nil when nobody reads the diagnostics.
	log  *log.Logger
	skew time.Duration
	// principal names the key for every ticket, or is nil to go by the ticket.
	principal *types.PrincipalName
	// replays is nil when the configuration has a ReplayCache.
	replays *replayMemory
	pending recent[connection, negotiation]
	tickets recent[ticketID, *ticket]
}

// attempt is one request's credentials being judged.
type attempt struct {
	*acceptor
	ctx    fiber.Ctx
	keytab *keytab.Keytab
	now    time.Time
}

// ticketID is the SHA-256 of a ticket's ciphertext.
type ticketID [sha256.Size]byte

// ticket is one this service has opened. Once accepted it is remembered, so that
// a client pays for the decryption and the PAC once and not with every request.
// From then on it is shared, and nothing in it changes.
type ticket struct {
	ticketPart
	// realm and serviceKey are the service's, and opened it.
	realm      string
	serviceKey types.EncryptionKey
	// opener is for the authenticators that come with it.
	opener *sealer
	// ad is what the PAC says of the client, nil without logon information.
	ad *credentials.ADCredentials
}

// channel is what a client says of the TLS channel that it sends a ticket over.
type channel struct {
	// binding is from the authenticator's checksum, RFC 4121 section 4.1.1. Zeros
	// are none.
	binding [md5.Size]byte
	// aware is set by a client that sends a binding wherever it has a channel.
	aware bool
}

// exchange is one KRB_AP_REQ, filled in as it is verified.
type exchange struct {
	now time.Time
	req apReq
	// ticket and auth are nil until they have been opened.
	ticket *ticket
	auth   *authenticator
	// id is the ticket's, and known whether it has been accepted before.
	id      ticketID
	known   bool
	channel channel
	// gssFlags are from the authenticator's checksum, RFC 4121 section 4.1.1.
	gssFlags uint32
	// seqNumber is the first this service signs with.
	seqNumber uint32
}

// verifications run in the order of RFC 4120 section 3.2.3. The rules that go
// beyond it come last, when the authenticator counts as used: one refused here
// cannot be tried again on a server whose rules it would pass.
var verifications = [...]func(attempt, *exchange) error{
	attempt.openTicket,
	attempt.openAuthenticator,
	attempt.checkAddress,
	attempt.checkFreshness,
	attempt.checkValidity,
	attempt.checkBinding,
	attempt.vet,
}

// accept judges a KRB_AP_REQ. The exchange comes back with a refusal too, for
// what the client is told.
func (a attempt) accept(message []byte) (*exchange, error) {
	x := &exchange{now: a.now}
	var err error
	if x.req, err = parseAPReq(message); err != nil {
		return x, err
	}
	for _, verify := range verifications {
		if err = verify(a, x); err != nil {
			return x, err
		}
	}
	if !x.known {
		x.ticket.authData = nil // it has been read, and is most of the ticket
		a.tickets.put(x.id, x.ticket)
	}
	return x, nil
}

func (a attempt) openTicket(x *exchange) error {
	if x.req.useSessionKey {
		return refuse(errorcode.KRB_AP_ERR_NO_TGT, "user-to-user authentication is not supported")
	}
	if err := a.checkKeyType("the ticket", x.req.ticket.etype); err != nil {
		return err
	}
	key, err := a.findKey(&x.req)
	if err != nil {
		return err
	}
	x.id = sha256.Sum256(x.req.ticket.cipher)
	if t, ok := a.tickets.get(x.id); ok && t.realm == x.req.realm && sameKey(t.serviceKey, key) {
		x.ticket, x.known = t, true
		return nil
	}
	opener, err := newSealer(key, keyusage.KDC_REP_TICKET)
	if err != nil {
		return refuse(errorcode.KRB_ERR_GENERIC, "the service key is unusable: %v", err)
	}
	plaintext, err := opener.open(x.req.ticket.cipher)
	if err != nil {
		return refuse(errorcode.KRB_AP_ERR_BAD_INTEGRITY, "the service key does not open the ticket; is the keytab out of date?")
	}
	part, err := parseTicketPart(plaintext)
	if err != nil {
		return err
	}
	key.KeyValue = bytes.Clone(key.KeyValue) // the keytab is the application's
	x.ticket = &ticket{ticketPart: part, realm: x.req.realm, serviceKey: key}
	return a.checkKeyType("the session key", part.key.KeyType)
}

func sameKey(a, b types.EncryptionKey) bool {
	return a.KeyType == b.KeyType && bytes.Equal(a.KeyValue, b.KeyValue)
}

func (a attempt) checkKeyType(what string, etype int32) error {
	if _, ok := aesProfileFor(etype); !ok && a.cfg.RequireAES {
		return refuse(errorcode.KRB_ERR_GENERIC, "%s is of encryption type %d, and RequireAES is set", what, etype)
	}
	return nil
}

// findKey looks up the key the ticket says it was sealed with.
func (a attempt) findKey(req *apReq) (types.EncryptionKey, error) {
	name := req.sname
	if a.principal != nil {
		name = *a.principal
	}
	// A keytab may record only the low 8 bits of a version. Should those pick the
	// wrong key, the ticket does not open.
	for _, kvno := range []uint32{req.ticket.kvno, req.ticket.kvno & 0xFF} {
		if key, _, err := a.keytab.GetEncryptionKey(name, req.realm, int(kvno), req.ticket.etype); err == nil {
			return key, nil
		}
	}
	code := errorcode.KRB_AP_ERR_NOKEY
	if _, _, err := a.keytab.GetEncryptionKey(name, req.realm, 0, req.ticket.etype); err == nil {
		code = errorcode.KRB_AP_ERR_BADKEYVER
	}
	return types.EncryptionKey{}, refuse(code, "the keytab has no key for %s with version %d and encryption type %d",
		quoteForLog([]byte(name.PrincipalNameString()+"@"+req.realm)), req.ticket.kvno, req.ticket.etype)
}

func (a attempt) openAuthenticator(x *exchange) error {
	if !x.known {
		var err error
		if x.ticket.opener, err = newSealer(x.ticket.key, keyusage.AP_REQ_AUTHENTICATOR); err != nil {
			return refuse(errorcode.KRB_ERR_GENERIC, "the session key is unusable: %v", err)
		}
	}
	plaintext, err := x.ticket.opener.open(x.req.authenticator.cipher)
	if err != nil {
		return refuse(errorcode.KRB_AP_ERR_BAD_INTEGRITY, "the session key does not open the authenticator")
	}
	auth, err := parseAuthenticator(plaintext)
	if err != nil {
		return err
	}
	x.auth, x.seqNumber = &auth, auth.seqNumber
	if err = x.readChecksum(); err != nil {
		return err
	}
	switch {
	case auth.version != iana.PVNO:
		return refuse(errorcode.KRB_AP_ERR_BADVERSION, "authenticator version %d", auth.version)
	case !auth.cname.Equal(x.ticket.cname) || auth.crealm != x.ticket.crealm:
		return refuse(errorcode.KRB_AP_ERR_BADMATCH, "the ticket was not issued to the client that sent it")
	default:
		return nil
	}
}

// readChecksum takes the GSS-API fields out of the authenticator's checksum.
// Clients have been known to leave it out, and others to send a real checksum,
// which is over nothing.
func (x *exchange) readChecksum() error {
	checksum := x.auth.checksum
	if checksum == nil {
		return nil
	}
	if checksum.CksumType != chksumtype.GSSAPI {
		return x.verifyChecksum(checksum)
	}
	const bindingAt, flagsAt, end = 4, 4 + md5.Size, 24
	fields := checksum.Checksum
	if len(fields) < end || binary.LittleEndian.Uint32(fields) != md5.Size {
		return refuse(errorcode.KRB_AP_ERR_INAPP_CKSUM, "the authenticator's GSS-API checksum does not decode")
	}
	x.channel.binding = [md5.Size]byte(fields[bindingAt:flagsAt])
	x.gssFlags = binary.LittleEndian.Uint32(fields[flagsAt:end])
	return nil
}

func (x *exchange) verifyChecksum(checksum *types.Checksum) error {
	et, err := crypto.GetEtype(x.ticket.key.KeyType)
	if err != nil || et.GetHashID() != checksum.CksumType {
		return refuse(errorcode.KRB_AP_ERR_INAPP_CKSUM, "the authenticator's checksum is of type %d", checksum.CksumType)
	}
	want, err := keyedChecksum(x.ticket.key, keyusage.AP_REQ_AUTHENTICATOR_CHKSUM)
	if err != nil || !hmac.Equal(want, checksum.Checksum) {
		return refuse(errorcode.KRB_AP_ERR_MODIFIED, "the authenticator's checksum does not verify")
	}
	return nil
}

// checkAddress compares the addresses a ticket is good for, if it names any,
// with the peer the connection comes from.
func (a attempt) checkAddress(x *exchange) error {
	addresses := x.ticket.addresses
	if len(addresses) == 1 && addresses[0].AddrType == addrtype.NetBios {
		// What Windows calls itself. MIT's KDC copies it into the ticket, and MIT's
		// libraries ignore it there, for a peer cannot be told by it.
		addresses = nil
	}
	if len(addresses) == 0 {
		if a.cfg.RequireHostAddress {
			return refuse(errorcode.KRB_AP_ERR_BADADDR, "the ticket names no address, and one is required")
		}
		return nil
	}
	peer := a.ctx.RequestCtx().RemoteAddr()
	if address, ok := hostAddress(peer); !ok || !slices.ContainsFunc(addresses, address.Equal) {
		return refuse(errorcode.KRB_AP_ERR_BADADDR, "the ticket is not good for a connection from %s", peer)
	}
	return nil
}

func hostAddress(peer net.Addr) (address types.HostAddress, ok bool) {
	endpoint, err := netip.ParseAddrPort(peer.String())
	if err != nil {
		return address, false
	}
	ip := endpoint.Addr().Unmap()
	address = types.HostAddress{AddrType: addrtype.IPv6, Address: ip.AsSlice()}
	if ip.Is4() {
		address.AddrType = addrtype.IPv4
	}
	return address, true
}

// checkFreshness holds the authenticator to the clock skew and to one use.
func (a attempt) checkFreshness(x *exchange) error {
	if x.auth.cusec < 0 || x.auth.cusec >= int64(time.Second/time.Microsecond) {
		return refuse(errorcode.KRB_ERR_GENERIC, "the authenticator was made %d microseconds into a second", x.auth.cusec)
	}
	made := x.auth.ctime.Add(time.Duration(x.auth.cusec) * time.Microsecond)
	off := made.Sub(x.now)
	if off.Abs() > a.skew {
		return refuse(errorcode.KRB_AP_ERR_SKEW, "the client's clock read %s, %s from this one",
			made.Format(time.RFC3339), off.Round(time.Second))
	}
	// The process has run for as long whatever the clock is set to, so setting it
	// back does not shut everyone out.
	if a.replays != nil && -off > x.now.Sub(a.replays.start) {
		return refuse(errorcode.KRB_AP_ERR_SKEW, "the client's clock read %s, before this service started, and a replay cannot be ruled out",
			made.Format(time.RFC3339))
	}

	// The ciphertext stands for the authenticator: nobody without the key can write
	// the same one differently, while anyone can change the service name beside it.
	id := sha256.Sum256(x.req.authenticator.cipher)
	added := false
	if a.replays != nil {
		added = a.replays.add(id, x.auth.ctime, x.now)
	} else {
		var err error
		until := made.Add(2*a.skew + replayMargin)
		if added, err = a.cfg.ReplayCache.Add(requestContext(a.ctx), hex.EncodeToString(id[:]), until); err != nil {
			return &fault{kind: ErrReplayCacheFailed, cause: err}
		}
	}
	if !added {
		return refuse(errorcode.KRB_AP_ERR_REPEAT, "the authenticator has been used before")
	}
	return nil
}

// checkValidity holds the ticket to the times it is good for.
func (a attempt) checkValidity(x *exchange) error {
	start := x.ticket.startTime
	if start.IsZero() {
		start = x.ticket.authTime
	}
	switch {
	case x.ticket.flags.has(flags.Invalid):
		return refuse(errorcode.KRB_AP_ERR_TKT_NYV, "the ticket was postdated and has not been validated")
	case start.Sub(x.now) > a.skew:
		return refuse(errorcode.KRB_AP_ERR_TKT_NYV, "the ticket is good from %s", start)
	case x.now.Sub(x.ticket.endTime) > a.skew:
		return refuse(errorcode.KRB_AP_ERR_TKT_EXPIRED, "the ticket was good until %s", x.ticket.endTime)
	default:
		return nil
	}
}

// checkBinding holds the ticket to the TLS channel it came over. Whatever else
// the client put next to it can only restrict the ticket further.
func (a attempt) checkBinding(x *exchange) error {
	err := readAuthorizationData(x.auth.authData, adAPOptions, func(options []byte) error {
		if len(options) >= 4 && binary.LittleEndian.Uint32(options)&optionCBT != 0 {
			x.channel.aware = true
		}
		return nil
	})
	if err != nil {
		return err
	}
	return a.checkChannel(x.channel)
}

// checkChannel compares the channel that a client speaks of with the one that
// this request came over, where the application says what that is.
func (a attempt) checkChannel(client channel) error {
	if a.cfg.ChannelBindings == nil {
		return nil
	}
	own := a.cfg.ChannelBindings(a.ctx)
	bound := client.binding != [md5.Size]byte{}
	switch {
	case slices.ContainsFunc(own, func(data []byte) bool { return bindingHash(data) == client.binding }):
		return nil
	case !a.cfg.RequireChannelBinding && (len(own) == 0 || !bound && !client.aware):
		return nil
	case len(own) == 0:
		return refuse(errorcode.KRB_ERR_GENERIC, "a channel binding is required, and the request's channel has none")
	case bound:
		return refuse(errorcode.KRB_ERR_GENERIC, "the ticket's channel binding is another endpoint's; was the ticket relayed?")
	default:
		return refuse(errorcode.KRB_ERR_GENERIC, "the ticket has no channel binding, where one is due")
	}
}

// vet applies the rules a ticket keeps or breaks for as long as it lives.
func (a attempt) vet(x *exchange) error {
	if x.known {
		return nil
	}
	t := x.ticket
	if t.flags.has(flagAnonymous) {
		return refuse(errorcode.KRB_ERR_GENERIC, "an anonymous ticket does not say who its client is")
	}
	if !a.admits(t.crealm) {
		return refuse(errorcode.KRB_AP_PATH_NOT_ACCEPTED, "the client's realm %q is not in AllowedRealms", t.crealm)
	}
	if err := a.vetTransited(x); err != nil {
		return err
	}
	var pac []byte
	err := readAuthorizationData(t.authData, adtype.ADWin2KPAC, func(data []byte) error {
		if pac != nil {
			return refuse(errorcode.KRB_ERR_GENERIC, "the ticket holds more than one PAC")
		}
		pac = data
		return nil
	})
	if err != nil || pac == nil || a.cfg.DisablePACDecoding {
		return err
	}
	t.ad, err = readPAC(pac, t.serviceKey, t.cname, t.authTime)
	return err
}

// admits reports whether the clients of a realm may sign in.
func (a *acceptor) admits(realm string) bool {
	return a.cfg.AllowedRealms == nil || slices.Contains(a.cfg.AllowedRealms, realm)
}

// vetTransited holds the realms a ticket came through to RFC 4120 section 2.7,
// unless the KDC says it has done so.
func (a attempt) vetTransited(x *exchange) error {
	t := x.ticket
	if t.transited == "" || t.flags.has(flags.TransitedPolicyChecked) {
		return nil
	}
	if t.transitedType != transitedDomainX500 {
		return refuse(errorcode.KRB_AP_PATH_NOT_ACCEPTED, "the ticket's transited encoding is of type %d", t.transitedType)
	}
	realm, err := vetTransited(t.crealm, t.realm, t.transited, a.cfg.TransitedRealms)
	if err != nil {
		return refuse(errorcode.KRB_AP_PATH_NOT_ACCEPTED, "%v", err)
	}
	if realm != "" {
		return refuse(errorcode.KRB_AP_PATH_NOT_ACCEPTED, "the ticket came through the realm %q, which is neither between %q and %q nor in TransitedRealms",
			realm, t.crealm, t.realm)
	}
	return nil
}

// readAuthorizationData hands the elements of one type to read. Any other
// restricts the ticket in a way this service cannot honour, so RFC 4120 section
// 5.2.6 has it refused, unless marked as not needing to be understood.
func readAuthorizationData(elements types.AuthorizationData, kind int32, read func(data []byte) error) error {
	for _, element := range elements {
		switch element.ADType {
		case kind:
			if err := read(element.ADData); err != nil {
				return err
			}
		case adtype.ADIfRelevant:
			d := newDER(element.ADData)
			for _, inner := range d.authorizationData() {
				if inner.ADType != kind {
					continue
				}
				if err := read(inner.ADData); err != nil {
					return err
				}
			}
			if *d.bad {
				return refuse(errorcode.KRB_ERR_GENERIC, "the authorization data does not decode")
			}
		case adtype.ADKDCIssued, adtype.ADMandatoryForKDC, adCAMMAC:
			// Meant for others, or safe to leave unread.
		default:
			return refuse(errorcode.KRB_ERR_GENERIC, "authorization data of type %d is not understood", element.ADType)
		}
	}
	return nil
}

// mutual reports whether the client waits for proof of who it is talking to.
func (x *exchange) mutual() bool { return x.req.mutual || x.gssFlags&gssMutual != 0 }

// contextKey is the key per-message tokens start from, RFC 4121 section 2,
// given that this service never chooses a subkey of its own.
func (x *exchange) contextKey() types.EncryptionKey {
	if len(x.auth.subKey.KeyValue) > 0 {
		return x.auth.subKey
	}
	return x.ticket.key
}

// identity is the client as handlers see it, nothing in it shared with another
// request's.
func (x *exchange) identity() *credentials.Credentials {
	t := x.ticket
	cname := types.PrincipalName{NameType: t.cname.NameType, NameString: slices.Clone(t.cname.NameString)}
	identity := credentials.NewFromPrincipalName(cname, t.crealm)
	identity.SetAuthTime(x.now.UTC())
	identity.SetAuthenticated(true)
	identity.SetValidUntil(t.endTime)
	if t.ad != nil {
		ad := *t.ad
		ad.GroupMembershipSIDs = slices.Clone(ad.GroupMembershipSIDs)
		identity.SetADCredentials(ad)
	}
	return identity
}

// apRep is the KRB_AP_REP of RFC 4120 section 3.2.4: the client's own time
// back, under the session key that only the holder of the service key can know.
func (x *exchange) apRep() ([]byte, error) {
	replies, err := newSealer(x.ticket.key, keyusage.AP_REP_ENCPART)
	if err != nil {
		return nil, err
	}
	var random [4]byte
	rand.Read(random[:])
	// Kept to 30 bits, as MIT Kerberos does for peers that read it as signed.
	x.seqNumber = binary.BigEndian.Uint32(random[:]) >> 2

	ciphertext, err := replies.seal(element(applicationTag(asnAppTag.EncAPRepPart), element(cryptoasn1.SEQUENCE,
		element(contextTag(0), element(cryptoasn1.GeneralizedTime, []byte(x.auth.ctime.UTC().Format("20060102150405Z")))),
		element(contextTag(1), integer(x.auth.cusec)),
		element(contextTag(3), integer(int64(x.seqNumber))),
	)))
	if err != nil {
		return nil, err
	}
	return element(applicationTag(asnAppTag.APREP), element(cryptoasn1.SEQUENCE,
		element(contextTag(0), integer(iana.PVNO)),
		element(contextTag(1), integer(msgtype.KRB_AP_REP)),
		element(contextTag(2), element(cryptoasn1.SEQUENCE,
			element(contextTag(0), integer(int64(x.ticket.key.KeyType))),
			element(contextTag(2), element(cryptoasn1.OCTET_STRING, ciphertext)),
		)),
	)), nil
}

// krbError is the KRB_ERROR token for a refusal, RFC 4120 section 5.9.1. The
// details stay on this side, and so does whose ticket it is until the sender
// has shown that it holds the session key.
func (x *exchange) krbError(mech mechanism, code int32) []byte {
	reply := messages.KRBError{
		PVNO:      iana.PVNO,
		MsgType:   msgtype.KRB_ERROR,
		STime:     x.now.UTC(),
		Susec:     x.now.Nanosecond() / int(time.Microsecond),
		ErrorCode: code,
		Realm:     x.req.realm,
		SName:     x.req.sname,
	}
	if x.auth != nil {
		reply.CTime, reply.Cusec = x.auth.ctime, int(x.auth.cusec)
		reply.CRealm, reply.CName = x.ticket.crealm, x.ticket.cname
	}
	message, err := reply.Marshal()
	if err != nil {
		return nil
	}
	return frameToken(mech, tokenKRBError, message)
}
