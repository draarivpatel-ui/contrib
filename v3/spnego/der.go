package spnego

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"math"
	"time"

	"golang.org/x/crypto/cryptobyte"
	cryptoasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// der reads DER, remembering whether any of it was malformed, so a message is
// decoded as the list of its fields and judged once at the end.
//
// Trailing elements of a sequence are left unread rather than refused: RFC 4120
// section 1.5.1 forbids declining a request over a field someone has added.
type der struct {
	rest cryptobyte.String
	bad  *bool
}

func newDER(b []byte) der { return der{rest: b, bad: new(bool)} }

func contextTag(n uint8) cryptoasn1.Tag { return cryptoasn1.Tag(n).ContextSpecific().Constructed() }

func applicationTag(n uint8) cryptoasn1.Tag { return cryptoasn1.Tag(0x40 | n).Constructed() }

func (d der) check(ok bool) {
	if !ok {
		*d.bad = true
	}
}

// next consumes one element and returns its contents.
func (d *der) next(tag cryptoasn1.Tag) der {
	contents := der{bad: d.bad}
	d.check(d.rest.ReadASN1(&contents.rest, tag))
	return contents
}

// more reports whether a list has another element, false once it is malformed.
func (d *der) more() bool { return !*d.bad && !d.rest.Empty() }

// field consumes field n of a sequence. Kerberos and SPNEGO tag all of theirs.
func (d *der) field(n uint8) der { return d.next(contextTag(n)) }

// optional is field for one the sender may leave out.
func (d *der) optional(n uint8) (der, bool) {
	if !d.rest.PeekASN1Tag(contextTag(n)) {
		return der{bad: d.bad}, false
	}
	return d.field(n), true
}

// only returns the contents of an element that has nothing after it.
func (d der) only(tag cryptoasn1.Tag) der {
	contents := d.next(tag)
	d.check(d.rest.Empty())
	return contents
}

func (d der) sequence() der  { return d.only(cryptoasn1.SEQUENCE) }
func (d der) octets() []byte { return d.only(cryptoasn1.OCTET_STRING).rest }
func (d der) text() string   { return string(d.only(cryptoasn1.GeneralString).rest) }

func (d der) integer() (v int64) {
	d.check(d.rest.ReadASN1Int64WithTag(&v, cryptoasn1.INTEGER) && d.rest.Empty())
	return v
}

// word reads a 32-bit number in either sign, since implementations disagree on
// which one the unsigned fields have.
func (d der) word() int32 {
	v := d.integer()
	d.check(v >= math.MinInt32 && v <= math.MaxUint32)
	return int32(v) //nolint:gosec // the wrap is the point
}

func (d der) flags() flagSet {
	var v asn1.BitString
	d.check(d.rest.ReadASN1BitString(&v) && d.rest.Empty())
	var first [4]byte
	copy(first[:], v.Bytes)
	return flagSet(binary.BigEndian.Uint32(first[:]))
}

// flagSet is a KerberosFlags, RFC 4120 section 5.2.8, as far as any of it has
// a meaning.
type flagSet uint32

// has looks up a flag by its number, which counts from the highest bit.
func (f flagSet) has(flag int) bool { return f&(1<<31>>flag) != 0 }

func (d der) time() (v time.Time) {
	d.check(d.rest.ReadASN1GeneralizedTime(&v) && d.rest.Empty())
	return v
}

// element builds a DER element from its contents, often elements themselves.
func element(tag cryptoasn1.Tag, contents ...[]byte) []byte {
	size := 0
	for _, part := range contents {
		size += len(part)
	}
	b := append(make([]byte, 0, size+6), byte(tag))
	if size < 0x80 {
		b = append(b, byte(size))
	} else {
		length := binary.BigEndian.AppendUint32(nil, uint32(size)) //nolint:gosec // made of parts already in memory
		length = bytes.TrimLeft(length, "\x00")
		b = append(append(b, 0x80|byte(len(length))), length...)
	}
	for _, part := range contents {
		b = append(b, part...)
	}
	return b
}

// integer builds an INTEGER, in as few octets as leave its sign alone.
func integer(v int64) []byte {
	b := binary.BigEndian.AppendUint64(nil, uint64(v)) //nolint:gosec // two's complement is what DER wants
	for len(b) > 1 && (b[0] == 0 && b[1] < 0x80 || b[0] == 0xFF && b[1] >= 0x80) {
		b = b[1:]
	}
	return element(cryptoasn1.INTEGER, b)
}
