package spnego

import (
	"bytes"
	"math"
	"testing"

	"github.com/jcmturner/gofork/encoding/asn1"
	"github.com/stretchr/testify/require"
	cryptoasn1 "golang.org/x/crypto/cryptobyte/asn1"
)

func TestBuildsWhatEncodingASN1Does(t *testing.T) {
	for _, size := range []int{0, 1, 0x7F, 0x80, 0xFF, 0x100, 0xFFFF, 0x10000} {
		contents := make([]byte, size)
		want := marshal(t, contents)
		require.Equal(t, want, element(cryptoasn1.OCTET_STRING, contents), "%d bytes", size)
		require.Equal(t, want, element(cryptoasn1.OCTET_STRING, contents[:size/3], contents[size/3:]), "%d bytes in two", size)
		require.Equal(t, explicit(t, 3, want), element(contextTag(3), want))
	}
	for _, v := range []int64{
		0, 1, -1, 0x7F, 0x80, -0x80, -0x81, 0xFF, 0x100, 0x7FFF, 0x8000, -0x8000, -0x8001,
		999_999, 1 << 30, math.MaxInt32, math.MinInt32, math.MaxInt64, math.MinInt64,
	} {
		require.Equal(t, marshal(t, v), integer(v), "%d", v)
	}
	require.Equal(t, marshal(t, asn1.Enumerated(3)), element(cryptoasn1.ENUM, []byte{3}))
}

// Where there is room for one element, nothing comes after it.
func TestReadsOneElementAndNoMore(t *testing.T) {
	for name, tc := range map[string]struct {
		encoded []byte
		read    func(der)
	}{
		"a sequence": {sequence(t), func(d der) { d.sequence() }},
		"octets":     {marshal(t, []byte("octets")), func(d der) { d.octets() }},
		"text":       {element(cryptoasn1.GeneralString, []byte(testRealm)), func(d der) { d.text() }},
		"a number":   {marshal(t, 5), func(d der) { d.integer() }},
		"flags":      {marshal(t, asn1.BitString{Bytes: []byte{0x80}, BitLength: 8}), func(d der) { d.flags() }},
		"a time":     {element(cryptoasn1.GeneralizedTime, []byte("20260101000000Z")), func(d der) { d.time() }},
	} {
		readable := func(encoded []byte) bool {
			d := newDER(encoded)
			tc.read(d)
			return !*d.bad
		}
		require.True(t, readable(tc.encoded), name)
		require.False(t, readable(append(bytes.Clone(tc.encoded), 0)), "%s with something after it", name)
		require.False(t, readable(tc.encoded[:len(tc.encoded)-1]), "%s cut short", name)
		require.False(t, readable(nil), "%s left out", name)
	}
}

// Clients disagree on whether the unsigned 32-bit fields have a sign.
func TestReadsWordsInEitherSign(t *testing.T) {
	for v, want := range map[int64]int32{
		0: 0, 1: 1, -1: -1,
		math.MaxInt32: math.MaxInt32, math.MaxInt32 + 1: math.MinInt32, math.MaxUint32: -1,
		math.MinInt32: math.MinInt32,
	} {
		d := newDER(integer(v))
		require.Equal(t, want, d.word())
		require.False(t, *d.bad, "%d", v)
	}
	for _, v := range []int64{math.MinInt32 - 1, math.MaxUint32 + 1} {
		d := newDER(integer(v))
		d.word()
		require.True(t, *d.bad, "%d", v)
	}
}

func TestReadsFlags(t *testing.T) {
	read := func(bits asn1.BitString) (flagSet, bool) {
		d := newDER(marshal(t, bits))
		return d.flags(), !*d.bad
	}
	set, ok := read(asn1.BitString{Bytes: []byte{0x80, 0, 0, 0x01}, BitLength: 32})
	require.True(t, ok)
	for flag := range 32 {
		require.Equal(t, flag == 0 || flag == 31, set.has(flag), "flag %d", flag)
	}
	set, ok = read(asn1.BitString{Bytes: []byte{0x40}, BitLength: 2})
	require.True(t, ok, "a short one is all zeros from there on")
	require.True(t, set.has(1))
	require.False(t, set.has(8))
	set, ok = read(asn1.BitString{Bytes: []byte{0, 0, 0, 0x02, 0xFF}, BitLength: 40})
	require.True(t, ok, "RFC 4120 section 5.2.8 allows for more than 32")
	require.True(t, set.has(30))
	require.False(t, set.has(31))
}
