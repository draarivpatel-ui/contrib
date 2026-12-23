package spnego

import (
	"bytes"
	"encoding/binary"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/crypto/rfc4757"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/iana/nametype"
	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/messages"
	"github.com/jcmturner/gokrb5/v8/test/testdata"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
)

// activeDirectoryPAC is a PAC issued by a Windows domain controller, from
// gokrb5's test vectors, with the key and client it was issued for.
func activeDirectoryPAC(t *testing.T) (pac []byte, key types.EncryptionKey, client types.PrincipalName, authTime time.Time) {
	t.Helper()
	kt := keytab.New()
	require.NoError(t, kt.Unmarshal(unhex(t, testdata.KEYTAB_SYSHTTP_TEST_GOKRB5)))
	key, _, err := kt.GetEncryptionKey(types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "sysHTTP"), "TEST.GOKRB5", 2, 18)
	require.NoError(t, err)
	fileTime := binary.LittleEndian.Uint64(unhex(t, testdata.MarshaledPAC_Client_Info))
	return unhex(t, testdata.MarshaledPAC_AD_WIN2K_PAC), key,
		types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser1"),
		time.Unix(int64(fileTime/10_000_000)-11644473600, 0)
}

func TestReadsAnActiveDirectoryPAC(t *testing.T) {
	pac, key, client, authTime := activeDirectoryPAC(t)
	ad, err := readPAC(pac, key, client, authTime)
	require.NoError(t, err)
	require.Equal(t, "testuser1", ad.EffectiveName)
	require.Equal(t, "Test1 User1", ad.FullName)
	require.Equal(t, "TEST", ad.LogonDomainName)
	require.Equal(t, "S-1-5-21-3167651404-3865080224-2280184895", ad.LogonDomainID)
	require.Equal(t, 1105, ad.UserID)
	require.Equal(t, 513, ad.PrimaryGroupID)
	var groups []string
	for _, rid := range []string{"513", "1108", "1109", "1115", "1116", "1114", "1111"} {
		groups = append(groups, ad.LogonDomainID+"-"+rid)
	}
	require.Equal(t, groups, ad.GroupMembershipSIDs)
}

func TestRefusesAnAlteredPAC(t *testing.T) {
	pac, key, client, authTime := activeDirectoryPAC(t)
	// Only the KDC can judge its own signature, so the service's leaves it out.
	kdcSignature := unhex(t, testdata.MarshaledPAC_KDC_Signature)[4:]
	unsigned := bytes.Index(pac, kdcSignature)
	require.Positive(t, unsigned)
	for i := range pac {
		altered := slices.Clone(pac)
		altered[i] ^= 0x01
		_, err := readPAC(altered, key, client, authTime)
		if i >= unsigned && i < unsigned+len(kdcSignature) {
			require.NoError(t, err, "byte %d", i)
		} else {
			require.Error(t, err, "byte %d", i)
		}
	}
	for length := range pac {
		_, err := readPAC(pac[:length], key, client, authTime)
		require.Error(t, err, "length %d", length)
	}
}

func TestReadingAPACLeavesItIntact(t *testing.T) {
	pac, key, client, authTime := activeDirectoryPAC(t)
	before := slices.Clone(pac)
	_, err := readPAC(pac, key, client, authTime)
	require.NoError(t, err)
	require.Equal(t, before, pac, "zeroing the signatures is done on a copy")
}

func TestReadsPACsSignedWithEveryKeyType(t *testing.T) {
	alice := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	now := time.Now()
	for _, etype := range allEtypes {
		kdc := newTestKDC(t, etype)
		pac := kdc.signedPAC(t, clientInfo("alice", now))
		ad, err := readPAC(pac, kdc.serviceKey(t), alice, now)
		require.NoError(t, err, "etype %d", etype)
		require.Nil(t, ad, "no logon information, as from an MIT KDC")

		_, err = readPAC(pac, newKey(t, etype), alice, now)
		require.ErrorContains(t, err, "KRB_AP_ERR_MODIFIED", "etype %d", etype)
	}
}

// The KDC signs with a key and a checksum of its own, which this service need
// not know. A read-only domain controller puts its identifier behind that, MS-PAC
// section 2.8.
func TestReadsAPACWhateverTheKDCSignedItWith(t *testing.T) {
	const aes256, hmacMD5, camellia256 = uint32(chksumtype.HMAC_SHA1_96_AES256), chksumtype.KERB_CHECKSUM_HMAC_MD5_UNSIGNED, 18
	identifier := []byte{0x34, 0x12}
	key := newKey(t, testEtype)
	alice, now := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"), time.Now()
	for name, byKDC := range map[string][]byte{
		"a domain controller":                    kdcSignature(aes256, 12),
		"a read-only domain controller":          append(kdcSignature(aes256, 12), identifier...),
		"a read-only domain controller, RC4 key": append(kdcSignature(hmacMD5, 16), identifier...),
		"a type of RFC 6803":                     kdcSignature(camellia256, 16),
		"nothing but a type":                     kdcSignature(camellia256, 0),
	} {
		_, err := readPAC(signPAC(t, key, byKDC, clientInfo("alice", now)), key, alice, now)
		require.NoError(t, err, name)
	}
}

// Windows signs with KERB_CHECKSUM_HMAC_MD5 under keys of any type, so the
// checksum's type says how the key is used rather than what it is.
func TestReadsAnHMACMD5SignatureUnderAnAESKey(t *testing.T) {
	key := newKey(t, testEtype)
	now := time.Now()
	hmacMD5 := binary.LittleEndian.AppendUint32(nil, chksumtype.KERB_CHECKSUM_HMAC_MD5_UNSIGNED)
	hmacMD5 = append(hmacMD5, make([]byte, 16)...)
	pac, offsets := layOutPAC(clientInfo("alice", now), pacBuffer{pacServerChecksum, hmacMD5})
	sum, err := rfc4757.Checksum(key.KeyValue, keyusage.KERB_NON_KERB_CKSUM_SALT, pac)
	require.NoError(t, err)
	copy(pac[offsets[1]+4:], sum)

	_, err = readPAC(pac, key, types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice"), now)
	require.NoError(t, err)
}

// A PAC belongs to one client's one ticket. Without the comparison, a PAC from
// another ticket for this service would lend its groups.
func TestRefusesAPACIssuedForAnother(t *testing.T) {
	pac, key, client, authTime := activeDirectoryPAC(t)
	_, err := readPAC(pac, key, types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "testuser2"), authTime)
	require.ErrorContains(t, err, "KRB_AP_ERR_BADMATCH")
	_, err = readPAC(pac, key, client, authTime.Add(time.Second))
	require.ErrorContains(t, err, "KRB_AP_ERR_BADMATCH")
}

func TestRefusesAnIncompletePAC(t *testing.T) {
	kdc := newTestKDC(t, testEtype)
	alice := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	now := time.Now()
	info := clientInfo("alice", now)
	unsigned, _ := layOutPAC(info)
	noVersion, _ := layOutPAC(info)
	noVersion[4] = 1
	unknown, _ := layOutPAC(info, pacBuffer{pacServerChecksum, make([]byte, 16)})
	short, _ := layOutPAC(info, pacBuffer{pacServerChecksum, []byte{16, 0, 0, 0, 1, 2, 3}})
	tiny, _ := layOutPAC(info, pacBuffer{pacServerChecksum, []byte{16, 0}})
	for name, tc := range map[string]struct {
		pac  []byte
		code int32
	}{
		"empty":                    {nil, errorcode.KRB_ERR_GENERIC},
		"no server signature":      {unsigned, errorcode.KRB_AP_ERR_INAPP_CKSUM},
		"another version":          {noVersion, errorcode.KRB_ERR_GENERIC},
		"unknown signature type":   {unknown, errorcode.KRB_AP_ERR_INAPP_CKSUM},
		"signature cut short":      {short, errorcode.KRB_AP_ERR_INAPP_CKSUM},
		"signature without type":   {tiny, errorcode.KRB_AP_ERR_INAPP_CKSUM},
		"no client information":    {kdc.signedPAC(t), errorcode.KRB_AP_ERR_BADMATCH},
		"client information cut":   {kdc.signedPAC(t, pacBuffer{pacClientInfo, info.data[:9]}), errorcode.KRB_AP_ERR_BADMATCH},
		"client name cut":          {kdc.signedPAC(t, pacBuffer{pacClientInfo, info.data[:len(info.data)-2]}), errorcode.KRB_AP_ERR_BADMATCH},
		"client information twice": {kdc.signedPAC(t, info, info), errorcode.KRB_ERR_GENERIC},
		"broken logon information": {kdc.signedPAC(t, info, pacBuffer{pacLogonInfo, []byte("not NDR")}), errorcode.KRB_ERR_GENERIC},
	} {
		_, err := readPAC(tc.pac, kdc.serviceKey(t), alice, now)
		var krbErr messages.KRBError
		require.ErrorAs(t, err, &krbErr, name)
		require.Equal(t, tc.code, krbErr.ErrorCode, "%s: %s", name, krbErr.EText)
	}
}

// The header's count, sizes and offsets are the sender's numbers.
func TestPACHeaderCannotReachOutsideTheBuffer(t *testing.T) {
	key := newKey(t, testEtype)
	alice := types.NewPrincipalName(nametype.KRB_NT_PRINCIPAL, "alice")
	entry := func(count, size uint32, offset uint64) []byte {
		pac := binary.LittleEndian.AppendUint32(nil, count)
		pac = binary.LittleEndian.AppendUint32(pac, 0)
		pac = binary.LittleEndian.AppendUint32(pac, pacClientInfo)
		pac = binary.LittleEndian.AppendUint32(pac, size)
		return binary.LittleEndian.AppendUint64(pac, offset)
	}
	for name, pac := range map[string][]byte{
		"more entries than bytes": entry(math.MaxUint32, 0, 0),
		"offset past the end":     entry(1, 0, 25),
		"size past the end":       entry(1, 2, 23),
		"offset near overflow":    entry(1, 2, math.MaxUint64),
	} {
		_, err := readPAC(pac, key, alice, time.Now())
		require.Error(t, err, name)
	}
}
