package spnego

import (
	"crypto/aes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/types"
	"github.com/stretchr/testify/require"
)

var allEtypes = []int32{
	etypeID.AES128_CTS_HMAC_SHA1_96,
	etypeID.AES256_CTS_HMAC_SHA1_96,
	etypeID.AES128_CTS_HMAC_SHA256_128,
	etypeID.AES256_CTS_HMAC_SHA384_192,
	etypeID.DES3_CBC_SHA1_KD,
	etypeID.RC4_HMAC,
}

func unhex(tb testing.TB, s string) []byte {
	tb.Helper()
	b, err := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	require.NoError(tb, err)
	return b
}

// RFC 3962 appendix B.
func TestCiphertextStealingVectors(t *testing.T) {
	block, err := aes.NewCipher([]byte("chicken teriyaki"))
	require.NoError(t, err)
	const input = "I would like the General Gau's Chicken, please, and wonton soup."
	for length, output := range map[int]string{
		17: "c6353568f2bf8cb4d8a580362da7ff7f97",
		31: "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5",
		32: "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584",
		47: "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5",
		48: "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8",
		64: "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8",
	} {
		require.Equal(t, output, hex.EncodeToString(ctsEncrypt(block, []byte(input[:length]))), "encrypting %d bytes", length)
		require.Equal(t, input[:length], string(ctsDecrypt(block, unhex(t, output))), "decrypting %d bytes", length)
	}
}

// RFC 8009 appendix A.
func TestAESSHA2Vectors(t *testing.T) {
	aes128 := types.EncryptionKey{
		KeyType:  etypeID.AES128_CTS_HMAC_SHA256_128,
		KeyValue: unhex(t, "3705D96080C17728A0E800EAB6E0D23C"),
	}
	aes256 := types.EncryptionKey{
		KeyType:  etypeID.AES256_CTS_HMAC_SHA384_192,
		KeyValue: unhex(t, "6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52"),
	}
	const plaintext = "000102030405060708090a0b0c0d0e0f1011121314"
	for _, tc := range []struct {
		key        types.EncryptionKey
		length     int
		ciphertext string
	}{
		{aes128, 0, "EF85FB890BB8472F4DAB20394DCA781D AD877EDA39D50C870C0D5A0A8E48C718"},
		{aes128, 6, "84D7F30754ED987BAB0BF3506BEB09CF B55402CEF7E6 877CE99E247E52D16ED4421DFDF8976C"},
		{aes128, 16, "3517D640F50DDC8AD3628722B3569D2A E07493FA8263254080EA65C1008E8FC2 95FB4852E7D83E1E7C48C37EEBE6B0D3"},
		{aes128, 21, "720F73B18D9859CD6CCB4346115CD336 C70F58EDC0C4437C5573544C31C813BC E1E6D072C1 86B39A413C2F92CA9B8334A287FFCBFC"},
		{aes256, 0, "41F53FA5BFE7026D91FAF9BE959195A0 58707273A96A40F0A01960621AC61274 8B9BBFBE7EB4CE3C"},
		{aes256, 6, "4ED7B37C2BCAC8F74F23C1CF07E62BC7 B75FB3F637B9 F559C7F664F69EAB7B6092237526EA0D 1F61CB20D69D10F2"},
		{aes256, 16, "BC47FFEC7998EB91E8115CF8D19DAC4B BBE2E163E87DD37F49BECA92027764F6 8CF51F14D798C2273F35DF574D1F932E 40C4FF255B36A266"},
		{aes256, 21, "40013E2DF58E8751957D2878BCD2D6FE 101CCFD556CB1EAE79DB3C3EE86429F2 B2A602AC86 FEF6ECB647D6295FAE077A1FEB517508 D2C16B4192E01F62"},
	} {
		s, err := newSealer(tc.key, 2)
		require.NoError(t, err)
		opened, err := s.open(unhex(t, tc.ciphertext))
		require.NoError(t, err)
		require.Equal(t, plaintext[:2*tc.length], hex.EncodeToString(opened))
	}

	sum, err := keyedChecksum(aes128, 2, unhex(t, plaintext))
	require.NoError(t, err)
	require.Equal(t, unhex(t, "D783671866 43D67B411CBA9139FC1DEE"), sum)
	sum, err = keyedChecksum(aes256, 2, unhex(t, plaintext))
	require.NoError(t, err)
	require.Equal(t, unhex(t, "45EE791567EEFCA37F4AC1E0222DE80D43C3BFA06699672A"), sum)
}

// The AES types are computed here for speed, so they are held to gokrb5's
// answers in both directions and at every length around a block boundary.
func TestEnctypesAgreeWithGokrb5(t *testing.T) {
	for _, etype := range allEtypes {
		key := newKey(t, etype)
		reference, err := crypto.GetEtype(etype)
		require.NoError(t, err)
		for _, usage := range []uint32{
			keyusage.KDC_REP_TICKET, keyusage.AP_REQ_AUTHENTICATOR_CHKSUM, keyusage.AP_REQ_AUTHENTICATOR,
			keyusage.AP_REP_ENCPART, keyusage.KERB_NON_KERB_CKSUM_SALT,
			keyusage.GSSAPI_ACCEPTOR_SIGN, keyusage.GSSAPI_INITIATOR_SIGN,
		} {
			s, err := newSealer(key, usage)
			require.NoError(t, err)
			for length := range 70 {
				if etype == etypeID.DES3_CBC_SHA1_KD && length%8 != 0 {
					continue // zero-padded, so its length does not survive
				}
				message := []byte(strings.Repeat("kerberos", 9)[:length])

				theirs, err := crypto.GetEncryptedData(message, key, usage, 0)
				require.NoError(t, err)
				opened, err := s.open(theirs.Cipher)
				require.NoError(t, err, "etype %d usage %d length %d", etype, usage, length)
				require.Equal(t, message, opened, "etype %d usage %d length %d", etype, usage, length)

				ours, err := s.seal(message)
				require.NoError(t, err)
				opened, err = reference.DecryptMessage(key.KeyValue, ours, usage)
				require.NoError(t, err, "etype %d usage %d length %d", etype, usage, length)
				require.Equal(t, message, opened, "etype %d usage %d length %d", etype, usage, length)

				sum, err := keyedChecksum(key, usage, message)
				require.NoError(t, err)
				require.True(t, reference.VerifyChecksum(key.KeyValue, message, sum, usage), "etype %d usage %d", etype, usage)
			}
		}
	}
}

func TestSealingIsRandomised(t *testing.T) {
	for _, etype := range allEtypes {
		s, err := newSealer(newKey(t, etype), 2)
		require.NoError(t, err)
		first, err := s.seal([]byte("same message"))
		require.NoError(t, err)
		second, err := s.seal([]byte("same message"))
		require.NoError(t, err)
		require.NotEqual(t, first, second, "etype %d", etype)
	}
}

// Every ciphertext here is the caller's choice, before anything is authenticated.
func TestOpenRefusesAlteredAndTruncatedCiphertext(t *testing.T) {
	for _, etype := range allEtypes {
		s, err := newSealer(newKey(t, etype), 2)
		require.NoError(t, err)
		sealed, err := s.seal([]byte("sixteen byte msg and some more .")) // a whole number of blocks
		require.NoError(t, err)
		for i := range sealed {
			altered := append([]byte(nil), sealed...)
			altered[i] ^= 0x01
			_, err := s.open(altered)
			require.ErrorIs(t, err, errIntegrity, "etype %d byte %d", etype, i)
		}
		for length := range sealed {
			_, err := s.open(sealed[:length])
			require.ErrorIs(t, err, errIntegrity, "etype %d length %d", etype, length)
		}
	}
}

func TestUnusableKeysAreRefused(t *testing.T) {
	_, err := newSealer(types.EncryptionKey{KeyType: 3, KeyValue: make([]byte, 8)}, 2)
	require.ErrorContains(t, err, "encryption type 3 is not supported")
	_, err = keyedChecksum(types.EncryptionKey{KeyType: 3, KeyValue: make([]byte, 8)}, 2, nil)
	require.ErrorContains(t, err, "encryption type 3 is not supported")
	for _, etype := range allEtypes {
		_, err = newSealer(types.EncryptionKey{KeyType: etype, KeyValue: make([]byte, 7)}, 2)
		require.ErrorContains(t, err, "7-byte key", "etype %d", etype)
	}
}

func BenchmarkOpenAuthenticator(b *testing.B) {
	key := newKey(b, testEtype)
	s, err := newSealer(key, keyusage.AP_REQ_AUTHENTICATOR)
	require.NoError(b, err)
	sealed, err := s.seal(make([]byte, 200))
	require.NoError(b, err)
	b.ReportAllocs()
	for b.Loop() {
		s, err := newSealer(key, keyusage.AP_REQ_AUTHENTICATOR)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := s.open(sealed); err != nil {
			b.Fatal(err)
		}
	}
}
