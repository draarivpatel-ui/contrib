package spnego

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 3962 fixes HMAC-SHA1 for these encryption types
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"sync"

	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/etype"
	"github.com/jcmturner/gokrb5/v8/crypto/rfc3961"
	"github.com/jcmturner/gokrb5/v8/iana/etypeID"
	"github.com/jcmturner/gokrb5/v8/types"
)

// errIntegrity is every way a ciphertext can fail to open. One error, so that
// how it failed is not reported to whoever sent it.
var errIntegrity = errors.New("integrity check failed")

// The keys RFC 3961 section 5.3 derives from one key for each usage.
const (
	purposeChecksum  = 0x99
	purposeEncrypt   = 0xAA
	purposeIntegrity = 0x55
)

// aesProfile is one of the four AES encryption types. They are computed here
// with the standard library: gokrb5 spends most of a request deriving their
// keys. RC4 and triple DES, both deprecated by RFC 8429, stay with gokrb5.
type aesProfile struct {
	newHash func() hash.Hash
	keySize int
	macSize int
	// sha2 marks RFC 8009, which derives keys by HMAC and authenticates the
	// ciphertext, where RFC 3962 derives by AES and authenticates the plaintext.
	sha2 bool
}

func aesProfileFor(etype int32) (aesProfile, bool) {
	switch etype {
	case etypeID.AES128_CTS_HMAC_SHA1_96:
		return aesProfile{newHash: sha1.New, keySize: 16, macSize: 12}, true
	case etypeID.AES256_CTS_HMAC_SHA1_96:
		return aesProfile{newHash: sha1.New, keySize: 32, macSize: 12}, true
	case etypeID.AES128_CTS_HMAC_SHA256_128:
		return aesProfile{newHash: sha256.New, keySize: 16, macSize: 16, sha2: true}, true
	case etypeID.AES256_CTS_HMAC_SHA384_192:
		return aesProfile{newHash: sha512.New384, keySize: 32, macSize: 24, sha2: true}, true
	default:
		return aesProfile{}, false
	}
}

// foldedUsages caches the n-fold of each usage constant, RFC 3961 section 5.1.
// They depend on nothing secret, and folding costs far more than the AES after it.
var foldedUsages sync.Map

type foldedUsage struct {
	usage   uint32
	purpose byte
}

func usageConstant(usage uint32, purpose byte) []byte {
	return append(binary.BigEndian.AppendUint32(make([]byte, 0, 5), usage), purpose)
}

func foldUsage(usage uint32, purpose byte) []byte {
	id := foldedUsage{usage, purpose}
	if folded, ok := foldedUsages.Load(id); ok {
		return folded.([]byte) //nolint:errcheck,forcetypeassert // only this function stores
	}
	folded := rfc3961.Nfold(usageConstant(usage, purpose), 8*aes.BlockSize)
	foldedUsages.Store(id, folded)
	return folded
}

func checkKeySize(key types.EncryptionKey, size int) error {
	if len(key.KeyValue) != size {
		return fmt.Errorf("%d-byte key where %d are needed", len(key.KeyValue), size)
	}
	return nil
}

// newAES is for a key whose length has been seen to.
func newAES(key []byte) cipher.Block {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	return block
}

// deriver returns the function that computes, from one key, the key for one
// purpose of one usage.
func (p aesProfile) deriver(key []byte) func(usage uint32, purpose byte) []byte {
	if p.sha2 {
		return func(usage uint32, purpose byte) []byte {
			// RFC 8009 sections 3 and 5.
			size := p.keySize
			if purpose != purposeEncrypt {
				size = p.macSize
			}
			mac := hmac.New(p.newHash, key)
			mac.Write([]byte{0, 0, 0, 1})
			mac.Write(usageConstant(usage, purpose))
			mac.Write([]byte{0})
			mac.Write(binary.BigEndian.AppendUint32(nil, uint32(8*size)))
			return mac.Sum(nil)[:size]
		}
	}
	block := newAES(key)
	return func(usage uint32, purpose byte) []byte {
		derived := make([]byte, p.keySize)
		block.Encrypt(derived, foldUsage(usage, purpose))
		if p.keySize > aes.BlockSize {
			block.Encrypt(derived[aes.BlockSize:], derived)
		}
		return derived
	}
}

// sealer opens and seals messages under one key and usage. Safe for concurrent use.
type sealer struct {
	profile   aesProfile
	block     cipher.Block
	integrity []byte

	// Set instead for the encryption types left to gokrb5.
	other etype.EType
	key   []byte
	usage uint32
}

func newSealer(key types.EncryptionKey, usage uint32) (*sealer, error) {
	profile, ok := aesProfileFor(key.KeyType)
	if !ok {
		other, err := otherEtype(key)
		if err != nil {
			return nil, err
		}
		return &sealer{other: other, key: key.KeyValue, usage: usage}, nil
	}
	if err := checkKeySize(key, profile.keySize); err != nil {
		return nil, err
	}
	derive := profile.deriver(key.KeyValue)
	return &sealer{
		profile:   profile,
		block:     newAES(derive(usage, purposeEncrypt)),
		integrity: derive(usage, purposeIntegrity),
	}, nil
}

func otherEtype(key types.EncryptionKey) (etype.EType, error) {
	other, err := crypto.GetEtype(key.KeyType)
	if err != nil {
		return nil, fmt.Errorf("encryption type %d is not supported", key.KeyType)
	}
	return other, checkKeySize(key, other.GetKeyByteSize())
}

// open returns the plaintext of a ciphertext that is intact.
func (s *sealer) open(ciphertext []byte) ([]byte, error) {
	if s.other != nil {
		return s.openOther(ciphertext)
	}
	body := len(ciphertext) - s.profile.macSize
	if body < aes.BlockSize {
		return nil, errIntegrity
	}
	sealed, tag := ciphertext[:body], ciphertext[body:]
	if s.profile.sha2 {
		if !hmac.Equal(tag, s.tag(make([]byte, aes.BlockSize), sealed)) {
			return nil, errIntegrity
		}
		return ctsDecrypt(s.block, sealed)[aes.BlockSize:], nil
	}
	plaintext := ctsDecrypt(s.block, sealed)
	if !hmac.Equal(tag, s.tag(plaintext)) {
		return nil, errIntegrity
	}
	return plaintext[aes.BlockSize:], nil
}

// openOther checks the length first, because gokrb5 slices without looking.
func (s *sealer) openOther(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < s.other.GetHMACBitLength()/8+s.other.GetConfounderByteSize() {
		return nil, errIntegrity
	}
	plaintext, err := s.other.DecryptMessage(s.key, ciphertext, s.usage)
	if err != nil {
		return nil, errIntegrity
	}
	return plaintext, nil
}

// seal encrypts under a fresh confounder.
func (s *sealer) seal(plaintext []byte) ([]byte, error) {
	if s.other != nil {
		_, ciphertext, err := s.other.EncryptMessage(s.key, plaintext, s.usage)
		return ciphertext, err //nolint:wrapcheck // gokrb5's own context
	}
	message := make([]byte, aes.BlockSize, aes.BlockSize+len(plaintext))
	rand.Read(message)
	message = append(message, plaintext...)
	sealed := ctsEncrypt(s.block, message)
	if s.profile.sha2 {
		return append(sealed, s.tag(make([]byte, aes.BlockSize), sealed)...), nil
	}
	return append(sealed, s.tag(message)...), nil
}

func (s *sealer) tag(parts ...[]byte) []byte {
	return s.profile.mac(s.integrity, parts...)
}

func (p aesProfile) mac(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(p.newHash, key)
	for _, part := range parts {
		mac.Write(part)
	}
	return mac.Sum(nil)[:p.macSize]
}

// keyedChecksum is the checksum mandatory for the key's encryption type.
func keyedChecksum(key types.EncryptionKey, usage uint32, parts ...[]byte) ([]byte, error) {
	profile, ok := aesProfileFor(key.KeyType)
	if !ok {
		other, err := otherEtype(key)
		if err != nil {
			return nil, err
		}
		var message []byte
		for _, part := range parts {
			message = append(message, part...)
		}
		return other.GetChecksumHash(key.KeyValue, message, usage) //nolint:wrapcheck // gokrb5's own context
	}
	if err := checkKeySize(key, profile.keySize); err != nil {
		return nil, err
	}
	return profile.mac(profile.deriver(key.KeyValue)(usage, purposeChecksum), parts...), nil
}

// ctsDecrypt undoes AES-CBC with ciphertext stealing under a zero IV, RFC 3962
// section 5. The input holds at least one block.
func ctsDecrypt(block cipher.Block, ciphertext []byte) []byte {
	plaintext := make([]byte, len(ciphertext))
	if len(ciphertext) == aes.BlockSize {
		block.Decrypt(plaintext, ciphertext)
		return plaintext
	}
	var zero, last, stolen [aes.BlockSize]byte
	tail := (len(ciphertext)-1)%aes.BlockSize + 1
	head := len(ciphertext) - tail - aes.BlockSize
	previous := zero[:]
	if head > 0 {
		cipher.NewCBCDecrypter(block, zero[:]).CryptBlocks(plaintext[:head], ciphertext[:head])
		previous = ciphertext[head-aes.BlockSize : head]
	}

	// The final two blocks travel swapped, and the shorter is completed from the
	// other's decryption.
	block.Decrypt(last[:], ciphertext[head:head+aes.BlockSize])
	copy(stolen[:], ciphertext[head+aes.BlockSize:])
	copy(stolen[tail:], last[tail:])
	subtle.XORBytes(plaintext[head+aes.BlockSize:], last[:tail], stolen[:tail])
	block.Decrypt(plaintext[head:], stolen[:])
	subtle.XORBytes(plaintext[head:], plaintext[head:head+aes.BlockSize], previous)
	return plaintext
}

// ctsEncrypt is the inverse of ctsDecrypt.
func ctsEncrypt(block cipher.Block, plaintext []byte) []byte {
	if len(plaintext) == aes.BlockSize {
		ciphertext := make([]byte, aes.BlockSize)
		block.Encrypt(ciphertext, plaintext)
		return ciphertext
	}
	tail := (len(plaintext)-1)%aes.BlockSize + 1
	head := len(plaintext) - tail - aes.BlockSize
	padded := make([]byte, head+2*aes.BlockSize)
	copy(padded, plaintext)
	cipher.NewCBCEncrypter(block, make([]byte, aes.BlockSize)).CryptBlocks(padded, padded)

	var stolen [aes.BlockSize]byte
	copy(stolen[:], padded[head:])
	copy(padded[head:], padded[head+aes.BlockSize:])
	copy(padded[head+aes.BlockSize:], stolen[:])
	return padded[:len(plaintext)]
}
