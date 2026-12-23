package spnego

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"math"
	"time"
	"unicode/utf16"

	"github.com/jcmturner/gokrb5/v8/credentials"
	"github.com/jcmturner/gokrb5/v8/crypto"
	"github.com/jcmturner/gokrb5/v8/crypto/rfc4757"
	"github.com/jcmturner/gokrb5/v8/iana/chksumtype"
	"github.com/jcmturner/gokrb5/v8/iana/errorcode"
	"github.com/jcmturner/gokrb5/v8/iana/keyusage"
	"github.com/jcmturner/gokrb5/v8/pac"
	"github.com/jcmturner/gokrb5/v8/types"
)

// The buffers read out of a Privilege Attribute Certificate, MS-PAC section 2.4.
const (
	pacLogonInfo      = 1
	pacServerChecksum = 6
	pacKDCChecksum    = 7
	pacClientInfo     = 10
)

// pacSignatureType is the size of the type that a signature begins with, MS-PAC
// section 2.8.
const pacSignatureType = 4

type pacBuffers struct {
	logonInfo      []byte
	serverChecksum []byte
	kdcChecksum    []byte
	clientInfo     []byte
}

// readPAC verifies a PAC against the service key and against the ticket it came
// in, and returns what it says of the client. That is nil for a PAC without
// logon information, which MIT Kerberos has put in every ticket since 1.20.
func readPAC(raw []byte, key types.EncryptionKey, client types.PrincipalName, authTime time.Time) (*credentials.ADCredentials, error) {
	// A copy, because the signatures were computed with themselves zeroed.
	signed := bytes.Clone(raw)
	buffers, ok := splitPAC(signed)
	if !ok {
		return nil, refuse(errorcode.KRB_ERR_GENERIC, "the PAC does not decode")
	}
	kind, signature, ok := pacSignature(buffers.serverChecksum)
	if !ok {
		return nil, refuse(errorcode.KRB_AP_ERR_INAPP_CKSUM, "the PAC has no usable server signature")
	}
	signature = bytes.Clone(signature)
	// All of them but their types: the KDC's may be of a type unknown here, with
	// the identifier of a read-only domain controller behind it.
	for _, buffer := range [][]byte{buffers.serverChecksum, buffers.kdcChecksum} {
		clear(buffer[min(len(buffer), pacSignatureType):])
	}
	if want, err := pacChecksum(key, kind, signed); err != nil || !hmac.Equal(want, signature) {
		return nil, refuse(errorcode.KRB_AP_ERR_MODIFIED, "the PAC signature does not verify")
	}
	if !pacIsFor(buffers.clientInfo, client, authTime) {
		return nil, refuse(errorcode.KRB_AP_ERR_BADMATCH, "the PAC was not issued for this ticket")
	}
	if buffers.logonInfo == nil {
		return nil, nil //nolint:nilnil // documented above
	}
	var info pac.KerbValidationInfo
	if err := info.Unmarshal(buffers.logonInfo); err != nil {
		return nil, refuse(errorcode.KRB_ERR_GENERIC, "the PAC's logon information does not decode")
	}
	return &credentials.ADCredentials{
		EffectiveName:       info.EffectiveName.Value,
		FullName:            info.FullName.Value,
		UserID:              int(info.UserID),
		PrimaryGroupID:      int(info.PrimaryGroupID),
		LogOnTime:           info.LogOnTime.Time(),
		LogOffTime:          info.LogOffTime.Time(),
		PasswordLastSet:     info.PasswordLastSet.Time(),
		GroupMembershipSIDs: info.GetGroupMembershipSIDs(),
		LogonDomainName:     info.LogonDomainName.Value,
		LogonDomainID:       info.LogonDomainID.String(),
		LogonServer:         info.LogonServer.Value,
	}, nil
}

// splitPAC finds the buffers in the PACTYPE layout of MS-PAC section 2.3. Two of
// a kind are refused, so that no two readers can disagree on which one counts.
func splitPAC(raw []byte) (buffers pacBuffers, ok bool) {
	const headerSize, entrySize = 8, 16
	if len(raw) < headerSize {
		return buffers, false
	}
	size := uint64(len(raw))
	count, version := binary.LittleEndian.Uint32(raw), binary.LittleEndian.Uint32(raw[4:])
	if version != 0 || uint64(count) > (size-headerSize)/entrySize {
		return buffers, false
	}
	for entries := raw[headerSize : headerSize+entrySize*int(count)]; len(entries) > 0; entries = entries[entrySize:] {
		length, offset := uint64(binary.LittleEndian.Uint32(entries[4:])), binary.LittleEndian.Uint64(entries[8:])
		if offset > size || length > size-offset {
			return buffers, false
		}
		var buffer *[]byte
		switch binary.LittleEndian.Uint32(entries) {
		case pacLogonInfo:
			buffer = &buffers.logonInfo
		case pacServerChecksum:
			buffer = &buffers.serverChecksum
		case pacKDCChecksum:
			buffer = &buffers.kdcChecksum
		case pacClientInfo:
			buffer = &buffers.clientInfo
		default:
			continue
		}
		if *buffer != nil {
			return buffers, false
		}
		*buffer = raw[offset : offset+length]
	}
	return buffers, true
}

// pacSignature splits a PAC_SIGNATURE_DATA, MS-PAC section 2.8. The type decides
// the length, for something else may follow.
func pacSignature(buffer []byte) (kind int32, value []byte, ok bool) {
	if len(buffer) < pacSignatureType {
		return 0, nil, false
	}
	kind = int32(binary.LittleEndian.Uint32(buffer)) //nolint:gosec // checksum types are signed
	et, err := crypto.GetChksumEtype(kind)
	if err != nil {
		return 0, nil, false
	}
	size := et.GetHMACBitLength() / 8
	if len(buffer) < pacSignatureType+size {
		return 0, nil, false
	}
	return kind, buffer[pacSignatureType : pacSignatureType+size], true
}

// pacChecksum signs as the KDC did. KERB_CHECKSUM_HMAC_MD5 is used with keys of
// any type, and every other checksum only with keys of its own.
func pacChecksum(key types.EncryptionKey, kind int32, message []byte) ([]byte, error) {
	if kind == chksumtype.KERB_CHECKSUM_HMAC_MD5 {
		return rfc4757.Checksum(key.KeyValue, keyusage.KERB_NON_KERB_CKSUM_SALT, message) //nolint:wrapcheck // reported as one failure
	}
	return keyedChecksum(key, keyusage.KERB_NON_KERB_CKSUM_SALT, message)
}

// pacIsFor compares PAC_CLIENT_INFO, MS-PAC section 2.7, with the ticket.
func pacIsFor(info []byte, client types.PrincipalName, authTime time.Time) bool {
	const headerSize = 10
	const ticksPerSecond, unixEpoch = 10_000_000, 11_644_473_600
	if len(info) < headerSize {
		return false
	}
	fileTime := binary.LittleEndian.Uint64(info)
	name := info[headerSize:]
	if size := int(binary.LittleEndian.Uint16(info[8:])); size <= len(name) {
		name = name[:size]
	} else {
		return false
	}
	if fileTime > math.MaxInt64 || int64(fileTime/ticksPerSecond)-unixEpoch != authTime.Unix() {
		return false
	}
	units := make([]uint16, len(name)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(name[2*i:])
	}
	return string(utf16.Decode(units)) == client.PrincipalNameString()
}
