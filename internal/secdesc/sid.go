// Package secdesc parses Windows security descriptors (self-relative form, as
// returned by LDAP nTSecurityDescriptor or GetNamedSecurityInfo), their ACLs
// and ACEs, including object ACEs carrying schema and extended-right GUIDs.
package secdesc

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// SID is a security identifier in its string form ("S-1-5-21-…").
type SID string

var errShort = errors.New("secdesc: truncated data")

// ParseSID decodes a binary SID and returns it and the number of bytes consumed.
func ParseSID(b []byte) (SID, int, error) {
	if len(b) < 8 {
		return "", 0, errShort
	}
	rev, n := b[0], int(b[1])
	if rev != 1 || n > 15 {
		return "", 0, fmt.Errorf("secdesc: invalid SID (revision %d, %d sub-authorities)", rev, n)
	}
	size := 8 + 4*n
	if len(b) < size {
		return "", 0, errShort
	}
	var auth uint64
	for i := 2; i < 8; i++ {
		auth = auth<<8 | uint64(b[i])
	}
	var sb strings.Builder
	sb.WriteString("S-1-")
	sb.WriteString(strconv.FormatUint(auth, 10))
	for i := 0; i < n; i++ {
		sb.WriteByte('-')
		sb.WriteString(strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10))
	}
	return SID(sb.String()), size, nil
}

// SIDString decodes a binary SID, returning "" if it is invalid.
func SIDString(b []byte) string {
	s, _, err := ParseSID(b)
	if err != nil {
		return ""
	}
	return string(s)
}

// MarshalSID encodes a string SID in binary form.
func MarshalSID(s SID) ([]byte, error) {
	parts := strings.Split(string(s), "-")
	if len(parts) < 3 || parts[0] != "S" || parts[1] != "1" {
		return nil, fmt.Errorf("secdesc: invalid SID %q", s)
	}
	auth, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil {
		return nil, fmt.Errorf("secdesc: invalid SID %q", s)
	}
	subs := parts[3:]
	if len(subs) > 15 {
		return nil, fmt.Errorf("secdesc: invalid SID %q", s)
	}
	b := make([]byte, 8+4*len(subs))
	b[0], b[1] = 1, byte(len(subs))
	for i := 0; i < 6; i++ {
		b[7-i] = byte(auth >> (8 * i))
	}
	for i, p := range subs {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("secdesc: invalid SID %q", s)
		}
		binary.LittleEndian.PutUint32(b[8+4*i:], uint32(v))
	}
	return b, nil
}

// RID returns the last sub-authority of a SID (0 if none).
func (s SID) RID() uint32 {
	i := strings.LastIndexByte(string(s), '-')
	if i < 0 {
		return 0
	}
	v, _ := strconv.ParseUint(string(s)[i+1:], 10, 32)
	return uint32(v)
}

// Domain returns the SID without its RID ("S-1-5-21-a-b-c" for "S-1-5-21-a-b-c-512").
func (s SID) Domain() SID {
	i := strings.LastIndexByte(string(s), '-')
	if i < 0 {
		return ""
	}
	return s[:i]
}

// Well-known SIDs used by the checks.
const (
	Everyone           SID = "S-1-1-0"
	CreatorOwner       SID = "S-1-3-0"
	Anonymous          SID = "S-1-5-7"
	EnterpriseDCs      SID = "S-1-5-9"
	Self               SID = "S-1-5-10"
	AuthenticatedUsers SID = "S-1-5-11"
	LocalSystem        SID = "S-1-5-18"
	BuiltinAdmins      SID = "S-1-5-32-544"
	BuiltinUsers       SID = "S-1-5-32-545"
	BuiltinGuests      SID = "S-1-5-32-546"
	AccountOperators   SID = "S-1-5-32-548"
	ServerOperators    SID = "S-1-5-32-549"
	PrintOperators     SID = "S-1-5-32-550"
	BackupOperators    SID = "S-1-5-32-551"
	PreWin2000         SID = "S-1-5-32-554"
)

// Domain-relative RIDs.
const (
	RIDAdministrator     = 500
	RIDKrbtgt            = 502
	RIDDomainAdmins      = 512
	RIDDomainUsers       = 513
	RIDDomainGuests      = 514
	RIDDomainComputers   = 515
	RIDDomainControllers = 516
	RIDSchemaAdmins      = 518
	RIDEnterpriseAdmins  = 519
	RIDGPCreatorOwners   = 520
	RIDReadOnlyDCs       = 521
	RIDProtectedUsers    = 525
	RIDKeyAdmins         = 526
	RIDEntKeyAdmins      = 527
	RIDEntReadOnlyDCs    = 498
)

var wellKnownNames = map[SID][2]string{
	Everyone:           {"Tout le monde", "Everyone"},
	CreatorOwner:       {"Créateur propriétaire", "Creator Owner"},
	Anonymous:          {"Ouverture de session anonyme", "Anonymous Logon"},
	EnterpriseDCs:      {"Contrôleurs de domaine d'entreprise", "Enterprise Domain Controllers"},
	Self:               {"Soi-même", "Self"},
	AuthenticatedUsers: {"Utilisateurs authentifiés", "Authenticated Users"},
	LocalSystem:        {"Système", "SYSTEM"},
	BuiltinAdmins:      {"Administrateurs", "Administrators"},
	BuiltinUsers:       {"Utilisateurs", "Users"},
	BuiltinGuests:      {"Invités", "Guests"},
	AccountOperators:   {"Opérateurs de compte", "Account Operators"},
	ServerOperators:    {"Opérateurs de serveur", "Server Operators"},
	PrintOperators:     {"Opérateurs d'impression", "Print Operators"},
	BackupOperators:    {"Opérateurs de sauvegarde", "Backup Operators"},
	PreWin2000:         {"Accès compatible pré-Windows 2000", "Pre-Windows 2000 Compatible Access"},
}

// WellKnownName returns the display name of a well-known SID in lang ("fr" or
// "en"), or "" if the SID is not well known.
func WellKnownName(s SID, lang string) string {
	n, ok := wellKnownNames[s]
	if !ok {
		return ""
	}
	if lang == "en" {
		return n[1]
	}
	return n[0]
}
