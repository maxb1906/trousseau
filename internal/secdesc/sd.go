package secdesc

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// ACE types (MS-DTYP 2.4.4.1).
const (
	AccessAllowed       byte = 0x00
	AccessDenied        byte = 0x01
	SystemAudit         byte = 0x02
	AccessAllowedObject byte = 0x05
	AccessDeniedObject  byte = 0x06
)

// ACE flags.
const (
	ObjectInherit    byte = 0x01
	ContainerInherit byte = 0x02
	NoPropagate      byte = 0x04
	InheritOnly      byte = 0x08
	Inherited        byte = 0x10
)

// Object ACE flags.
const (
	objectTypePresent          = 0x1
	inheritedObjectTypePresent = 0x2
)

// ACE is one access control entry. ObjectType and InheritedObjectType are
// lower-case GUID strings ("" when absent).
type ACE struct {
	Type                byte   `json:"type"`
	Flags               byte   `json:"flags"`
	Mask                uint32 `json:"mask"`
	ObjectType          string `json:"object_type,omitempty"`
	InheritedObjectType string `json:"inherited_object_type,omitempty"`
	SID                 SID    `json:"sid"`
}

// Allow reports whether the ACE grants access.
func (a ACE) Allow() bool { return a.Type == AccessAllowed || a.Type == AccessAllowedObject }

// Deny reports whether the ACE denies access.
func (a ACE) Deny() bool { return a.Type == AccessDenied || a.Type == AccessDeniedObject }

// Effective reports whether the ACE applies to the object it is set on
// (inherit-only ACEs only apply to children).
func (a ACE) Effective() bool { return a.Flags&InheritOnly == 0 }

// SD is a parsed security descriptor (SACL ignored).
type SD struct {
	Control uint16 `json:"control"`
	Owner   SID    `json:"owner,omitempty"`
	Group   SID    `json:"group,omitempty"`
	DACL    []ACE  `json:"dacl"`
	// NoDACL is true when the descriptor has no DACL at all (full access to everyone).
	NoDACL bool `json:"no_dacl,omitempty"`
}

const sdDACLPresent = 0x0004
const sdSelfRelative = 0x8000

// Parse decodes a self-relative security descriptor.
func Parse(b []byte) (*SD, error) {
	if len(b) < 20 {
		return nil, errShort
	}
	if b[0] != 1 {
		return nil, fmt.Errorf("secdesc: unsupported revision %d", b[0])
	}
	sd := &SD{Control: binary.LittleEndian.Uint16(b[2:])}
	if sd.Control&sdSelfRelative == 0 {
		return nil, fmt.Errorf("secdesc: absolute descriptors are not supported")
	}
	offOwner := int(binary.LittleEndian.Uint32(b[4:]))
	offGroup := int(binary.LittleEndian.Uint32(b[8:]))
	offDACL := int(binary.LittleEndian.Uint32(b[16:]))
	var err error
	if offOwner != 0 {
		if offOwner >= len(b) {
			return nil, errShort
		}
		if sd.Owner, _, err = ParseSID(b[offOwner:]); err != nil {
			return nil, err
		}
	}
	if offGroup != 0 {
		if offGroup >= len(b) {
			return nil, errShort
		}
		if sd.Group, _, err = ParseSID(b[offGroup:]); err != nil {
			return nil, err
		}
	}
	if sd.Control&sdDACLPresent == 0 || offDACL == 0 {
		sd.NoDACL = true
		return sd, nil
	}
	if offDACL >= len(b) {
		return nil, errShort
	}
	sd.DACL, err = parseACL(b[offDACL:])
	if err != nil {
		return nil, err
	}
	return sd, nil
}

func parseACL(b []byte) ([]ACE, error) {
	if len(b) < 8 {
		return nil, errShort
	}
	size := int(binary.LittleEndian.Uint16(b[2:]))
	count := int(binary.LittleEndian.Uint16(b[4:]))
	if size < 8 || size > len(b) {
		return nil, errShort
	}
	b = b[:size]
	aces := make([]ACE, 0, count)
	off := 8
	for i := 0; i < count; i++ {
		if off+4 > len(b) {
			return nil, errShort
		}
		typ, flags := b[off], b[off+1]
		asz := int(binary.LittleEndian.Uint16(b[off+2:]))
		if asz < 8 || off+asz > len(b) {
			return nil, errShort
		}
		body := b[off+4 : off+asz]
		off += asz
		ace := ACE{Type: typ, Flags: flags}
		switch typ {
		case AccessAllowed, AccessDenied, SystemAudit:
			if len(body) < 4 {
				return nil, errShort
			}
			ace.Mask = binary.LittleEndian.Uint32(body)
			s, _, err := ParseSID(body[4:])
			if err != nil {
				return nil, err
			}
			ace.SID = s
		case AccessAllowedObject, AccessDeniedObject:
			if len(body) < 8 {
				return nil, errShort
			}
			ace.Mask = binary.LittleEndian.Uint32(body)
			of := binary.LittleEndian.Uint32(body[4:])
			p := 8
			if of&objectTypePresent != 0 {
				if len(body) < p+16 {
					return nil, errShort
				}
				ace.ObjectType = GUIDString(body[p : p+16])
				p += 16
			}
			if of&inheritedObjectTypePresent != 0 {
				if len(body) < p+16 {
					return nil, errShort
				}
				ace.InheritedObjectType = GUIDString(body[p : p+16])
				p += 16
			}
			s, _, err := ParseSID(body[p:])
			if err != nil {
				return nil, err
			}
			ace.SID = s
		default:
			// Callback, mandatory label… ACEs are kept with their header only.
			continue
		}
		aces = append(aces, ace)
	}
	return aces, nil
}

// GUIDString formats a 16-byte little-endian GUID ("bf967aba-0de6-11d0-a285-00aa003049e2").
func GUIDString(b []byte) string {
	if len(b) != 16 {
		return ""
	}
	return fmt.Sprintf("%08x-%04x-%04x-%x-%x",
		binary.LittleEndian.Uint32(b[0:]), binary.LittleEndian.Uint16(b[4:]), binary.LittleEndian.Uint16(b[6:]),
		b[8:10], b[10:16])
}

// MarshalGUID encodes a GUID string in its little-endian binary form.
func MarshalGUID(s string) ([]byte, error) {
	s = strings.Trim(strings.ToLower(s), "{}")
	h := strings.ReplaceAll(s, "-", "")
	if len(h) != 32 || len(s) != 36 {
		return nil, fmt.Errorf("secdesc: invalid GUID %q", s)
	}
	raw := make([]byte, 16)
	for i := 0; i < 16; i++ {
		var v byte
		if _, err := fmt.Sscanf(h[2*i:2*i+2], "%02x", &v); err != nil {
			return nil, fmt.Errorf("secdesc: invalid GUID %q", s)
		}
		raw[i] = v
	}
	out := make([]byte, 16)
	out[0], out[1], out[2], out[3] = raw[3], raw[2], raw[1], raw[0]
	out[4], out[5] = raw[5], raw[4]
	out[6], out[7] = raw[7], raw[6]
	copy(out[8:], raw[8:])
	return out, nil
}

// Marshal encodes sd in self-relative form (owner, group, DACL). Used to
// build test fixtures.
func Marshal(sd *SD) ([]byte, error) {
	var owner, group, dacl []byte
	var err error
	if sd.Owner != "" {
		if owner, err = MarshalSID(sd.Owner); err != nil {
			return nil, err
		}
	}
	if sd.Group != "" {
		if group, err = MarshalSID(sd.Group); err != nil {
			return nil, err
		}
	}
	control := uint16(sdSelfRelative)
	if !sd.NoDACL {
		control |= sdDACLPresent
		body := []byte{}
		for _, a := range sd.DACL {
			e, err := marshalACE(a)
			if err != nil {
				return nil, err
			}
			body = append(body, e...)
		}
		dacl = make([]byte, 8, 8+len(body))
		dacl[0] = 4 // ACL_REVISION_DS
		binary.LittleEndian.PutUint16(dacl[2:], uint16(8+len(body)))
		binary.LittleEndian.PutUint16(dacl[4:], uint16(len(sd.DACL)))
		dacl = append(dacl, body...)
	}
	out := make([]byte, 20)
	out[0] = 1
	binary.LittleEndian.PutUint16(out[2:], control|sd.Control&^(sdSelfRelative|sdDACLPresent))
	if owner != nil {
		binary.LittleEndian.PutUint32(out[4:], uint32(len(out)))
		out = append(out, owner...)
	}
	if group != nil {
		binary.LittleEndian.PutUint32(out[8:], uint32(len(out)))
		out = append(out, group...)
	}
	if dacl != nil {
		binary.LittleEndian.PutUint32(out[16:], uint32(len(out)))
		out = append(out, dacl...)
	}
	return out, nil
}

func marshalACE(a ACE) ([]byte, error) {
	sid, err := MarshalSID(a.SID)
	if err != nil {
		return nil, err
	}
	body := make([]byte, 4)
	binary.LittleEndian.PutUint32(body, a.Mask)
	typ := a.Type
	if a.ObjectType != "" || a.InheritedObjectType != "" {
		if typ == AccessAllowed {
			typ = AccessAllowedObject
		} else if typ == AccessDenied {
			typ = AccessDeniedObject
		}
	}
	if typ == AccessAllowedObject || typ == AccessDeniedObject {
		var of uint32
		var guids []byte
		if a.ObjectType != "" {
			g, err := MarshalGUID(a.ObjectType)
			if err != nil {
				return nil, err
			}
			of |= objectTypePresent
			guids = append(guids, g...)
		}
		if a.InheritedObjectType != "" {
			g, err := MarshalGUID(a.InheritedObjectType)
			if err != nil {
				return nil, err
			}
			of |= inheritedObjectTypePresent
			guids = append(guids, g...)
		}
		f := make([]byte, 4)
		binary.LittleEndian.PutUint32(f, of)
		body = append(body, f...)
		body = append(body, guids...)
	}
	body = append(body, sid...)
	h := make([]byte, 4)
	h[0], h[1] = typ, a.Flags
	binary.LittleEndian.PutUint16(h[2:], uint16(4+len(body)))
	return append(h, body...), nil
}
