package sysvol

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/maxb1906/trousseau/internal/model"
)

// Registry value types.
const (
	RegSZ       = 1
	RegExpandSZ = 2
	RegBinary   = 3
	RegDWORD    = 4
	RegDWORDBE  = 5
	RegMultiSZ  = 7
	RegQWORD    = 11
)

// TypeName returns "REG_DWORD"… for a registry type.
func TypeName(t uint32) string {
	switch t {
	case RegSZ:
		return "REG_SZ"
	case RegExpandSZ:
		return "REG_EXPAND_SZ"
	case RegBinary:
		return "REG_BINARY"
	case RegDWORD:
		return "REG_DWORD"
	case RegDWORDBE:
		return "REG_DWORD_BIG_ENDIAN"
	case RegMultiSZ:
		return "REG_MULTI_SZ"
	case RegQWORD:
		return "REG_QWORD"
	case 0:
		return "REG_NONE"
	}
	return "REG_" + strconv.Itoa(int(t))
}

// PolEntry is one Registry.pol record.
type PolEntry struct {
	Key   string
	Value string
	Type  uint32
	Data  []byte
}

// ErrNotPReg is returned when the file does not start with the PReg signature.
var ErrNotPReg = errors.New("registry.pol: bad signature")

// ParseRegistryPol decodes a Registry.pol file (MS-GPREG 2.1).
// Layout: "PReg" + version 1, then records [key;value;type;size;data]
// where brackets and semicolons are UTF-16 LE characters.
func ParseRegistryPol(b []byte) ([]PolEntry, error) {
	if len(b) < 8 || string(b[:4]) != "PReg" {
		return nil, ErrNotPReg
	}
	if v := binary.LittleEndian.Uint32(b[4:]); v != 1 {
		return nil, fmt.Errorf("registry.pol: unsupported version %d", v)
	}
	p := 8
	var out []PolEntry
	ch := func() (uint16, bool) {
		if p+2 > len(b) {
			return 0, false
		}
		v := binary.LittleEndian.Uint16(b[p:])
		p += 2
		return v, true
	}
	// readString reads UTF-16 characters up to the NUL that precedes ';'.
	readString := func() (string, error) {
		start := p
		for {
			c, ok := ch()
			if !ok {
				return "", errors.New("registry.pol: truncated string")
			}
			if c == 0 {
				s := utf16String(b[start : p-2])
				if c2, ok := ch(); !ok || c2 != ';' {
					return "", errors.New("registry.pol: missing ';'")
				}
				return s, nil
			}
		}
	}
	for p < len(b) {
		c, ok := ch()
		if !ok || c != '[' {
			return out, fmt.Errorf("registry.pol: expected '[' at %d", p-2)
		}
		key, err := readString()
		if err != nil {
			return out, err
		}
		val, err := readString()
		if err != nil {
			return out, err
		}
		if p+12 > len(b) {
			return out, errors.New("registry.pol: truncated record")
		}
		typ := binary.LittleEndian.Uint32(b[p:])
		if binary.LittleEndian.Uint16(b[p+4:]) != ';' {
			return out, errors.New("registry.pol: missing ';' after type")
		}
		size := int(binary.LittleEndian.Uint32(b[p+6:]))
		if binary.LittleEndian.Uint16(b[p+10:]) != ';' {
			return out, errors.New("registry.pol: missing ';' after size")
		}
		p += 12
		if size < 0 || p+size+2 > len(b) {
			return out, errors.New("registry.pol: truncated data")
		}
		data := b[p : p+size]
		p += size
		if c, _ := ch(); c != ']' {
			return out, errors.New("registry.pol: missing ']'")
		}
		out = append(out, PolEntry{Key: key, Value: val, Type: typ, Data: append([]byte(nil), data...)})
	}
	return out, nil
}

// FormatData renders registry data as text: decimal for numbers, the string
// for SZ types, lines for MULTI_SZ, hex otherwise.
func FormatData(typ uint32, data []byte) string {
	switch typ {
	case RegDWORD:
		if len(data) >= 4 {
			return strconv.FormatUint(uint64(binary.LittleEndian.Uint32(data)), 10)
		}
	case RegDWORDBE:
		if len(data) >= 4 {
			return strconv.FormatUint(uint64(binary.BigEndian.Uint32(data)), 10)
		}
	case RegQWORD:
		if len(data) >= 8 {
			return strconv.FormatUint(binary.LittleEndian.Uint64(data), 10)
		}
	case RegSZ, RegExpandSZ:
		return utf16String(data)
	case RegMultiSZ:
		var parts []string
		for _, s := range strings.Split(decodeUTF16(data, binary.LittleEndian), "\x00") {
			if s != "" {
				parts = append(parts, s)
			}
		}
		return strings.Join(parts, "\n")
	}
	return hex.EncodeToString(data)
}

// PolSettings converts Registry.pol entries to settings. Special values
// ("**del.X", "**delvals.") become deletions.
func PolSettings(entries []PolEntry, scope, file string) []model.Setting {
	out := make([]model.Setting, 0, len(entries))
	for _, e := range entries {
		s := model.Setting{
			Scope: scope, Source: "registry_pol", Kind: "registry", File: file,
			Key: e.Key, Name: e.Value, Type: TypeName(e.Type), Value: FormatData(e.Type, e.Data),
		}
		lower := strings.ToLower(e.Value)
		switch {
		case strings.HasPrefix(lower, "**del."):
			s.Name, s.Delete, s.Value = e.Value[6:], true, ""
		case strings.HasPrefix(lower, "**delvals"):
			s.Name, s.Delete, s.Value = "*", true, ""
		case strings.HasPrefix(lower, "**"):
			continue // **SecureKey, **soft. … : metadata, not a setting
		}
		out = append(out, s)
	}
	return out
}

// EncodeRegistryPol builds a Registry.pol file (test fixtures).
func EncodeRegistryPol(entries []PolEntry) []byte {
	b := []byte("PReg\x01\x00\x00\x00")
	w16 := func(s string) {
		for _, r := range s {
			b = binary.LittleEndian.AppendUint16(b, uint16(r))
		}
	}
	for _, e := range entries {
		w16("[")
		w16(e.Key)
		w16("\x00;")
		w16(e.Value)
		w16("\x00;")
		b = binary.LittleEndian.AppendUint32(b, e.Type)
		w16(";")
		b = binary.LittleEndian.AppendUint32(b, uint32(len(e.Data)))
		w16(";")
		b = append(b, e.Data...)
		w16("]")
	}
	return b
}

// DWORD encodes a REG_DWORD value (test fixtures).
func DWORD(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// SZ encodes a REG_SZ value (test fixtures).
func SZ(s string) []byte {
	var b []byte
	for _, r := range s + "\x00" {
		b = binary.LittleEndian.AppendUint16(b, uint16(r))
	}
	return b
}
