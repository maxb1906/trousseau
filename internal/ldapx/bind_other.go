//go:build !windows

package ldapx

import "errors"

// ErrUnsupported: the SSPI bind only exists on Windows. On other systems
// Trousseau analyses snapshots collected on Windows.
var ErrUnsupported = errors.New("LDAP collection requires Windows (SSPI bind with the session credentials)")

// Dial is only available on Windows.
func Dial(string) (*Conn, error) { return nil, ErrUnsupported }
