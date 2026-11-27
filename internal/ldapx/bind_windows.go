//go:build windows

package ldapx

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-ldap/ldap/v3/gssapi"
)

// Dial connects to dc with the credentials of the Windows session (Kerberos
// through SSPI, no password asked). In order of preference:
//  1. LDAPS (636) with channel binding;
//  2. LDAP + StartTLS with channel binding;
//  3. LDAP without a security layer, if the DC still accepts it.
//
// The SASL layer of go-ldap does not wrap messages (no signing over plain
// LDAP), hence the preference for TLS.
func Dial(dc string) (*Conn, error) {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	tlsCfg := &tls.Config{ServerName: dc, MinVersion: tls.VersionTLS12}
	spn := "ldap/" + dc
	var errs []error

	try := func(mode string, open func() (*ldap.Conn, error)) (*Conn, error) {
		c, err := open()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", mode, err)
		}
		c.SetTimeout(2 * time.Minute)
		var client *gssapi.SSPIClient
		if st, ok := c.TLSConnectionState(); ok && len(st.PeerCertificates) > 0 {
			client, err = gssapi.NewSSPIClientWithChannelBinding(st.PeerCertificates[0])
		} else {
			client, err = gssapi.NewSSPIClient()
		}
		if err != nil {
			c.Close()
			return nil, fmt.Errorf("%s: SSPI: %w", mode, err)
		}
		defer client.Close()
		if err := c.GSSAPIBind(client, spn, ""); err != nil {
			c.Close()
			return nil, fmt.Errorf("%s: bind: %w", mode, err)
		}
		return Wrap(c, mode), nil
	}

	if c, err := try("ldaps", func() (*ldap.Conn, error) {
		return ldap.DialURL("ldaps://"+net.JoinHostPort(dc, "636"), ldap.DialWithDialer(dialer), ldap.DialWithTLSConfig(tlsCfg))
	}); err == nil {
		return c, nil
	} else {
		errs = append(errs, err)
	}
	if c, err := try("starttls", func() (*ldap.Conn, error) {
		c, err := ldap.DialURL("ldap://"+net.JoinHostPort(dc, "389"), ldap.DialWithDialer(dialer))
		if err != nil {
			return nil, err
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			c.Close()
			return nil, err
		}
		return c, nil
	}); err == nil {
		return c, nil
	} else {
		errs = append(errs, err)
	}
	if c, err := try("ldap", func() (*ldap.Conn, error) {
		return ldap.DialURL("ldap://"+net.JoinHostPort(dc, "389"), ldap.DialWithDialer(dialer))
	}); err == nil {
		return c, nil
	} else {
		errs = append(errs, err)
	}
	return nil, errors.Join(errs...)
}
