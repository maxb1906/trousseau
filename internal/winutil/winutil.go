// Package winutil wraps the few Windows APIs Trousseau needs: domain
// controller discovery (DsGetDcName), the session account name, NTFS
// security descriptors of SYSVOL files and the console. Every function has a
// portable fallback so the rest of the code builds and is tested on Linux.
package winutil

import (
	"context"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
)

// DCInfo describes the domain controller to query.
type DCInfo struct {
	DC     string // FQDN of the DC
	Domain string // DNS domain name
	Forest string
	Site   string
	Via    string // dsgetdcname, dns, flag
}

// ErrNoDomain is returned when no domain could be determined.
var ErrNoDomain = errors.New("no Active Directory domain found for this session (is the machine domain-joined?)")

// Discover finds a DC: the forced one if given, otherwise DsGetDcName
// (Windows), otherwise the DNS SRV record _ldap._tcp.dc._msdcs.<domain>.
func Discover(ctx context.Context, forcedDC, domain string) (DCInfo, error) {
	if forcedDC != "" {
		info := DCInfo{DC: forcedDC, Domain: domain, Via: "flag"}
		if info.Domain == "" {
			if d, err := dsGetDcName(); err == nil {
				info.Domain, info.Forest = d.Domain, d.Forest
			} else if i := strings.IndexByte(forcedDC, '.'); i > 0 {
				info.Domain = forcedDC[i+1:]
			}
		}
		return info, nil
	}
	if d, err := dsGetDcName(); err == nil {
		return d, nil
	}
	if domain == "" {
		domain = os.Getenv("USERDNSDOMAIN")
	}
	if domain == "" {
		return DCInfo{}, ErrNoDomain
	}
	_, srvs, err := net.DefaultResolver.LookupSRV(ctx, "ldap", "tcp", "dc._msdcs."+domain)
	if err != nil || len(srvs) == 0 {
		return DCInfo{}, ErrNoDomain
	}
	sort.Slice(srvs, func(i, j int) bool { return srvs[i].Priority < srvs[j].Priority })
	return DCInfo{DC: strings.TrimSuffix(srvs[0].Target, "."), Domain: strings.ToLower(domain), Via: "dns"}, nil
}

// Machine returns the local computer name.
func Machine() string {
	if n := os.Getenv("COMPUTERNAME"); n != "" {
		return n
	}
	h, _ := os.Hostname()
	return h
}
