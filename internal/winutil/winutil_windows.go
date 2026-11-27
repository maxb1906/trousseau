//go:build windows

package winutil

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	netapi32             = windows.NewLazySystemDLL("netapi32.dll")
	procDsGetDcNameW     = netapi32.NewProc("DsGetDcNameW")
	procNetApiBufferFree = netapi32.NewProc("NetApiBufferFree")
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	procGetConsoleProcs  = kernel32.NewProc("GetConsoleProcessList")
	procFreeConsole      = kernel32.NewProc("FreeConsole")
	procAttachConsole    = kernel32.NewProc("AttachConsole")
)

type domainControllerInfo struct {
	DomainControllerName        *uint16
	DomainControllerAddress     *uint16
	DomainControllerAddressType uint32
	DomainGUID                  windows.GUID
	DomainName                  *uint16
	DNSForestName               *uint16
	Flags                       uint32
	DCSiteName                  *uint16
	ClientSiteName              *uint16
}

const (
	dsDirectoryServiceRequired = 0x00000010
	dsReturnDNSName            = 0x40000000
)

func dsGetDcName() (DCInfo, error) {
	var info *domainControllerInfo
	r, _, _ := procDsGetDcNameW.Call(0, 0, 0, 0, dsDirectoryServiceRequired|dsReturnDNSName, uintptr(unsafe.Pointer(&info)))
	if r != 0 {
		return DCInfo{}, fmt.Errorf("DsGetDcName: %w", syscall.Errno(r))
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(info)))
	return DCInfo{
		DC:     strings.TrimPrefix(windows.UTF16PtrToString(info.DomainControllerName), `\\`),
		Domain: strings.ToLower(windows.UTF16PtrToString(info.DomainName)),
		Forest: strings.ToLower(windows.UTF16PtrToString(info.DNSForestName)),
		Site:   windows.UTF16PtrToString(info.DCSiteName),
		Via:    "dsgetdcname",
	}, nil
}

// Account returns the session account as DOMAIN\user.
func Account() string {
	n := uint32(256)
	buf := make([]uint16, n)
	if err := windows.GetUserNameEx(windows.NameSamCompatible, &buf[0], &n); err == nil {
		return windows.UTF16ToString(buf[:n])
	}
	return ""
}

// ReadNTFSSD returns the self-relative security descriptor (owner, group,
// DACL) of a file or folder, read over SMB for UNC paths.
func ReadNTFSSD(path string) ([]byte, error) {
	sd, err := windows.GetNamedSecurityInfo(filepath.FromSlash(path), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	n := sd.Length()
	b := unsafe.Slice((*byte)(unsafe.Pointer(sd)), n)
	return append([]byte(nil), b...), nil
}

// ACLSupported reports whether ReadNTFSSD works on this platform.
const ACLSupported = true

// LaunchedAlone reports that the console belongs only to this process
// (double-click from Explorer).
func LaunchedAlone() bool {
	if procGetConsoleProcs.Find() != nil {
		return false
	}
	var pids [4]uint32
	n, _, _ := procGetConsoleProcs.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return n == 1
}

// HideConsole detaches the process from its console.
func HideConsole() { procFreeConsole.Call() }

// AttachParentConsole is a no-op kept for symmetry (the exe is a console app).
func AttachParentConsole() { procAttachConsole.Call(^uintptr(0)) }

// Open opens a file or folder with its default application.
func Open(path string) error {
	return exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", path).Start()
}
