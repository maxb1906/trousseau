//go:build !windows

package winutil

import (
	"errors"
	"os"
	"os/exec"
)

func dsGetDcName() (DCInfo, error) { return DCInfo{}, errors.New("DsGetDcName: Windows only") }

// Account returns the current user name.
func Account() string { return os.Getenv("USER") }

// ReadNTFSSD is only available on Windows.
func ReadNTFSSD(string) ([]byte, error) { return nil, errors.New("NTFS ACLs: Windows only") }

// ACLSupported reports whether ReadNTFSSD works on this platform.
const ACLSupported = false

// LaunchedAlone is always false outside Windows.
func LaunchedAlone() bool { return false }

// HideConsole does nothing outside Windows.
func HideConsole() {}

// AttachParentConsole does nothing outside Windows.
func AttachParentConsole() {}

// Open opens a file with xdg-open.
func Open(path string) error { return exec.Command("xdg-open", path).Start() }
