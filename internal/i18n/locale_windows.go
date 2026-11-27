//go:build windows

package i18n

import "golang.org/x/sys/windows"

var procGetUserDefaultLocaleName = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetUserDefaultLocaleName")

func detectOS() string {
	buf := make([]uint16, 85)
	r, _, _ := procGetUserDefaultLocaleName.Call(uintptrOf(&buf[0]), uintptr(len(buf)))
	if r == 0 {
		return "fr"
	}
	return Normalize(windows.UTF16ToString(buf))
}
