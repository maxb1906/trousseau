//go:build windows

package i18n

import "unsafe"

func uintptrOf(p *uint16) uintptr { return uintptr(unsafe.Pointer(p)) }
