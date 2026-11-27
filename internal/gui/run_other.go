//go:build !windows

package gui

import "io/fs"

// Available: the window only exists on Windows.
func Available(fs.FS) error { return ErrUnsupported }

// Run is only available on Windows.
func Run(*App, RunOptions) error { return ErrUnsupported }
