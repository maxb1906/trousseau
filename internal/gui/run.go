package gui

import (
	"errors"
	"io/fs"
	"time"
)

// Launch errors: the caller then falls back to the command line.
var (
	ErrUnsupported = errors.New("graphical interface only available on Windows")
	ErrNoWebView2  = errors.New("WebView2 runtime not installed")
	ErrNoFrontend  = errors.New("graphical interface not built (frontend/dist missing)")
)

// RunOptions of the window.
type RunOptions struct {
	Assets fs.FS
	Title  string
	// Smoke closes the window as soon as the interface is ready (launch test).
	Smoke        bool
	SmokeTimeout time.Duration
}
