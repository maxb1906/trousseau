//go:build windows

package gui

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/wailsapp/go-webview2/webviewloader"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/maxb1906/trousseau/internal/winutil"
)

// minWebView2 is the minimal WebView2 runtime required by Wails.
const minWebView2 = "94.0.992.31"

// WebView2Version returns the installed runtime version ("" if absent).
// It only reads the local installation; nothing is downloaded.
func WebView2Version() string {
	v, err := webviewloader.GetAvailableCoreWebView2BrowserVersionString("")
	if err != nil || v == "" {
		return ""
	}
	if c, err := webviewloader.CompareBrowserVersions(v, minWebView2); err != nil || c < 0 {
		return ""
	}
	return v
}

// Available reports whether the window can open.
func Available(assets fs.FS) error {
	if !tagsOK {
		return ErrNoFrontend
	}
	if WebView2Version() == "" {
		return ErrNoWebView2
	}
	if _, err := fs.Stat(assets, "index.html"); err != nil {
		return ErrNoFrontend
	}
	return nil
}

// Run opens the window and returns when it is closed.
func Run(a *App, o RunOptions) error {
	if err := Available(o.Assets); err != nil {
		return err
	}
	sh := &shell{}
	a.setShell(sh)
	// WebView2 profile in a per-process temporary folder, removed at exit:
	// the portable exe leaves nothing behind.
	data := filepath.Join(os.TempDir(), "trousseau-webview2", strconv.Itoa(os.Getpid()))
	defer func() {
		for i := 0; i < 10 && os.RemoveAll(data) != nil; i++ {
			time.Sleep(300 * time.Millisecond)
		}
	}()
	var smokeErr error
	err := wails.Run(&options.App{
		Title:            o.Title,
		Width:            1280,
		Height:           860,
		MinWidth:         980,
		MinHeight:        640,
		AssetServer:      &assetserver.Options{Assets: o.Assets},
		BackgroundColour: &options.RGBA{R: 246, G: 247, B: 249, A: 255},
		OnStartup: func(ctx context.Context) {
			sh.ctx = ctx
			if o.Smoke {
				timeout := o.SmokeTimeout
				if timeout == 0 {
					timeout = time.Minute
				}
				ready := make(chan struct{}, 1)
				wruntime.EventsOnce(ctx, EventReady, func(...any) { ready <- struct{}{} })
				go func() {
					select {
					case <-ready:
					case <-time.After(timeout):
						smokeErr = errors.New("smoke test: interface not ready")
					}
					wruntime.Quit(ctx)
				}()
			}
		},
		Bind: []any{a},
		Windows: &windows.Options{
			Theme:               windows.SystemDefault,
			WebviewUserDataPath: data,
		},
	})
	if err != nil {
		return err
	}
	return smokeErr
}

type shell struct{ ctx context.Context }

func (s *shell) Emit(event string, data any) {
	if s.ctx != nil {
		wruntime.EventsEmit(s.ctx, event, data)
	}
}

func (s *shell) OpenFile(title, patterns string) (string, error) {
	return wruntime.OpenFileDialog(s.ctx, wruntime.OpenDialogOptions{Title: title,
		Filters: []wruntime.FileFilter{{DisplayName: strings.ToUpper(strings.TrimPrefix(patterns, "*.")), Pattern: patterns}}})
}

func (s *shell) ChooseDir(title string) (string, error) {
	return wruntime.OpenDirectoryDialog(s.ctx, wruntime.OpenDialogOptions{Title: title, CanCreateDirectories: true})
}

func (s *shell) Open(path string) error { return winutil.Open(path) }
