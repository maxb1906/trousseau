package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/maxb1906/trousseau/frontend"
	"github.com/maxb1906/trousseau/internal/gui"
	"github.com/maxb1906/trousseau/internal/winutil"
)

// cmdGUI opens the window; without WebView2 (Windows Server 2016–2022) the
// audit runs in the console instead.
func cmdGUI(e *env, args []string) int {
	smoke := len(args) > 0 && args[0] == "--smoke"
	assets := frontend.Dist()
	if err := gui.Available(assets); err != nil {
		if smoke {
			return e.fail(err)
		}
		switch {
		case errors.Is(err, gui.ErrNoWebView2):
			fmt.Fprintln(e.stdout, e.T("gui.fallback.webview2"))
		case errors.Is(err, gui.ErrNoFrontend):
			fmt.Fprintln(e.stdout, e.T("gui.fallback.frontend"))
		default:
			fmt.Fprintln(e.stdout, e.T("gui.fallback.platform"))
			usage(e, e.stdout)
			return 0
		}
		return cmdAudit(e, nil)
	}
	if winutil.LaunchedAlone() && !smoke {
		winutil.HideConsole()
		guiShown = true
	}
	a := gui.New(version, e.lang)
	if err := gui.Run(a, gui.RunOptions{Assets: assets, Title: "Trousseau", Smoke: smoke, SmokeTimeout: 90 * time.Second}); err != nil {
		return e.fail(err)
	}
	return 0
}

func jsonIndent(v any) ([]byte, error) { return json.MarshalIndent(v, "", "  ") }
