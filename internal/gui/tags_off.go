//go:build !(desktop && production)

package gui

// tagsOK: without the Wails tags the window cannot open (CLI-only build).
const tagsOK = false
