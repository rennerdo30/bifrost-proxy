//go:build !windows

package main

// listenForExitRequest is Windows-only: the installer uses it to close the
// app before replacing files.
func (a *App) listenForExitRequest() {}
