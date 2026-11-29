package main

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// appleLocaleTimeout bounds the `defaults` lookup at startup.
const appleLocaleTimeout = 2 * time.Second

// systemLocale returns the macOS user locale. Apps started from Finder or at
// login get no LANG, so the global AppleLocale default is read instead.
func systemLocale() string {
	if v := envLocale(); v != "" {
		return v
	}
	ctx, cancel := context.WithTimeout(context.Background(), appleLocaleTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "defaults", "read", "-g", "AppleLocale").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}
