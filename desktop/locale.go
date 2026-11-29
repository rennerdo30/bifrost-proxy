package main

import (
	"os"
	"strings"
)

// uiLanguage is a supported language for the strings the Go side shows itself
// (the native tray menu). The React UI is not affected.
type uiLanguage int

const (
	langEnglish uiLanguage = iota
	langGerman
)

// localeEnvVars are consulted in POSIX precedence order.
var localeEnvVars = []string{"LC_ALL", "LC_MESSAGES", "LANG"}

// detectLanguage maps the user's preferred UI language to a supported one,
// falling back to English.
func detectLanguage() uiLanguage {
	return languageFromTag(systemLocale())
}

// languageFromTag maps a locale tag such as "de_DE.UTF-8", "de-AT" or "en" to
// a supported language.
func languageFromTag(tag string) uiLanguage {
	tag = strings.ToLower(strings.TrimSpace(tag))
	if tag == "de" || strings.HasPrefix(tag, "de_") || strings.HasPrefix(tag, "de-") || strings.HasPrefix(tag, "de.") {
		return langGerman
	}
	return langEnglish
}

// envLocale returns the first non-empty POSIX locale variable.
func envLocale() string {
	for _, name := range localeEnvVars {
		if v := os.Getenv(name); v != "" && v != "C" && v != "POSIX" {
			return v
		}
	}
	return ""
}
