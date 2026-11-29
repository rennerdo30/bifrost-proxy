package main

import "golang.org/x/sys/windows"

// systemLocale returns the user's first preferred Windows UI language.
func systemLocale() string {
	langs, err := windows.GetUserPreferredUILanguages(windows.MUI_LANGUAGE_NAME)
	if err != nil || len(langs) == 0 {
		return envLocale()
	}
	return langs[0]
}
