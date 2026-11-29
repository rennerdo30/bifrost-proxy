//go:build !windows && !darwin

package main

// systemLocale returns the POSIX locale from the environment.
func systemLocale() string {
	return envLocale()
}
