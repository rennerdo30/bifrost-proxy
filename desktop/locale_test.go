package main

import "testing"

func TestLanguageFromTag(t *testing.T) {
	cases := map[string]uiLanguage{
		"de":          langGerman,
		"de_DE.UTF-8": langGerman,
		"de-AT":       langGerman,
		"DE_ch":       langGerman,
		"en_US.UTF-8": langEnglish,
		"en":          langEnglish,
		"fr_FR":       langEnglish,
		"dev":         langEnglish,
		"":            langEnglish,
	}
	for tag, want := range cases {
		if got := languageFromTag(tag); got != want {
			t.Errorf("languageFromTag(%q) = %v, want %v", tag, got, want)
		}
	}
}

func TestEnvLocalePrecedence(t *testing.T) {
	t.Setenv("LC_ALL", "")
	t.Setenv("LC_MESSAGES", "C")
	t.Setenv("LANG", "de_DE.UTF-8")
	if got := envLocale(); got != "de_DE.UTF-8" {
		t.Errorf("envLocale() = %q, want LANG when LC_ALL is empty and LC_MESSAGES is C", got)
	}
	t.Setenv("LC_ALL", "en_GB.UTF-8")
	if got := envLocale(); got != "en_GB.UTF-8" {
		t.Errorf("envLocale() = %q, want LC_ALL to win", got)
	}
}

func TestTrayTextComplete(t *testing.T) {
	for lang, s := range trayText {
		for name, v := range map[string]string{
			"show": s.show, "connect": s.connect, "disconnect": s.disconnect,
			"dashboard": s.dashboard, "quit": s.quit,
			"tooltipConnected": s.tooltipConnected, "tooltipDisconnected": s.tooltipDisconnected,
		} {
			if v == "" {
				t.Errorf("language %v: tray string %s is empty", lang, name)
			}
		}
	}
}
