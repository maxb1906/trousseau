// Package i18n holds the trilingual texts (French first, Dutch, English) and
// the interface/report string catalogs.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// T is a text in French, Dutch and English.
type T struct {
	FR string `json:"fr"`
	NL string `json:"nl,omitempty"`
	EN string `json:"en"`
}

// Get returns the text in lang; Dutch falls back to English, then French
// (suite contract v2), English falls back to French. German (optional
// language) has no inline texts: English, then French.
func (t T) Get(lang string) string {
	switch Normalize(lang) {
	case "nl", "de":
		if t.NL != "" {
			return t.NL
		}
		fallthrough
	case "en":
		if t.EN != "" {
			return t.EN
		}
	}
	return t.FR
}

// Empty reports whether the text is empty.
func (t T) Empty() bool { return t.FR == "" && t.NL == "" && t.EN == "" }

// F builds a T by formatting the three languages with the same arguments.
func F(fr, nl, en string, args ...any) T {
	return T{FR: fmt.Sprintf(fr, args...), NL: fmt.Sprintf(nl, args...), EN: fmt.Sprintf(en, args...)}
}

// Same is a text identical in every language (names, identifiers).
func Same(s string) T { return T{FR: s, NL: s, EN: s} }

// Languages supported (German: catalog only, inline texts in English).
var Languages = []string{"fr", "nl", "en", "de"}

// Normalize returns "fr", "nl", "en" or "de".
func Normalize(lang string) string {
	l := strings.ToLower(lang)
	switch {
	case strings.HasPrefix(l, "en"):
		return "en"
	case strings.HasPrefix(l, "nl"):
		return "nl"
	case strings.HasPrefix(l, "de"):
		return "de"
	}
	return "fr"
}

// Detect returns the preferred language from the environment
// (TROUSSEAU_LANG, then LANG), French by default.
func Detect() string {
	for _, v := range []string{os.Getenv("TROUSSEAU_LANG"), os.Getenv("LANG")} {
		if v != "" {
			return Normalize(v)
		}
	}
	return detectOS()
}

//go:embed fr.json nl.json en.json de.json
var catalogs embed.FS

var strs = map[string]map[string]string{}

func init() {
	for _, l := range Languages {
		b, err := catalogs.ReadFile(l + ".json")
		if err != nil {
			panic(err)
		}
		m := map[string]string{}
		if err := json.Unmarshal(b, &m); err != nil {
			panic(fmt.Sprintf("i18n %s: %v", l, err))
		}
		strs[l] = m
	}
}

// S returns the catalog string key in lang; "{name}" placeholders are
// replaced by pairs ("name", value…).
func S(lang, key string, pairs ...string) string {
	l := Normalize(lang)
	s, ok := strs[l][key]
	if !ok && l == "de" {
		s, ok = strs["en"][key]
	}
	if !ok {
		s, ok = strs["fr"][key]
	}
	if !ok {
		return key
	}
	for i := 0; i+1 < len(pairs); i += 2 {
		s = strings.ReplaceAll(s, "{"+pairs[i]+"}", pairs[i+1])
	}
	return s
}

// Catalog returns a copy of the whole catalog for lang (sent to the GUI).
func Catalog(lang string) map[string]string {
	src := strs[Normalize(lang)]
	out := make(map[string]string, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

// Keys returns the sorted keys of the catalog of lang.
func Keys(lang string) []string {
	var ks []string
	for k := range strs[lang] {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}
