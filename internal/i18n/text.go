// Package i18n holds bilingual texts (French first, English) and the
// interface/report string catalogs.
package i18n

import (
	"embed"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// T is a text in French and English.
type T struct {
	FR string `json:"fr"`
	EN string `json:"en"`
}

// Get returns the text in lang, falling back to French.
func (t T) Get(lang string) string {
	if lang == "en" && t.EN != "" {
		return t.EN
	}
	return t.FR
}

// Empty reports whether the text is empty.
func (t T) Empty() bool { return t.FR == "" && t.EN == "" }

// F builds a T by formatting both languages with the same arguments.
func F(fr, en string, args ...any) T {
	return T{FR: fmt.Sprintf(fr, args...), EN: fmt.Sprintf(en, args...)}
}

// Languages supported.
var Languages = []string{"fr", "en"}

// Normalize returns "fr" or "en".
func Normalize(lang string) string {
	if strings.HasPrefix(strings.ToLower(lang), "en") {
		return "en"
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

//go:embed fr.json en.json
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
	s, ok := strs[Normalize(lang)][key]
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
