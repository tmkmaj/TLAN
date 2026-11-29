//go:build windows

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

var printfVerbRe = regexp.MustCompile(`%([#0\- +]*(\d+|\*)?(\.(\d+|\*))?[vTtbcdoOqxXUeEfFgGspw%])`)

func extractFormatVerbs(s string) []string {
	matches := printfVerbRe.FindAllString(s, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if m == "%%" {
			continue
		}
		out = append(out, m)
	}
	return out
}

func TestRussianTranslationsCompleteAndFormatSafe(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read cmd/client dir: %v", err)
	}
	fset := token.NewFileSet()
	missing := make([]string, 0)
	verbMismatches := make([]string, 0)

	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(".", name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			ident, ok := call.Fun.(*ast.Ident)
			if !ok || (ident.Name != "tr" && ident.Name != "trf") || len(call.Args) < 2 {
				return true
			}
			lit0, ok0 := call.Args[0].(*ast.BasicLit)
			lit1, ok1 := call.Args[1].(*ast.BasicLit)
			if !ok0 || !ok1 || lit0.Kind != token.STRING || lit1.Kind != token.STRING {
				return true
			}
			zh, err0 := strconv.Unquote(lit0.Value)
			en, err1 := strconv.Unquote(lit1.Value)
			if err0 != nil || err1 != nil {
				return true
			}
			ru, okEN := ruByEN[en]
			if !okEN {
				ru, okEN = ruByZH[zh]
			}
			if !okEN || strings.TrimSpace(ru) == "" {
				missing = append(missing, name+": "+en+" ("+zh+")")
				return true
			}
			if ident.Name == "trf" {
				enVerbs := extractFormatVerbs(en)
				ruVerbs := extractFormatVerbs(ru)
				if strings.Join(enVerbs, ",") != strings.Join(ruVerbs, ",") {
					verbMismatches = append(verbMismatches, name+": en="+en+" ("+strings.Join(enVerbs, ",")+") vs ru="+ru+" ("+strings.Join(ruVerbs, ",")+")")
				}
			}
			return true
		})
	}
	if len(missing) > 0 {
		t.Fatalf("missing Russian translations (%d):\n%s", len(missing), strings.Join(missing, "\n"))
	}
	if len(verbMismatches) > 0 {
		t.Fatalf("Russian trf format verb mismatches (%d):\n%s", len(verbMismatches), strings.Join(verbMismatches, "\n"))
	}
}

func TestLanguageResolutionAndCycle(t *testing.T) {
	if got := normalizeLanguage("ru-RU"); got != langRU {
		t.Fatalf("normalizeLanguage(ru-RU) = %q, want %q", got, langRU)
	}
	if got := normalizeLanguage("Русский"); got != langRU {
		t.Fatalf("normalizeLanguage(Русский) = %q, want %q", got, langRU)
	}
	if got := languageIndex(langRU); got != 3 {
		t.Fatalf("languageIndex(ru) = %d, want 3", got)
	}
	if got := languageFromIndex(3); got != langRU {
		t.Fatalf("languageFromIndex(3) = %q, want %q", got, langRU)
	}

	setActiveLanguage(langZH)
	if nextLanguageButtonLabel() != "English" {
		t.Fatalf("zh next label = %q, want English", nextLanguageButtonLabel())
	}
	setActiveLanguage(langEN)
	if nextLanguageButtonLabel() != "Русский" {
		t.Fatalf("en next label = %q, want Русский", nextLanguageButtonLabel())
	}
	setActiveLanguage(langRU)
	if nextLanguageButtonLabel() != "中文" {
		t.Fatalf("ru next label = %q, want 中文", nextLanguageButtonLabel())
	}
	if got := tr("虚拟局域网", "Virtual LAN"); got != "Вирт. LAN" {
		t.Fatalf("tr(Virtual LAN) in ru = %q, want Вирт. LAN", got)
	}
	setActiveLanguage(langZH)
}
