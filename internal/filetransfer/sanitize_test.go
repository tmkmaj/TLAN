package filetransfer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSanitizeFilename(t *testing.T) {
	validCases := []struct {
		in   string
		want string
	}{
		{"report.pdf", "report.pdf"},
		{"../../etc/passwd", "passwd"},
		{`..\..\Windows\System32\evil.exe`, "evil.exe"},
		{"测试文档.docx", "测试文档.docx"},
		{"документ.txt", "документ.txt"},
		{"bad<name>:with*chars?.txt", "badnamewithchars.txt"},
		{"ctrl\x00\x07\x1fname.bin", "ctrlname.bin"},
		{"trailing.dots...   ", "trailing.dots"},
	}
	for _, tc := range validCases {
		got, err := SanitizeFilename(tc.in)
		if err != nil {
			t.Fatalf("SanitizeFilename(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("SanitizeFilename(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	rejected := []string{
		"",
		"   ",
		".",
		"..",
		"...",
		"/",
		`\`,
		"<>:\"|?*",
		"CON",
		"con.txt",
		"PRN",
		"AUX.log",
		"NUL",
		"COM1",
		"com9.bin",
		"LPT1",
		"lpt9.dat",
	}
	for _, raw := range rejected {
		if got, err := SanitizeFilename(raw); err == nil {
			t.Fatalf("SanitizeFilename(%q) = %q, expected error", raw, got)
		}
	}
}

func TestResolveUniquePathAutoDedupe(t *testing.T) {
	dir := t.TempDir()

	p0, name0, err := ResolveUniquePath(dir, "archive.zip")
	if err != nil || name0 != "archive.zip" {
		t.Fatalf("first resolve = (%q, %q, %v)", p0, name0, err)
	}
	if err := os.WriteFile(p0, []byte("v0"), 0o644); err != nil {
		t.Fatal(err)
	}

	p1, name1, err := ResolveUniquePath(dir, "archive.zip")
	if err != nil || name1 != "archive (1).zip" {
		t.Fatalf("second resolve = (%q, %q, %v)", p1, name1, err)
	}
	if err := os.WriteFile(p1, []byte("v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	p2, name2, err := ResolveUniquePath(dir, "archive.zip")
	if err != nil || name2 != "archive (2).zip" || filepath.Base(p2) != "archive (2).zip" {
		t.Fatalf("third resolve = (%q, %q, %v)", p2, name2, err)
	}

	// Dotfiles keep their full name as stem.
	dot0 := filepath.Join(dir, ".env")
	if err := os.WriteFile(dot0, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, dotName, err := ResolveUniquePath(dir, ".env")
	if err != nil || dotName != ".env (1)" {
		t.Fatalf("dotfile resolve = (%q, %v)", dotName, err)
	}
}
