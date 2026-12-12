package filetransfer

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
)

const maxFilenameRunes = 200

var windowsReservedNames = map[string]struct{}{
	"CON": {}, "PRN": {}, "AUX": {}, "NUL": {},
	"COM0": {}, "COM1": {}, "COM2": {}, "COM3": {}, "COM4": {},
	"COM5": {}, "COM6": {}, "COM7": {}, "COM8": {}, "COM9": {},
	"LPT0": {}, "LPT1": {}, "LPT2": {}, "LPT3": {}, "LPT4": {},
	"LPT5": {}, "LPT6": {}, "LPT7": {}, "LPT8": {}, "LPT9": {},
}

// SanitizeFilename extracts a safe single basename from raw, stripping control
// characters and Windows-illegal characters, and rejecting empty, ".", "..",
// and Windows reserved device names (CON, PRN, AUX, NUL, COM1-9, LPT1-9).
func SanitizeFilename(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("filename is empty")
	}

	// Normalize Windows backslashes before taking basename so traversal paths
	// like "..\\..\\evil.exe" collapse cleanly on every OS.
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	normalized = strings.TrimRight(normalized, "/")
	if normalized == "" {
		return "", errors.New("filename is invalid")
	}
	base := path.Base(normalized)
	if base == "." || base == ".." || base == "/" {
		return "", fmt.Errorf("filename %q is not allowed", raw)
	}

	var b strings.Builder
	b.Grow(len(base))
	for _, r := range base {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		switch r {
		case '<', '>', ':', '"', '/', '\\', '|', '?', '*':
			continue
		default:
			b.WriteRune(r)
		}
	}

	clean := strings.TrimSpace(b.String())
	// Windows silently strips trailing dots and spaces, which can smuggle
	// reserved names or spoof extensions; trim them before validation.
	clean = strings.TrimRight(clean, ". ")
	clean = strings.TrimSpace(clean)
	if clean == "" || clean == "." || clean == ".." {
		return "", fmt.Errorf("filename %q is not allowed after sanitization", raw)
	}

	// Reject Windows reserved device names regardless of extension (e.g. "CON.txt", "nul").
	stem := clean
	if dot := strings.IndexByte(stem, '.'); dot >= 0 {
		stem = stem[:dot]
	}
	if _, reserved := windowsReservedNames[strings.ToUpper(strings.TrimSpace(stem))]; reserved {
		return "", fmt.Errorf("filename %q uses a reserved Windows device name", raw)
	}

	runes := []rune(clean)
	if len(runes) > maxFilenameRunes {
		ext := filepath.Ext(clean)
		extRunes := []rune(ext)
		if len(extRunes) > 0 && len(extRunes) < maxFilenameRunes-1 {
			clean = string(runes[:maxFilenameRunes-len(extRunes)]) + ext
		} else {
			clean = string(runes[:maxFilenameRunes])
		}
		clean = strings.TrimRight(clean, ". ")
		if clean == "" {
			return "", fmt.Errorf("filename %q is invalid", raw)
		}
	}

	return clean, nil
}

// ResolveUniquePath chooses a non-colliding file path in dir for safeName,
// auto-deduplicating colliding files as "name (1).ext", "name (2).ext", etc.
func ResolveUniquePath(dir, safeName string) (finalPath string, savedName string, err error) {
	if _, err := SanitizeFilename(safeName); err != nil {
		return "", "", err
	}
	candidate := filepath.Join(dir, safeName)
	if _, statErr := os.Stat(candidate); errors.Is(statErr, os.ErrNotExist) {
		return candidate, safeName, nil
	} else if statErr != nil {
		return "", "", statErr
	}

	stem, ext := splitStemExt(safeName)
	for i := 1; i <= 10000; i++ {
		nextName := fmt.Sprintf("%s (%d)%s", stem, i, ext)
		nextPath := filepath.Join(dir, nextName)
		if _, statErr := os.Stat(nextPath); errors.Is(statErr, os.ErrNotExist) {
			return nextPath, nextName, nil
		} else if statErr != nil {
			return "", "", statErr
		}
	}
	return "", "", fmt.Errorf("could not allocate unique filename for %q", safeName)
}

func splitStemExt(name string) (stem, ext string) {
	ext = filepath.Ext(name)
	// Treat dotfiles like ".gitignore" as having no extension so they dedupe to ".gitignore (1)".
	if ext == name {
		return name, ""
	}
	return strings.TrimSuffix(name, ext), ext
}
