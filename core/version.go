package core

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// CurrentVersion is the semantic release version shared by server and client.
	// Note: 1.5.0-beta-2 is a pre-release of the 1.5.0 series (NOT 1.5.1).
	// Versioning rules:
	//   - Major: breaking / major overhaul
	//   - Minor: any server-side change (client & server Major.Minor must match)
	//   - Patch: client-only updates under the same Major.Minor
	CurrentVersion    = "1.5.0-beta-2"
	CurrentVersionTag = "v" + CurrentVersion
)

// NumericQuadVersion extracts the 4-part Windows PE / manifest numeric version
// ("major.minor.patch.0") from a semantic version such as "1.5.0-beta-2".
func NumericQuadVersion(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "v")
	trimmed = strings.TrimPrefix(trimmed, "V")
	if trimmed == "" {
		return "", fmt.Errorf("empty version string")
	}
	if idx := strings.IndexAny(trimmed, "-+"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return "", fmt.Errorf("invalid version %q", raw)
	}
	var nums [3]int
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return "", fmt.Errorf("invalid numeric version component in %q", raw)
		}
		nums[i] = n
	}
	return fmt.Sprintf("%d.%d.%d.0", nums[0], nums[1], nums[2]), nil
}

// ParseMajorMinor extracts the Major and Minor components from a semantic
// version string such as "1.1.0", "v1.1.2", or "1.1.0-rc.1".
func ParseMajorMinor(raw string) (int, int, error) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "v")
	trimmed = strings.TrimPrefix(trimmed, "V")
	if trimmed == "" {
		return 0, 0, fmt.Errorf("empty version string")
	}
	if idx := strings.IndexAny(trimmed, "-+"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return 0, 0, fmt.Errorf("invalid version %q", raw)
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil || major < 0 {
		return 0, 0, fmt.Errorf("invalid major version in %q", raw)
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil || minor < 0 {
		return 0, 0, fmt.Errorf("invalid minor version in %q", raw)
	}
	if len(parts) == 3 {
		patch, err := strconv.Atoi(parts[2])
		if err != nil || patch < 0 {
			return 0, 0, fmt.Errorf("invalid patch version in %q", raw)
		}
	}
	return major, minor, nil
}

// MajorMinorCompatible verifies that serverVersion and clientVersion share the
// exact same Major and Minor numbers.
func MajorMinorCompatible(serverVersion, clientVersion string) error {
	sMajor, sMinor, err := ParseMajorMinor(serverVersion)
	if err != nil {
		return fmt.Errorf("version_mismatch: invalid server version %q: %w", serverVersion, err)
	}
	cMajor, cMinor, err := ParseMajorMinor(clientVersion)
	if err != nil {
		return fmt.Errorf("version_mismatch: invalid client version %q: %w", clientVersion, err)
	}
	if sMajor != cMajor || sMinor != cMinor {
		return fmt.Errorf("version_mismatch: client %s is incompatible with server %s (major.minor must match)", strings.TrimSpace(clientVersion), strings.TrimSpace(serverVersion))
	}
	return nil
}

type parsedSemVer struct {
	nums [3]int
	pre  []string
}

// CompareSemVer compares two semantic version strings (accepting optional
// leading "v"/"V", 2- or 3-part core numbers, optional "+build" metadata, and
// prerelease identifiers separated by "." or "-"). Returns -1 if a < b, 0 if
// equal, and +1 if a > b. Prereleases always sort before the matching release.
func CompareSemVer(a, b string) (int, error) {
	pa, err := parseSemVer(a)
	if err != nil {
		return 0, err
	}
	pb, err := parseSemVer(b)
	if err != nil {
		return 0, err
	}
	for i := range pa.nums {
		if pa.nums[i] < pb.nums[i] {
			return -1, nil
		}
		if pa.nums[i] > pb.nums[i] {
			return 1, nil
		}
	}
	if len(pa.pre) == 0 && len(pb.pre) == 0 {
		return 0, nil
	}
	if len(pa.pre) == 0 {
		return 1, nil
	}
	if len(pb.pre) == 0 {
		return -1, nil
	}
	for i := 0; i < len(pa.pre) && i < len(pb.pre); i++ {
		if cmp := compareSemVerPrereleasePart(pa.pre[i], pb.pre[i]); cmp != 0 {
			return cmp, nil
		}
	}
	if len(pa.pre) < len(pb.pre) {
		return -1, nil
	}
	if len(pa.pre) > len(pb.pre) {
		return 1, nil
	}
	return 0, nil
}

func parseSemVer(raw string) (parsedSemVer, error) {
	var out parsedSemVer
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "v")
	trimmed = strings.TrimPrefix(trimmed, "V")
	if trimmed == "" {
		return out, fmt.Errorf("empty version string")
	}
	if idx := strings.IndexByte(trimmed, '+'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	var preRaw string
	if idx := strings.IndexByte(trimmed, '-'); idx >= 0 {
		preRaw = trimmed[idx+1:]
		trimmed = trimmed[:idx]
		if preRaw == "" {
			return out, fmt.Errorf("empty prerelease in %q", raw)
		}
		out.pre = strings.FieldsFunc(preRaw, func(r rune) bool {
			return r == '.' || r == '-'
		})
		if len(out.pre) == 0 {
			return out, fmt.Errorf("invalid prerelease in %q", raw)
		}
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return out, fmt.Errorf("invalid version %q", raw)
	}
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return out, fmt.Errorf("invalid numeric version component in %q", raw)
		}
		out.nums[i] = n
	}
	return out, nil
}

func compareSemVerPrereleasePart(a, b string) int {
	an, aerr := strconv.Atoi(a)
	bn, berr := strconv.Atoi(b)
	switch {
	case aerr == nil && berr == nil:
		if an < bn {
			return -1
		}
		if an > bn {
			return 1
		}
		return 0
	case aerr == nil:
		return -1
	case berr == nil:
		return 1
	default:
		al, bl := strings.ToLower(a), strings.ToLower(b)
		if al < bl {
			return -1
		}
		if al > bl {
			return 1
		}
		return 0
	}
}
