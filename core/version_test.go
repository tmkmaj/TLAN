package core

import (
	"strings"
	"testing"
)

func TestParseMajorMinor(t *testing.T) {
	cases := []struct {
		raw   string
		major int
		minor int
		ok    bool
	}{
		{raw: "1.1.0", major: 1, minor: 1, ok: true},
		{raw: "v1.1.3", major: 1, minor: 1, ok: true},
		{raw: "V2.0.1-beta.1", major: 2, minor: 0, ok: true},
		{raw: "1.5.0-beta-2", major: 1, minor: 5, ok: true},
		{raw: "v1.5.0-beta-2", major: 1, minor: 5, ok: true},
		{raw: "1.1", major: 1, minor: 1, ok: true},
		{raw: "", ok: false},
		{raw: "latest", ok: false},
		{raw: "1.x.0", ok: false},
	}
	for _, tc := range cases {
		maj, min, err := ParseMajorMinor(tc.raw)
		if tc.ok && (err != nil || maj != tc.major || min != tc.minor) {
			t.Fatalf("ParseMajorMinor(%q) = (%d, %d, %v), want (%d, %d, nil)", tc.raw, maj, min, err, tc.major, tc.minor)
		}
		if !tc.ok && err == nil {
			t.Fatalf("ParseMajorMinor(%q) expected error, got (%d, %d)", tc.raw, maj, min)
		}
	}
}

func TestMajorMinorCompatible(t *testing.T) {
	if err := MajorMinorCompatible("1.1.0", "v1.1.9"); err != nil {
		t.Fatalf("expected compatible versions, got: %v", err)
	}
	if err := MajorMinorCompatible("1.5.0-beta-2", "v1.5.0-beta-2"); err != nil {
		t.Fatalf("expected compatible beta versions, got: %v", err)
	}
	if err := MajorMinorCompatible("1.5.0-beta-2", "1.5.0"); err != nil {
		t.Fatalf("expected same major.minor beta compatibility, got: %v", err)
	}
	for _, pair := range [][2]string{
		{"1.1.0", "v1.0.0"},
		{"1.1.0", "v1.2.0"},
		{"1.1.0", "v2.1.0"},
		{"1.1.0", ""},
		{"1.5.0-beta-2", "v1.4.1"},
	} {
		err := MajorMinorCompatible(pair[0], pair[1])
		if err == nil || !strings.Contains(err.Error(), "version_mismatch") {
			t.Fatalf("MajorMinorCompatible(%q, %q) = %v, want version_mismatch", pair[0], pair[1], err)
		}
	}
}

func TestNumericQuadVersion(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"1.5.0", "1.5.0.0"},
		{"1.5.0-beta-2", "1.5.0.0"},
		{"v1.5.0-beta-2", "1.5.0.0"},
		{"2.3", "2.3.0.0"},
	}
	for _, tc := range cases {
		got, err := NumericQuadVersion(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("NumericQuadVersion(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}
}

func TestCompareSemVer(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"v1.0.0", "1.0.0", 0},
		{"1.0.0", "1.1.0", -1},
		{"1.1.0", "1.0.9", 1},
		{"1.5.0-beta-1", "1.5.0-beta-2", -1},
		{"1.5.0-beta-2", "1.5.0-beta-10", -1},
		{"1.5.0-beta-2", "1.5.0", -1},
		{"1.5.0", "1.5.0-beta-2", 1},
		{"1.5.0-alpha.1", "1.5.0-beta.1", -1},
		{"1.5", "1.5.0", 0},
	}
	for _, tc := range cases {
		got, err := CompareSemVer(tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Fatalf("CompareSemVer(%q, %q) = (%d, %v), want (%d, nil)", tc.a, tc.b, got, err, tc.want)
		}
	}
	if _, err := CompareSemVer("not-a-ver", "1.0.0"); err == nil {
		t.Fatal("expected invalid semver to return error")
	}
}
