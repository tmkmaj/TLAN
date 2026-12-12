//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/updater"
)

func TestDefaultInstallDir(t *testing.T) {
	dir := defaultInstallDir()
	if !filepath.IsAbs(dir) || !strings.HasSuffix(dir, "TLAN") {
		t.Fatalf("unexpected default install dir: %q", dir)
	}
}

func TestFormatStartupCommand(t *testing.T) {
	cmd, err := formatStartupCommand(`D:\Apps\TLAN\TLAN.exe`)
	if err != nil {
		t.Fatalf("formatStartupCommand error: %v", err)
	}
	if cmd != `"D:\Apps\TLAN\TLAN.exe" --startup` {
		t.Fatalf("formatStartupCommand = %q", cmd)
	}
	if _, err := formatStartupCommand(`relative\TLAN.exe`); err == nil {
		t.Fatal("expected error for relative path")
	}
}

func TestBuildUninstallEntry(t *testing.T) {
	entry := buildUninstallEntry(`D:\Custom\TLAN`)
	if entry.DisplayVersion != core.CurrentVersion {
		t.Fatalf("DisplayVersion = %q, want %q", entry.DisplayVersion, core.CurrentVersion)
	}
	if entry.UninstallString != `"D:\Custom\TLAN\TLAN-Uninstall.exe" --uninstall` {
		t.Fatalf("UninstallString = %q", entry.UninstallString)
	}
}

func TestFormatFixedFileVersion(t *testing.T) {
	got := formatFixedFileVersion((1<<16)|1, (0<<16)|0)
	if got != "1.1.0" {
		t.Fatalf("formatFixedFileVersion = %q, want 1.1.0", got)
	}
}

func TestParseStartupExePath(t *testing.T) {
	if got := parseStartupExePath(`"C:\Program Files\TLAN\TLAN.exe" --startup`); got != `C:\Program Files\TLAN\TLAN.exe` {
		t.Fatalf("parseStartupExePath quoted = %q", got)
	}
	if got := parseStartupExePath(`D:\TLAN\TLAN.exe --startup`); got != `D:\TLAN\TLAN.exe` {
		t.Fatalf("parseStartupExePath unquoted = %q", got)
	}
	if got := parseStartupExePath(""); got != "" {
		t.Fatalf("parseStartupExePath empty = %q", got)
	}
}

func TestCompareReleaseVersions(t *testing.T) {
	if compareReleaseVersions("v1.0.0", "1.1.0") >= 0 {
		t.Fatal("expected v1.0.0 < 1.1.0")
	}
	if compareReleaseVersions("1.2.0", "v1.1.0") <= 0 {
		t.Fatal("expected 1.2.0 > v1.1.0")
	}
	if compareReleaseVersions("v1.1.0", "1.1.0") != 0 {
		t.Fatal("expected v1.1.0 == 1.1.0")
	}
	if compareReleaseVersions("1.4.1", "1.5.0-beta-1") >= 0 {
		t.Fatal("expected 1.4.1 < 1.5.0-beta-1")
	}
	if compareReleaseVersions("1.5.0-beta-1", "1.5.0-beta-2") >= 0 {
		t.Fatal("expected 1.5.0-beta-1 < 1.5.0-beta-2")
	}
	if compareReleaseVersions("1.5.0-beta-2", "1.5.0") >= 0 {
		t.Fatal("expected 1.5.0-beta-2 < 1.5.0")
	}
	if compareReleaseVersions("v1.5.0-beta-2", "1.5.0-beta-2") != 0 {
		t.Fatal("expected v1.5.0-beta-2 == 1.5.0-beta-2")
	}
}

func TestFormatExistingInstallPrompt(t *testing.T) {
	existing := existingInstall{Dir: `D:\TLAN`, Version: "1.0.0"}
	titleZH, bodyZH := formatExistingInstallPrompt(existing, "1.1.0", false)
	if !strings.Contains(titleZH, "已安装") || !strings.Contains(bodyZH, "v1.0.0") || !strings.Contains(bodyZH, "v1.1.0") || !strings.Contains(bodyZH, "保留当前电脑版本") {
		t.Fatalf("unexpected ZH prompt: title=%q body=%q", titleZH, bodyZH)
	}
	titleEN, bodyEN := formatExistingInstallPrompt(existingInstall{Dir: `D:\TLAN`, Version: "1.2.0"}, "1.1.0", true)
	if !strings.Contains(titleEN, "Existing") || !strings.Contains(bodyEN, "downgrade") || !strings.Contains(bodyEN, "keep v1.2.0") {
		t.Fatalf("unexpected EN downgrade prompt: title=%q body=%q", titleEN, bodyEN)
	}
	titleRU, bodyRU := formatExistingInstallPromptLang(existingInstall{Dir: `D:\TLAN`, Version: "1.0.0"}, "1.4.1", instLangRU)
	if !strings.Contains(titleRU, "Обнаружена") || !strings.Contains(bodyRU, "v1.0.0") || !strings.Contains(bodyRU, "v1.4.1") {
		t.Fatalf("unexpected RU prompt: title=%q body=%q", titleRU, bodyRU)
	}
}

func TestInstallerLanguageCycleAndRussianTranslations(t *testing.T) {
	setInstLang(instLangZH)
	if cycleInstLang() != instLangEN || cycleInstLang() != instLangRU || cycleInstLang() != instLangZH {
		t.Fatal("installer language cycle order is incorrect")
	}
	setInstLang(instLangRU)
	if got := instLangSwitchLabel(); got != "简体中文" {
		t.Fatalf("instLangSwitchLabel in RU = %q, want 简体中文", got)
	}
	if got := tr("正在复制客户端文件…", "Extracting client files…"); !strings.Contains(got, "Копирование") {
		t.Fatalf("RU fallback translation missing: got %q", got)
	}
	if got := tr3("立即安装", "Install Now", "Установить"); got != "Установить" {
		t.Fatalf("tr3 in RU = %q, want Установить", got)
	}
	setInstLang(instLangZH)
}

func TestDetectExistingInstallCandidateAndBuiltPEVersion(t *testing.T) {
	tmp := t.TempDir()
	exe := filepath.Join(tmp, "TLAN.exe")
	if err := os.WriteFile(exe, []byte("dummy"), 0o644); err != nil {
		t.Fatal(err)
	}
	found, ok := detectExistingInstall(tmp)
	if !ok || found.Dir != tmp {
		t.Fatalf("detectExistingInstall(%q) = (%+v, %v), want dir=%q, ok=true", tmp, found, ok, tmp)
	}

	builtExe := filepath.Join("..", "..", "dist", "windows", "TLAN.exe")
	if builtInfo, err := os.Stat(builtExe); err == nil {
		ver := readPEFileVersion(builtExe)
		if _, ok := parseSemverTriplet(ver); !ok {
			t.Fatalf("built TLAN.exe PE version = %q, want valid semver", ver)
		}
		if verInfo, vErr := os.Stat(filepath.Join("..", "..", "core", "version.go")); vErr == nil && !builtInfo.ModTime().Before(verInfo.ModTime()) {
			if ver != core.CurrentVersion {
				t.Fatalf("freshly built TLAN.exe PE version = %q, want %q", ver, core.CurrentVersion)
			}
		}
	}
}

func TestValidateInstallDirRejectsUnsafePaths(t *testing.T) {
	bad := []string{
		"",
		`relative\TLAN`,
		`\\attacker\share\TLAN`,
		`\\?\C:\Program Files\TLAN`,
		`//attacker/share/TLAN`,
		`//?/C:/Windows/Temp/TLAN`,
		`//./C:/Windows/Temp/TLAN`,
		`C:\`,
		`C:\TLAN.`,
		`C:\TLAN \sub`,
		`C:\TLAN.\sub`,
		`C:\TLAN\%APPDATA%`,
	}
	for _, p := range bad {
		if _, err := validateInstallDir(p); err == nil {
			t.Errorf("validateInstallDir(%q) = nil, want error", p)
		}
	}
	got, err := validateInstallDir(` C:\Program Files\TLAN `)
	if err != nil || got != `C:\Program Files\TLAN` {
		t.Fatalf("validateInstallDir valid = (%q, %v)", got, err)
	}
}

func TestNormalizePickedInstallDir(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"   ", ""},
		{`D:\`, `D:\TLAN`},
		{`D:`, `D:\TLAN`},
		{`D:\Apps`, `D:\Apps\TLAN`},
		{`D:\Apps\`, `D:\Apps\TLAN`},
		{`D:\Apps\TLAN`, `D:\Apps\TLAN`},
		{`D:\Apps\TLAN\`, `D:\Apps\TLAN`},
		{`D:\Apps\tlan`, `D:\Apps\tlan`},
		{`C:\Program Files`, `C:\Program Files\TLAN`},
		{`C:\Program Files\TLAN`, `C:\Program Files\TLAN`},
	}
	for _, tc := range cases {
		if got := normalizePickedInstallDir(tc.in); got != tc.want {
			t.Errorf("normalizePickedInstallDir(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestResolveBrowseInitialDir(t *testing.T) {
	parent := t.TempDir()
	existingTLAN := filepath.Join(parent, "TLAN")
	if err := os.MkdirAll(existingTLAN, 0o755); err != nil {
		t.Fatal(err)
	}

	// Even when "...\TLAN" already exists, Browse starts at its parent directory
	// so users are not trapped inside the TLAN folder.
	if got := resolveBrowseInitialDir(existingTLAN); !strings.EqualFold(got, parent) {
		t.Fatalf("resolveBrowseInitialDir(existing TLAN) = %q, want %q", got, parent)
	}

	// Non-existent nested TLAN path walks up to the nearest existing ancestor.
	missingNested := filepath.Join(parent, "DoesNotExist", "Sub", "TLAN")
	if got := resolveBrowseInitialDir(missingNested); !strings.EqualFold(got, parent) {
		t.Fatalf("resolveBrowseInitialDir(missing nested) = %q, want %q", got, parent)
	}

	// Existing custom non-TLAN directory opens directly at that directory.
	customDir := filepath.Join(parent, "CustomGames")
	if err := os.MkdirAll(customDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := resolveBrowseInitialDir(customDir); !strings.EqualFold(got, customDir) {
		t.Fatalf("resolveBrowseInitialDir(custom dir) = %q, want %q", got, customDir)
	}

	// Empty path falls back to an existing directory (e.g., C:\Program Files).
	if got := resolveBrowseInitialDir(""); got == "" {
		t.Fatal("resolveBrowseInitialDir(\"\") returned empty string")
	}
}

func TestModernFileOpenDialogCOMSetup(t *testing.T) {
	targetDir := t.TempDir()
	dlg, cleanup, err := newFileOpenDialog("Select TLAN Install Folder", targetDir)
	if err != nil {
		t.Fatalf("newFileOpenDialog failed: %v", err)
	}
	defer cleanup()

	opts, hr := dlg.getOptions()
	if hrFailed(hr) {
		t.Fatalf("GetOptions failed: 0x%08x", uint32(hr))
	}
	wantMask := uint32(fosPickFolders | fosForceFileSystem | fosPathMustExist)
	if opts&wantMask != wantMask {
		t.Fatalf("dialog options = 0x%08x, want mask 0x%08x set", opts, wantMask)
	}

	folderItem, hr := dlg.getFolder()
	if hrFailed(hr) || folderItem == nil {
		t.Fatalf("GetFolder failed: hr=0x%08x item=%v", uint32(hr), folderItem)
	}
	defer folderItem.release()

	gotPath, err := folderItem.displayName(sigdnFileSysPath)
	if err != nil {
		t.Fatalf("IShellItem.GetDisplayName failed: %v", err)
	}
	wantPath := targetDir
	if resolved, err := filepath.EvalSymlinks(targetDir); err == nil {
		wantPath = resolved
	}
	actualPath := gotPath
	if resolved, err := filepath.EvalSymlinks(gotPath); err == nil {
		actualPath = resolved
	}
	if !strings.EqualFold(filepath.Clean(actualPath), filepath.Clean(wantPath)) {
		t.Fatalf("IFileOpenDialog initial folder = %q, want %q", actualPath, wantPath)
	}
}

func TestParseInstallerFlagsSilentUpdate(t *testing.T) {
	opts, err := parseInstallerFlags([]string{
		"--silent-update",
		"--install-dir", `D:\Apps\TLAN`,
		"--wait-pid", "12345",
		"--launch-after",
	})
	if err != nil {
		t.Fatalf("parseInstallerFlags failed: %v", err)
	}
	if !opts.SilentUpdate {
		t.Fatal("SilentUpdate = false, want true")
	}
	if opts.InstallDir != `D:\Apps\TLAN` {
		t.Fatalf("InstallDir = %q, want %q", opts.InstallDir, `D:\Apps\TLAN`)
	}
	if opts.WaitPID != 12345 {
		t.Fatalf("WaitPID = %d, want 12345", opts.WaitPID)
	}
	if !opts.LaunchAfter {
		t.Fatal("LaunchAfter = false, want true")
	}
	if opts.Uninstall || opts.UICheck || opts.UIPreview != "" {
		t.Fatalf("unexpected extra flags set: %+v", opts)
	}

	if _, err := parseInstallerFlags([]string{"--unknown-flag"}); err == nil {
		t.Fatal("expected error for unknown flag")
	}
}

func TestSilentUpdateHeadlessFlowSuccess(t *testing.T) {
	installDir := filepath.Join(t.TempDir(), "TLAN")
	if err := os.MkdirAll(installDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Pre-populate old v1.4.1 files, stale .old backup, and a user custom file
	// that silent update must preserve.
	if err := os.WriteFile(filepath.Join(installDir, "TLAN.exe"), []byte("old-1.4.1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(installDir, "TLAN.exe.old"), []byte("stale-old"), 0o755); err != nil {
		t.Fatal(err)
	}
	userCustomFile := filepath.Join(installDir, "user-note.txt")
	if err := os.WriteFile(userCustomFile, []byte("keep-me"), 0o644); err != nil {
		t.Fatal(err)
	}

	fakeSelf := filepath.Join(t.TempDir(), "TLAN-Setup-v1.5.0.exe")
	selfBytes := []byte("NEW-SETUP-1.5.0-BINARY")
	if err := os.WriteFile(fakeSelf, selfBytes, 0o755); err != nil {
		t.Fatal(err)
	}

	newPayload := fstest.MapFS{
		"TLAN.exe":   &fstest.MapFile{Data: []byte("NEW-TLAN-1.5.0-EXE")},
		"wintun.dll": &fstest.MapFile{Data: []byte("WINTUN-DLL-BYTES")},
		"frpc.exe":   &fstest.MapFile{Data: []byte("FRPC-EXE-BYTES")},
	}

	logPath := filepath.Join(t.TempDir(), "tlan-silent-update.log")
	var waitedPID int
	var waitedTimeout time.Duration
	stopCalled := false
	var regEntry uninstallEntry
	regCalled := false
	var launchedExe, launchedDir string

	deps := silentUpdateDeps{
		waitPID: func(pid int, timeout time.Duration) error {
			waitedPID = pid
			waitedTimeout = timeout
			return nil
		},
		stopRunning: func() {
			stopCalled = true
		},
		payload: func() fs.FS { return newPayload },
		selfExe: func() (string, error) { return fakeSelf, nil },
		writeRegistry: func(entry uninstallEntry) error {
			regCalled = true
			regEntry = entry
			return nil
		},
		launchExe: func(exePath, workDir string) error {
			launchedExe = exePath
			launchedDir = workDir
			return nil
		},
	}

	err := runSilentUpdateWithDeps(silentUpdateOptions{
		InstallDir:  installDir,
		WaitPID:     4242,
		LaunchAfter: true,
		LogPath:     logPath,
	}, deps)
	if err != nil {
		t.Fatalf("runSilentUpdateWithDeps failed: %v", err)
	}

	if waitedPID != 4242 || waitedTimeout != defaultSilentWaitTimeout {
		t.Fatalf("waitPID called with (%d, %v), want (4242, %v)", waitedPID, waitedTimeout, defaultSilentWaitTimeout)
	}
	if stopCalled {
		t.Fatal("stopRunning should not be called when waitPID succeeds cleanly")
	}

	gotExe, err := os.ReadFile(filepath.Join(installDir, "TLAN.exe"))
	if err != nil || !bytes.Equal(gotExe, []byte("NEW-TLAN-1.5.0-EXE")) {
		t.Fatalf("updated TLAN.exe = (%q, %v)", gotExe, err)
	}
	gotWintun, err := os.ReadFile(filepath.Join(installDir, "wintun.dll"))
	if err != nil || !bytes.Equal(gotWintun, []byte("WINTUN-DLL-BYTES")) {
		t.Fatalf("updated wintun.dll = (%q, %v)", gotWintun, err)
	}
	gotUninst, err := os.ReadFile(filepath.Join(installDir, "TLAN-Uninstall.exe"))
	if err != nil || !bytes.Equal(gotUninst, selfBytes) {
		t.Fatalf("updated TLAN-Uninstall.exe = (%q, %v)", gotUninst, err)
	}
	if _, err := os.Stat(filepath.Join(installDir, "TLAN.exe.old")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale TLAN.exe.old to be removed, stat err = %v", err)
	}
	if gotCustom, err := os.ReadFile(userCustomFile); err != nil || string(gotCustom) != "keep-me" {
		t.Fatalf("existing user file was not preserved: (%q, %v)", gotCustom, err)
	}

	if !regCalled {
		t.Fatal("expected writeRegistry to be called")
	}
	if regEntry.DisplayVersion != core.CurrentVersion {
		t.Fatalf("registry DisplayVersion = %q, want %q", regEntry.DisplayVersion, core.CurrentVersion)
	}
	if regEntry.InstallLocation != installDir {
		t.Fatalf("registry InstallLocation = %q, want %q", regEntry.InstallLocation, installDir)
	}

	wantExe := filepath.Join(installDir, "TLAN.exe")
	if launchedExe != wantExe || launchedDir != installDir {
		t.Fatalf("launchExe = (%q, %q), want (%q, %q)", launchedExe, launchedDir, wantExe, installDir)
	}
	if _, err := os.Stat(logPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("error log should not exist on success, stat err = %v", err)
	}
}

func TestSilentUpdateWaitTimeoutFallbackAndErrorLogging(t *testing.T) {
	installDir := filepath.Join(t.TempDir(), "TLAN")
	fakeSelf := filepath.Join(t.TempDir(), "TLAN-Setup.exe")
	if err := os.WriteFile(fakeSelf, []byte("SETUP"), 0o755); err != nil {
		t.Fatal(err)
	}

	stopCalled := false
	launchCalled := false
	deps := silentUpdateDeps{
		waitPID: func(int, time.Duration) error {
			return updater.ErrWaitTimeout
		},
		stopRunning: func() { stopCalled = true },
		payload: func() fs.FS {
			return fstest.MapFS{"TLAN.exe": &fstest.MapFile{Data: []byte("NEW-EXE")}}
		},
		selfExe:       func() (string, error) { return fakeSelf, nil },
		writeRegistry: func(uninstallEntry) error { return nil },
		launchExe:     func(string, string) error { launchCalled = true; return nil },
	}

	if err := runSilentUpdateWithDeps(silentUpdateOptions{
		InstallDir:  installDir,
		WaitPID:     9999,
		WaitTimeout: 50 * time.Millisecond,
		LaunchAfter: false,
	}, deps); err != nil {
		t.Fatalf("silent update with wait timeout fallback failed: %v", err)
	}
	if !stopCalled {
		t.Fatal("expected stopRunning fallback when waitPID times out")
	}
	if launchCalled {
		t.Fatal("launchExe should not be called when LaunchAfter is false")
	}

	// Verify failure writes diagnostic log to LogPath.
	logPath := filepath.Join(t.TempDir(), "tlan-silent-update.log")
	failDeps := silentUpdateDeps{
		stopRunning: func() {},
		payload:     func() fs.FS { return fstest.MapFS{} },
	}
	err := runSilentUpdateWithDeps(silentUpdateOptions{
		InstallDir: installDir,
		LogPath:    logPath,
	}, failDeps)
	if err == nil {
		t.Fatal("expected error for empty payload")
	}
	logBytes, readErr := os.ReadFile(logPath)
	if readErr != nil {
		t.Fatalf("expected silent-update error log at %s: %v", logPath, readErr)
	}
	if !strings.Contains(string(logBytes), "silent-update failed") || !strings.Contains(string(logBytes), "empty") {
		t.Fatalf("unexpected silent-update error log contents: %q", string(logBytes))
	}
}

func TestVersionMetadataMatchesCurrentVersion(t *testing.T) {
	wantQuad, err := core.NumericQuadVersion(core.CurrentVersion)
	if err != nil {
		t.Fatalf("NumericQuadVersion(%q): %v", core.CurrentVersion, err)
	}

	for _, relPath := range []string{
		"winres.json",
		filepath.Join("..", "client", "winres.json"),
	} {
		raw, err := os.ReadFile(relPath)
		if err != nil {
			t.Fatalf("read %s: %v", relPath, err)
		}
		var doc struct {
			RTVersion map[string]map[string]struct {
				Fixed struct {
					FileVersion    string `json:"file_version"`
					ProductVersion string `json:"product_version"`
				} `json:"fixed"`
				Info map[string]map[string]string `json:"info"`
			} `json:"RT_VERSION"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("parse %s: %v", relPath, err)
		}
		block := doc.RTVersion["#1"]["0000"]
		if block.Fixed.FileVersion != wantQuad || block.Fixed.ProductVersion != wantQuad {
			t.Fatalf("%s fixed versions = (%q, %q), want (%q, %q)", relPath, block.Fixed.FileVersion, block.Fixed.ProductVersion, wantQuad, wantQuad)
		}
		for lang, fields := range block.Info {
			if fields["FileVersion"] != wantQuad || fields["ProductVersion"] != core.CurrentVersion {
				t.Fatalf("%s[%s] = (FileVersion=%q, ProductVersion=%q), want (%q, %q)", relPath, lang, fields["FileVersion"], fields["ProductVersion"], wantQuad, core.CurrentVersion)
			}
		}
	}

	for _, relPath := range []string{
		"TLAN-Setup.exe.manifest",
		filepath.Join("..", "client", "TLAN.exe.manifest"),
	} {
		raw, err := os.ReadFile(relPath)
		if err != nil {
			t.Fatalf("read %s: %v", relPath, err)
		}
		wantAttr := `version="` + wantQuad + `"`
		if !strings.Contains(string(raw), wantAttr) {
			t.Fatalf("%s missing %s", relPath, wantAttr)
		}
	}

	ps1Path := filepath.Join("..", "..", "build-windows-client.ps1")
	ps1, err := os.ReadFile(ps1Path)
	if err != nil {
		t.Fatalf("read %s: %v", ps1Path, err)
	}
	wantDefault := `[string]$Version = '` + core.CurrentVersion + `'`
	if !strings.Contains(string(ps1), wantDefault) {
		t.Fatalf("%s missing default %s", ps1Path, wantDefault)
	}
}
