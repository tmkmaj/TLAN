//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientidentity"
	"github.com/private-radminlan/lanmesh/internal/coreupdate"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type existingInstall struct {
	Dir     string
	Version string
}

var (
	versionDLL                 = windows.NewLazySystemDLL("version.dll")
	procGetFileVersionInfoSize = versionDLL.NewProc("GetFileVersionInfoSizeW")
	procGetFileVersionInfo     = versionDLL.NewProc("GetFileVersionInfoW")
	procVerQueryValue          = versionDLL.NewProc("VerQueryValueW")
)

func formatFixedFileVersion(ms, ls uint32) string {
	return fmt.Sprintf("%d.%d.%d", ms>>16, ms&0xffff, ls>>16)
}

func readPEFileVersion(exePath string) string {
	if strings.TrimSpace(exePath) == "" {
		return ""
	}
	if procGetFileVersionInfoSize.Find() != nil || procGetFileVersionInfo.Find() != nil || procVerQueryValue.Find() != nil {
		return ""
	}
	pathPtr := windows.StringToUTF16Ptr(exePath)
	var handle uint32
	sz, _, _ := procGetFileVersionInfoSize.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&handle)))
	if sz == 0 || sz > 1<<20 {
		return ""
	}
	buf := make([]byte, sz)
	ok, _, _ := procGetFileVersionInfo.Call(uintptr(unsafe.Pointer(pathPtr)), 0, sz, uintptr(unsafe.Pointer(&buf[0])))
	if ok == 0 {
		return ""
	}
	if prodVer := queryPEProductVersion(buf); prodVer != "" {
		runtime.KeepAlive(buf)
		return prodVer
	}
	subPtr := windows.StringToUTF16Ptr(`\`)
	var infoPtr unsafe.Pointer
	var infoLen uint32
	qOk, _, _ := procVerQueryValue.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(subPtr)), uintptr(unsafe.Pointer(&infoPtr)), uintptr(unsafe.Pointer(&infoLen)))
	if qOk == 0 || infoPtr == nil || infoLen < 16 {
		runtime.KeepAlive(buf)
		return ""
	}
	fields := *(*[4]uint32)(infoPtr)
	runtime.KeepAlive(buf)
	if fields[0] != 0xFEEF04BD {
		return ""
	}
	return formatFixedFileVersion(fields[2], fields[3])
}

func queryPEProductVersion(buf []byte) string {
	candidates := make([]string, 0, 4)
	transPtr := windows.StringToUTF16Ptr(`\VarFileInfo\Translation`)
	var rawPtr unsafe.Pointer
	var rawLen uint32
	if qOk, _, _ := procVerQueryValue.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(transPtr)), uintptr(unsafe.Pointer(&rawPtr)), uintptr(unsafe.Pointer(&rawLen))); qOk != 0 && rawPtr != nil && rawLen >= 4 {
		pairs := unsafe.Slice((*uint16)(rawPtr), int(rawLen/2))
		for i := 0; i+1 < len(pairs); i += 2 {
			candidates = append(candidates, fmt.Sprintf(`\StringFileInfo\%04x%04x\ProductVersion`, pairs[i], pairs[i+1]))
		}
	}
	candidates = append(candidates,
		`\StringFileInfo\040904b0\ProductVersion`,
		`\StringFileInfo\080404b0\ProductVersion`,
		`\StringFileInfo\041904b0\ProductVersion`,
	)
	for _, key := range candidates {
		keyPtr := windows.StringToUTF16Ptr(key)
		var valPtr unsafe.Pointer
		var valLen uint32
		if qOk, _, _ := procVerQueryValue.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(keyPtr)), uintptr(unsafe.Pointer(&valPtr)), uintptr(unsafe.Pointer(&valLen))); qOk != 0 && valPtr != nil && valLen > 0 {
			ver := strings.TrimSpace(windows.UTF16PtrToString((*uint16)(valPtr)))
			if _, ok := parseSemverTriplet(ver); ok {
				return ver
			}
		}
	}
	return ""
}

func parseStartupExePath(cmd string) string {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, `"`) {
		rest := trimmed[1:]
		if idx := strings.IndexByte(rest, '"'); idx > 0 {
			return filepath.Clean(rest[:idx])
		}
		return ""
	}
	parts := strings.Fields(trimmed)
	if len(parts) == 0 {
		return ""
	}
	return filepath.Clean(parts[0])
}

func parseSemverTriplet(raw string) ([3]int, bool) {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.TrimPrefix(trimmed, "v")
	trimmed = strings.TrimPrefix(trimmed, "V")
	if idx := strings.IndexAny(trimmed, "-+"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

func compareReleaseVersions(a, b string) int {
	na := strings.TrimSpace(a)
	if strings.HasPrefix(na, "V") {
		na = "v" + na[1:]
	}
	nb := strings.TrimSpace(b)
	if strings.HasPrefix(nb, "V") {
		nb = "v" + nb[1:]
	}
	if cmp, err := coreupdate.CompareVersions(na, nb); err == nil {
		return cmp
	}
	va, okA := parseSemverTriplet(a)
	vb, okB := parseSemverTriplet(b)
	if !okA || !okB {
		return 0
	}
	for i := 0; i < 3; i++ {
		if va[i] < vb[i] {
			return -1
		}
		if va[i] > vb[i] {
			return 1
		}
	}
	return 0
}

func validateInstallDir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("invalid installation directory")
	}
	if strings.ContainsAny(trimmed, "\"%\x00\r\n") {
		return "", errors.New("installation directory contains unsupported characters")
	}
	cleaned := filepath.Clean(trimmed)
	if strings.HasPrefix(cleaned, `\\`) {
		return "", errors.New("UNC and device paths are not allowed for installation directory")
	}
	if !filepath.IsAbs(cleaned) {
		return "", errors.New("installation directory must be an absolute path")
	}
	vol := filepath.VolumeName(cleaned)
	if len(vol) != 2 || vol[1] != ':' || cleaned == vol || cleaned == vol+`\` {
		return "", errors.New("cannot install directly to a drive root or non-drive volume")
	}
	rest := strings.TrimPrefix(cleaned, vol)
	for _, part := range strings.Split(rest, `\`) {
		if part == "" {
			continue
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return "", errors.New("installation directory components must not end with a dot or space")
		}
	}
	if err := rejectReparseComponents(cleaned); err != nil {
		return "", err
	}
	return cleaned, nil
}

func rejectReparseComponents(path string) error {
	for current := path; ; current = filepath.Dir(current) {
		if ptr, err := windows.UTF16PtrFromString(current); err == nil {
			if attrs, err := windows.GetFileAttributes(ptr); err == nil && attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return errors.New("installation directory must not traverse a reparse point")
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			return nil
		}
	}
}

func detectExistingInstall(extraDirs ...string) (existingInstall, bool) {
	if len(extraDirs) == 0 {
		if key, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallRegKeyPath, registry.QUERY_VALUE); err == nil {
			loc, _, locErr := key.GetStringValue("InstallLocation")
			dispVer, _, _ := key.GetStringValue("DisplayVersion")
			_ = key.Close()
			if locErr == nil {
				if dir, validErr := validateInstallDir(loc); validErr == nil {
					exe := filepath.Join(dir, "TLAN.exe")
					if st, statErr := os.Stat(exe); statErr == nil && !st.IsDir() {
						ver := strings.TrimSpace(dispVer)
						if ver == "" {
							ver = readPEFileVersion(exe)
						}
						return existingInstall{Dir: dir, Version: ver}, true
					}
				}
			}
		}
	}

	candidates := append([]string{}, extraDirs...)
	candidates = append(candidates, defaultInstallDir())
	seen := make(map[string]struct{}, len(candidates))
	for _, rawDir := range candidates {
		dir, validErr := validateInstallDir(rawDir)
		if validErr != nil {
			continue
		}
		key := strings.ToLower(dir)
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		exe := filepath.Join(dir, "TLAN.exe")
		if st, statErr := os.Stat(exe); statErr == nil && !st.IsDir() {
			return existingInstall{Dir: dir, Version: readPEFileVersion(exe)}, true
		}
	}
	return existingInstall{}, false
}

func detectExistingStartupSetting() bool {
	if settings, err := clientidentity.LoadSettings(); err == nil {
		return settings.LaunchAtLogin
	}
	if key, err := registry.OpenKey(registry.CURRENT_USER, startupRunKeyPath, registry.QUERY_VALUE); err == nil {
		cmdVal, _, valErr := key.GetStringValue(startupValueName)
		_ = key.Close()
		return valErr == nil && strings.TrimSpace(cmdVal) != ""
	}
	return false
}

func formatVersionLabel(v string, en bool) string {
	if en {
		return formatVersionLabelLang(v, instLangEN)
	}
	return formatVersionLabelLang(v, instLangZH)
}

func formatVersionLabelLang(v, lang string) string {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		switch lang {
		case instLangEN:
			return "Unknown"
		case instLangRU:
			return "Неизвестная версия"
		default:
			return "未知版本"
		}
	}
	if !strings.HasPrefix(strings.ToLower(trimmed), "v") {
		return "v" + trimmed
	}
	return trimmed
}

func formatExistingInstallPrompt(existing existingInstall, installerVersion string, en bool) (string, string) {
	if en {
		return formatExistingInstallPromptLang(existing, installerVersion, instLangEN)
	}
	return formatExistingInstallPromptLang(existing, installerVersion, instLangZH)
}

func formatExistingInstallPromptLang(existing existingInstall, installerVersion, lang string) (string, string) {
	curLabel := formatVersionLabelLang(existing.Version, lang)
	newLabel := formatVersionLabelLang(installerVersion, lang)
	cmp := compareReleaseVersions(existing.Version, installerVersion)
	var noteZH, noteEN, noteRU string
	switch {
	case strings.TrimSpace(existing.Version) == "":
		noteZH = "检测到电脑已存在 TLAN 安装目录。"
		noteEN = "An existing TLAN installation was detected on this PC."
		noteRU = "На этом компьютере обнаружена существующая установка TLAN."
	case cmp < 0:
		noteZH = "当前安装包为更新版本，可升级替换现有版本。"
		noteEN = "This installer contains a newer version that can upgrade your existing installation."
		noteRU = "Этот установщик содержит более новую версию и обновит текущую установку."
	case cmp > 0:
		noteZH = "注意：电脑当前安装的版本高于此安装包（选择继续将降级替换）。"
		noteEN = "Note: The currently installed version is newer than this installer (continuing will downgrade it)."
		noteRU = "Внимание: установленная версия новее этого установщика (продолжение выполнит понижение версии)."
	default:
		noteZH = "当前已安装相同版本，可覆盖修复安装或保留现有版本。"
		noteEN = "The same version is already installed. You can reinstall over it or keep your current installation."
		noteRU = "Эта версия уже установлена. Можно выполнить переустановку для восстановления или сохранить текущую."
	}

	switch lang {
	case instLangEN:
		title := "Existing TLAN Installation Detected"
		body := fmt.Sprintf(
			"Installed version: %s\r\nInstall path: %s\r\nInstaller version: %s\r\n\r\n%s\r\n\r\nClick [Yes] to install %s (replace existing version).\r\nClick [No] to keep %s and cancel setup.",
			curLabel, existing.Dir, newLabel, noteEN, newLabel, curLabel,
		)
		return title, body
	case instLangRU:
		title := "Обнаружена установленная версия TLAN"
		body := fmt.Sprintf(
			"Установленная версия: %s\r\nПапка установки: %s\r\nВерсия установщика: %s\r\n\r\n%s\r\n\r\nНажмите [Да], чтобы установить %s (заменить текущую версию).\r\nНажмите [Нет], чтобы сохранить %s и отменить установку.",
			curLabel, existing.Dir, newLabel, noteRU, newLabel, curLabel,
		)
		return title, body
	default:
		title := "检测到本机已安装 TLAN"
		body := fmt.Sprintf(
			"当前电脑已安装版本：%s\r\n安装路径：%s\r\n本安装包版本：%s\r\n\r\n%s\r\n\r\n点击【是】安装本安装包版本（%s，替换现有版本）；\r\n点击【否】保留当前电脑版本（%s）并取消安装。",
			curLabel, existing.Dir, newLabel, noteZH, newLabel, curLabel,
		)
		return title, body
	}
}

const (
	uninstallRegKeyPath = `Software\Microsoft\Windows\CurrentVersion\Uninstall\TLAN`
	startupRunKeyPath   = `Software\Microsoft\Windows\CurrentVersion\Run`
	startupValueName    = "TLAN"
)

type installOptions struct {
	InstallDir      string
	StartMenu       bool
	DesktopShortcut bool
	LaunchAtLogin   bool
	LaunchAfter     bool
}

type uninstallEntry struct {
	DisplayName     string
	DisplayVersion  string
	Publisher       string
	InstallLocation string
	DisplayIcon     string
	UninstallString string
}

func defaultInstallDir() string {
	if path, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, windows.KF_FLAG_DEFAULT); err == nil {
		if pf := strings.TrimSpace(path); pf != "" {
			return filepath.Join(pf, "TLAN")
		}
	}
	return `C:\Program Files\TLAN`
}

func formatStartupCommand(exePath string) (string, error) {
	cleaned := filepath.Clean(strings.TrimSpace(exePath))
	if cleaned == "" || !filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("install path must be absolute")
	}
	if strings.ContainsAny(cleaned, "\"\x00\r\n") {
		return "", fmt.Errorf("install path contains unsupported characters")
	}
	return `"` + cleaned + `" --startup`, nil
}

func buildUninstallEntry(installDir string) uninstallEntry {
	dir := filepath.Clean(strings.TrimSpace(installDir))
	return uninstallEntry{
		DisplayName:     "TLAN",
		DisplayVersion:  core.CurrentVersion,
		Publisher:       "TLAN",
		InstallLocation: dir,
		DisplayIcon:     filepath.Join(dir, "TLAN.exe"),
		UninstallString: `"` + filepath.Join(dir, "TLAN-Uninstall.exe") + `" --uninstall`,
	}
}

func startMenuDirPath() string {
	base := strings.TrimSpace(os.Getenv("ProgramData"))
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "Microsoft", "Windows", "Start Menu", "Programs", "TLAN")
}

func desktopShortcutPath() string {
	if pub := strings.TrimSpace(os.Getenv("PUBLIC")); pub != "" {
		return filepath.Join(pub, "Desktop", "TLAN.lnk")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Desktop", "TLAN.lnk")
}

func stopRunningTLAN() {
	cmd := exec.Command("taskkill", "/F", "/IM", "TLAN.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	_ = cmd.Run()
}

func psSingleQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

func createShortcut(lnkPath, targetPath, workingDir, iconLocation, description string) error {
	if err := os.MkdirAll(filepath.Dir(lnkPath), 0o755); err != nil {
		return err
	}
	script := fmt.Sprintf(
		`$s = (New-Object -ComObject WScript.Shell).CreateShortcut(%s); $s.TargetPath = %s; $s.WorkingDirectory = %s; $s.IconLocation = %s; $s.Description = %s; $s.Save()`,
		psSingleQuote(lnkPath),
		psSingleQuote(targetPath),
		psSingleQuote(workingDir),
		psSingleQuote(iconLocation),
		psSingleQuote(description),
	)
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("create shortcut %s: %w (%s)", lnkPath, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func writeUninstallRegistry(entry uninstallEntry) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, uninstallRegKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	for name, val := range map[string]string{
		"DisplayName":     entry.DisplayName,
		"DisplayVersion":  entry.DisplayVersion,
		"Publisher":       entry.Publisher,
		"InstallLocation": entry.InstallLocation,
		"DisplayIcon":     entry.DisplayIcon,
		"UninstallString": entry.UninstallString,
	} {
		if err := key.SetStringValue(name, val); err != nil {
			return err
		}
	}
	if err := key.SetDWordValue("NoModify", 1); err != nil {
		return err
	}
	return key.SetDWordValue("NoRepair", 1)
}

func applyStartupSetting(exePath string, enabled bool) error {
	if !enabled {
		key, err := registry.OpenKey(registry.CURRENT_USER, startupRunKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
		if err == nil {
			_ = key.DeleteValue(startupValueName)
			_ = key.Close()
		}
	} else {
		cmdStr, err := formatStartupCommand(exePath)
		if err != nil {
			return err
		}
		key, _, err := registry.CreateKey(registry.CURRENT_USER, startupRunKeyPath, registry.QUERY_VALUE|registry.SET_VALUE)
		if err != nil {
			return err
		}
		if err := key.SetStringValue(startupValueName, cmdStr); err != nil {
			_ = key.Close()
			return err
		}
		_ = key.Close()
	}

	if settings, err := clientidentity.LoadSettings(); err == nil {
		settings.LaunchAtLogin = enabled
		_ = clientidentity.SaveSettings(settings)
	}
	return nil
}

func installTLAN(opts installOptions, logFn func(string)) error {
	return installTLANWithProgress(opts, func(_ int, _ int, msg string) {
		if logFn != nil {
			logFn(msg)
		}
	})
}

func installTLANWithProgress(opts installOptions, progressFn func(pct int, step int, msg string)) error {
	dir, err := validateInstallDir(opts.InstallDir)
	if err != nil {
		return err
	}
	report := func(pct, step int, msg string) {
		if progressFn != nil {
			progressFn(pct, step, msg)
		}
	}

	report(12, 0, tr("正在停止运行中的 TLAN…", "Stopping running TLAN instances…"))
	stopRunningTLAN()

	report(28, 1, tr("正在复制客户端文件…", "Extracting client files…"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create install directory: %w", err)
	}
	rootFS := payloadFS()
	entries, err := fs.ReadDir(rootFS, ".")
	if err != nil || len(entries) == 0 {
		return fmt.Errorf("installer payload is missing: %w", err)
	}
	totalFiles := 0
	for _, entry := range entries {
		if !entry.IsDir() {
			totalFiles++
		}
	}
	copied := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		src, err := rootFS.Open(entry.Name())
		if err != nil {
			return err
		}
		dstPath := filepath.Join(dir, entry.Name())
		dst, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			_ = src.Close()
			return fmt.Errorf("write %s: %w", dstPath, err)
		}
		_, copyErr := io.Copy(dst, src)
		_ = dst.Close()
		_ = src.Close()
		if copyErr != nil {
			return fmt.Errorf("copy %s: %w", entry.Name(), copyErr)
		}
		copied++
		if totalFiles > 0 {
			pct := 28 + int(float64(copied)/float64(totalFiles)*34.0)
			report(pct, 1, tr("正在复制客户端文件…", "Extracting client files…")+" ("+entry.Name()+")")
		}
	}

	exePath := filepath.Join(dir, "TLAN.exe")
	uninstallPath := filepath.Join(dir, "TLAN-Uninstall.exe")
	selfPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate installer binary: %w", err)
	}
	data, readErr := os.ReadFile(selfPath)
	if readErr != nil {
		return fmt.Errorf("read installer binary: %w", readErr)
	}
	if err := os.WriteFile(uninstallPath, data, 0o755); err != nil {
		return fmt.Errorf("write uninstaller %s: %w", uninstallPath, err)
	}

	if opts.StartMenu {
		report(72, 2, tr("正在添加到开始菜单与应用列表…", "Registering Start Menu & Apps list…"))
		lnk := filepath.Join(startMenuDirPath(), "TLAN.lnk")
		if err := createShortcut(lnk, exePath, dir, exePath+",0", "TLAN Virtual LAN "+core.CurrentVersionTag); err != nil {
			return err
		}
	}
	if opts.DesktopShortcut {
		report(80, 2, tr("正在创建桌面快捷方式…", "Creating Desktop shortcut…"))
		_ = createShortcut(desktopShortcutPath(), exePath, dir, exePath+",0", "TLAN Virtual LAN "+core.CurrentVersionTag)
	}

	report(88, 3, tr("正在注册系统应用信息…", "Registering Windows Apps & Features entry…"))
	if err := writeUninstallRegistry(buildUninstallEntry(dir)); err != nil {
		return fmt.Errorf("register uninstaller: %w", err)
	}

	report(94, 3, tr("正在配置开机自启动选项…", "Configuring launch-at-login preference…"))
	if err := applyStartupSetting(exePath, opts.LaunchAtLogin); err != nil {
		return fmt.Errorf("configure launch at login: %w", err)
	}

	if opts.LaunchAfter {
		report(98, 4, tr("正在启动 TLAN…", "Launching TLAN…"))
		cmd := exec.Command(exePath)
		cmd.Dir = dir
		_ = cmd.Start()
	}
	report(100, 4, tr3("安装已完成！", "Installation complete!", "Установка завершена!"))
	return nil
}

func removeIgnoreNotExist(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func uninstallTLAN(installDir string, removeUserData bool) error {
	dir, err := validateInstallDir(installDir)
	if err != nil {
		return err
	}
	if _, err := os.Stat(filepath.Join(dir, "TLAN.exe")); errors.Is(err, os.ErrNotExist) {
		if _, err2 := os.Stat(filepath.Join(dir, "TLAN-Uninstall.exe")); errors.Is(err2, os.ErrNotExist) {
			return fmt.Errorf("installation directory does not contain TLAN: %s", dir)
		}
	}

	stopRunningTLAN()
	var errs []error
	if err := os.RemoveAll(startMenuDirPath()); err != nil {
		errs = append(errs, err)
	}
	if err := removeIgnoreNotExist(desktopShortcutPath()); err != nil {
		errs = append(errs, err)
	}
	if err := registry.DeleteKey(registry.LOCAL_MACHINE, uninstallRegKeyPath); err != nil && !errors.Is(err, registry.ErrNotExist) {
		errs = append(errs, err)
	}
	if key, err := registry.OpenKey(registry.CURRENT_USER, startupRunKeyPath, registry.SET_VALUE); err == nil {
		if delErr := key.DeleteValue(startupValueName); delErr != nil && !errors.Is(delErr, registry.ErrNotExist) {
			errs = append(errs, delErr)
		}
		_ = key.Close()
	}

	for _, name := range []string{"TLAN.exe", "wintun.dll", "frpc.exe", "tlan-icon.png", "WINTUN-LICENSE.txt", "FRP-LICENSE.txt"} {
		if err := removeIgnoreNotExist(filepath.Join(dir, name)); err != nil {
			errs = append(errs, err)
		}
	}
	if removeUserData {
		if configDir, err := os.UserConfigDir(); err == nil && strings.TrimSpace(configDir) != "" {
			for _, appDir := range []string{"TLAN", "LANMesh"} {
				if remErr := os.RemoveAll(filepath.Join(configDir, appDir)); remErr != nil {
					errs = append(errs, remErr)
				}
			}
		}
	}
	self, _ := os.Executable()
	if strings.TrimSpace(self) != "" && !strings.ContainsAny(self, "\"%\x00\r\n") {
		cmdLine := fmt.Sprintf(`ping 127.0.0.1 -n 3 > nul & del /F /Q "%s" & rmdir "%s"`, self, dir)
		cmd := exec.Command("cmd", "/C", cmdLine)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		if err := cmd.Start(); err != nil {
			errs = append(errs, err)
		}
	} else {
		if err := removeIgnoreNotExist(filepath.Join(dir, "TLAN-Uninstall.exe")); err != nil {
			errs = append(errs, err)
		}
		_ = os.Remove(dir)
	}
	return errors.Join(errs...)
}
