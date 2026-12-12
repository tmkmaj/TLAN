//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/lxn/win"
	"golang.org/x/sys/windows"
)

var (
	ole32DLL                        = windows.NewLazySystemDLL("ole32.dll")
	procCoInitializeEx              = ole32DLL.NewProc("CoInitializeEx")
	procCoUninitialize              = ole32DLL.NewProc("CoUninitialize")
	procCoCreateInstance            = ole32DLL.NewProc("CoCreateInstance")
	procCoTaskMemFree               = ole32DLL.NewProc("CoTaskMemFree")
	shell32DLL                      = windows.NewLazySystemDLL("shell32.dll")
	procSHCreateItemFromParsingName = shell32DLL.NewProc("SHCreateItemFromParsingName")
	procSHBrowseForFolderW          = shell32DLL.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDListW        = shell32DLL.NewProc("SHGetPathFromIDListW")
)

const (
	coinitApartmentThreaded = 0x2
	coinitDisableOLE1DDE    = 0x4
	clsctxInprocServer      = 0x1

	hrOK          = 0x00000000
	hrFalse       = 0x00000001
	hrChangedMode = 0x80010106
	hrCancelled   = 0x800704C7 // HRESULT_FROM_WIN32(ERROR_CANCELLED)

	fosNoChangeDir     = 0x00000008
	fosPickFolders     = 0x00000020
	fosForceFileSystem = 0x00000040
	fosPathMustExist   = 0x00000800

	sigdnFileSysPath = 0x80058000

	bifReturnOnlyFSDirs = 0x00000001
	bifNewDialogStyle   = 0x00000040
	bffmInitialized     = 1
	bffmSetSelectionW   = 0x0400 + 103 // WM_USER + 103
)

var (
	clsidFileOpenDialog = windows.GUID{
		Data1: 0xDC1C5A9C,
		Data2: 0xE88A,
		Data3: 0x4DDE,
		Data4: [8]byte{0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7},
	}
	iidIFileOpenDialog = windows.GUID{
		Data1: 0xD57C7288,
		Data2: 0xD4AD,
		Data3: 0x4768,
		Data4: [8]byte{0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60},
	}
	iidIShellItem = windows.GUID{
		Data1: 0x43826D1E,
		Data2: 0xE718,
		Data3: 0x42EE,
		Data4: [8]byte{0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE},
	}
)

type iFileOpenDialogVtbl struct {
	QueryInterface      uintptr // 0
	AddRef              uintptr // 1
	Release             uintptr // 2
	Show                uintptr // 3
	SetFileTypes        uintptr // 4
	SetFileTypeIndex    uintptr // 5
	GetFileTypeIndex    uintptr // 6
	Advise              uintptr // 7
	Unadvise            uintptr // 8
	SetOptions          uintptr // 9
	GetOptions          uintptr // 10
	SetDefaultFolder    uintptr // 11
	SetFolder           uintptr // 12
	GetFolder           uintptr // 13
	GetCurrentSelection uintptr // 14
	SetFileName         uintptr // 15
	GetFileName         uintptr // 16
	SetTitle            uintptr // 17
	SetOkButtonLabel    uintptr // 18
	SetFileNameLabel    uintptr // 19
	GetResult           uintptr // 20
	AddPlace            uintptr // 21
	SetDefaultExtension uintptr // 22
	Close               uintptr // 23
	SetClientGuid       uintptr // 24
	ClearClientData     uintptr // 25
	SetFilter           uintptr // 26
	GetResults          uintptr // 27
	GetSelectedItems    uintptr // 28
}

type iFileOpenDialog struct {
	vtbl *iFileOpenDialogVtbl
}

type iShellItemVtbl struct {
	QueryInterface uintptr // 0
	AddRef         uintptr // 1
	Release        uintptr // 2
	BindToHandler  uintptr // 3
	GetParent      uintptr // 4
	GetDisplayName uintptr // 5
	GetAttributes  uintptr // 6
	Compare        uintptr // 7
}

type iShellItem struct {
	vtbl *iShellItemVtbl
}

type browseInfoW struct {
	HwndOwner      win.HWND
	PidlRoot       uintptr
	PszDisplayName *uint16
	LpszTitle      *uint16
	UlFlags        uint32
	Lpfn           uintptr
	LParam         uintptr
	IImage         int32
}

var (
	legacyBrowseCbOnce sync.Once
	legacyBrowseCbPtr  uintptr
)

func legacyBrowseCallback(hwnd uintptr, uMsg uint32, _ uintptr, lpData uintptr) uintptr {
	if uMsg == bffmInitialized && lpData != 0 {
		win.SendMessage(win.HWND(hwnd), bffmSetSelectionW, 1, lpData)
	}
	return 0
}

func hrFailed(hr uintptr) bool {
	return int32(uint32(hr)) < 0
}

func (d *iFileOpenDialog) release() {
	if d != nil && d.vtbl != nil {
		_, _, _ = syscall.SyscallN(d.vtbl.Release, uintptr(unsafe.Pointer(d)))
	}
}

func (d *iFileOpenDialog) show(owner win.HWND) uintptr {
	hr, _, _ := syscall.SyscallN(d.vtbl.Show, uintptr(unsafe.Pointer(d)), uintptr(owner))
	return hr
}

func (d *iFileOpenDialog) getOptions() (uint32, uintptr) {
	var opts uint32
	hr, _, _ := syscall.SyscallN(d.vtbl.GetOptions, uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&opts)))
	return opts, hr
}

func (d *iFileOpenDialog) setOptions(opts uint32) uintptr {
	hr, _, _ := syscall.SyscallN(d.vtbl.SetOptions, uintptr(unsafe.Pointer(d)), uintptr(opts))
	return hr
}

func (d *iFileOpenDialog) setDefaultFolder(item *iShellItem) uintptr {
	hr, _, _ := syscall.SyscallN(d.vtbl.SetDefaultFolder, uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(item)))
	return hr
}

func (d *iFileOpenDialog) setFolder(item *iShellItem) uintptr {
	hr, _, _ := syscall.SyscallN(d.vtbl.SetFolder, uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(item)))
	return hr
}

func (d *iFileOpenDialog) getFolder() (*iShellItem, uintptr) {
	var item *iShellItem
	hr, _, _ := syscall.SyscallN(d.vtbl.GetFolder, uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&item)))
	return item, hr
}

func (d *iFileOpenDialog) setTitle(title string) uintptr {
	ptr, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return 0
	}
	hr, _, _ := syscall.SyscallN(d.vtbl.SetTitle, uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(ptr)))
	runtime.KeepAlive(ptr)
	return hr
}

func (d *iFileOpenDialog) getResult() (*iShellItem, uintptr) {
	var item *iShellItem
	hr, _, _ := syscall.SyscallN(d.vtbl.GetResult, uintptr(unsafe.Pointer(d)), uintptr(unsafe.Pointer(&item)))
	return item, hr
}

func (s *iShellItem) release() {
	if s != nil && s.vtbl != nil {
		_, _, _ = syscall.SyscallN(s.vtbl.Release, uintptr(unsafe.Pointer(s)))
	}
}

func (s *iShellItem) displayName(sigdn uint32) (string, error) {
	if s == nil || s.vtbl == nil {
		return "", errors.New("nil IShellItem")
	}
	var psz *uint16
	hr, _, _ := syscall.SyscallN(s.vtbl.GetDisplayName, uintptr(unsafe.Pointer(s)), uintptr(sigdn), uintptr(unsafe.Pointer(&psz)))
	if hrFailed(hr) {
		return "", fmt.Errorf("IShellItem.GetDisplayName failed: 0x%08x", uint32(hr))
	}
	if psz == nil {
		return "", nil
	}
	defer procCoTaskMemFree.Call(uintptr(unsafe.Pointer(psz)))
	return windows.UTF16PtrToString(psz), nil
}

func createShellItemFromPath(path string) (*iShellItem, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("empty path")
	}
	if err := procSHCreateItemFromParsingName.Find(); err != nil {
		return nil, err
	}
	ptr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var item *iShellItem
	hr, _, _ := procSHCreateItemFromParsingName.Call(
		uintptr(unsafe.Pointer(ptr)),
		0,
		uintptr(unsafe.Pointer(&iidIShellItem)),
		uintptr(unsafe.Pointer(&item)),
	)
	runtime.KeepAlive(ptr)
	if hrFailed(hr) || item == nil {
		return nil, fmt.Errorf("SHCreateItemFromParsingName(%q) failed: 0x%08x", path, uint32(hr))
	}
	return item, nil
}

// resolveBrowseInitialDir returns the best existing directory to open in the
// folder picker so users see all drives and sibling folders rather than being
// locked inside an empty or non-existent "...\TLAN" folder.
func resolveBrowseInitialDir(currentDir string) string {
	trimmed := strings.TrimSpace(currentDir)
	if trimmed == "" {
		trimmed = defaultInstallDir()
	}
	if len(trimmed) == 2 && trimmed[1] == ':' {
		trimmed += `\`
	}
	cleaned := filepath.Clean(trimmed)
	if !filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, `\\`) {
		cleaned = defaultInstallDir()
	}

	candidate := cleaned
	if strings.EqualFold(filepath.Base(candidate), "TLAN") {
		if parent := filepath.Dir(candidate); parent != "" && parent != candidate {
			candidate = parent
		}
	}
	for candidate != "" {
		if st, err := os.Stat(candidate); err == nil && st.IsDir() {
			return candidate
		}
		parent := filepath.Dir(candidate)
		if parent == candidate {
			break
		}
		candidate = parent
	}
	return ""
}

// normalizePickedInstallDir appends "\TLAN" to a user-selected directory when
// needed (including drive roots like "D:\") without double-appending "\TLAN\TLAN".
func normalizePickedInstallDir(picked string) string {
	trimmed := strings.TrimSpace(picked)
	if trimmed == "" {
		return ""
	}
	if len(trimmed) == 2 && trimmed[1] == ':' {
		trimmed += `\`
	}
	cleaned := filepath.Clean(trimmed)
	if strings.EqualFold(filepath.Base(cleaned), "TLAN") {
		return cleaned
	}
	return filepath.Join(cleaned, "TLAN")
}

func newFileOpenDialog(title, initialDir string) (*iFileOpenDialog, func(), error) {
	if err := procCoInitializeEx.Find(); err != nil {
		return nil, nil, err
	}
	if err := procCoCreateInstance.Find(); err != nil {
		return nil, nil, err
	}

	runtime.LockOSThread()
	hrInit, _, _ := procCoInitializeEx.Call(0, coinitApartmentThreaded|coinitDisableOLE1DDE)
	needUninit := false
	switch uint32(hrInit) {
	case hrOK, hrFalse:
		needUninit = true
	case hrChangedMode:
		needUninit = false
	default:
		runtime.UnlockOSThread()
		return nil, nil, fmt.Errorf("CoInitializeEx failed: 0x%08x", uint32(hrInit))
	}

	var dlg *iFileOpenDialog
	hrCreate, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidFileOpenDialog)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIFileOpenDialog)),
		uintptr(unsafe.Pointer(&dlg)),
	)
	if hrFailed(hrCreate) || dlg == nil {
		if needUninit {
			procCoUninitialize.Call()
		}
		runtime.UnlockOSThread()
		return nil, nil, fmt.Errorf("CoCreateInstance(FileOpenDialog) failed: 0x%08x", uint32(hrCreate))
	}

	cleanup := func() {
		dlg.release()
		if needUninit {
			procCoUninitialize.Call()
		}
		runtime.UnlockOSThread()
	}

	opts, hrOpts := dlg.getOptions()
	if hrFailed(hrOpts) {
		cleanup()
		return nil, nil, fmt.Errorf("IFileOpenDialog.GetOptions failed: 0x%08x", uint32(hrOpts))
	}
	wantOpts := opts | fosPickFolders | fosForceFileSystem | fosPathMustExist | fosNoChangeDir
	if hrSet := dlg.setOptions(wantOpts); hrFailed(hrSet) {
		cleanup()
		return nil, nil, fmt.Errorf("IFileOpenDialog.SetOptions failed: 0x%08x", uint32(hrSet))
	}
	if strings.TrimSpace(title) != "" {
		_ = dlg.setTitle(title)
	}
	if initialDir != "" {
		if item, err := createShellItemFromPath(initialDir); err == nil {
			_ = dlg.setFolder(item)
			_ = dlg.setDefaultFolder(item)
			item.release()
		}
	}
	return dlg, cleanup, nil
}

func pickFolderModern(owner win.HWND, title, initialDir string) (string, bool, error) {
	dlg, cleanup, err := newFileOpenDialog(title, initialDir)
	if err != nil {
		return "", false, err
	}
	defer cleanup()

	hr := dlg.show(owner)
	if uint32(hr) == hrCancelled {
		return "", false, nil
	}
	if hrFailed(hr) {
		return "", false, fmt.Errorf("IFileOpenDialog.Show failed: 0x%08x", uint32(hr))
	}
	item, hrRes := dlg.getResult()
	if hrFailed(hrRes) || item == nil {
		return "", false, fmt.Errorf("IFileOpenDialog.GetResult failed: 0x%08x", uint32(hrRes))
	}
	defer item.release()

	picked, err := item.displayName(sigdnFileSysPath)
	if err != nil {
		return "", false, err
	}
	picked = strings.TrimSpace(picked)
	return picked, picked != "", nil
}

// pickFolderLegacyFallback opens SHBrowseForFolderW rooted at Desktop/This PC
// (PidlRoot == 0) so all drives remain browsable, pre-selecting initialDir via
// BFFM_SETSELECTIONW instead of trapping the user under PidlRoot.
func pickFolderLegacyFallback(owner win.HWND, title, initialDir string) (string, bool, error) {
	if err := procSHBrowseForFolderW.Find(); err != nil {
		return "", false, err
	}
	if err := procSHGetPathFromIDListW.Find(); err != nil {
		return "", false, err
	}

	legacyBrowseCbOnce.Do(func() {
		legacyBrowseCbPtr = syscall.NewCallback(legacyBrowseCallback)
	})

	var titlePtr *uint16
	if title != "" {
		titlePtr, _ = windows.UTF16PtrFromString(title)
	}
	var initPtr *uint16
	if initialDir != "" {
		initPtr, _ = windows.UTF16PtrFromString(initialDir)
	}
	var dispBuf [win.MAX_PATH]uint16
	bi := browseInfoW{
		HwndOwner:      owner,
		PidlRoot:       0,
		PszDisplayName: &dispBuf[0],
		LpszTitle:      titlePtr,
		UlFlags:        bifReturnOnlyFSDirs | bifNewDialogStyle,
		Lpfn:           legacyBrowseCbPtr,
		LParam:         uintptr(unsafe.Pointer(initPtr)),
	}

	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	runtime.KeepAlive(titlePtr)
	runtime.KeepAlive(initPtr)
	if pidl == 0 {
		return "", false, nil
	}
	defer procCoTaskMemFree.Call(pidl)

	var pathBuf [win.MAX_PATH]uint16
	ok, _, _ := procSHGetPathFromIDListW.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	if ok == 0 {
		return "", false, nil
	}
	picked := strings.TrimSpace(windows.UTF16ToString(pathBuf[:]))
	return picked, picked != "", nil
}

func pickInstallFolder(owner win.HWND, title, initialDir string) (string, bool, error) {
	picked, ok, err := pickFolderModern(owner, title, initialDir)
	if err == nil {
		return picked, ok, nil
	}
	return pickFolderLegacyFallback(owner, title, initialDir)
}
