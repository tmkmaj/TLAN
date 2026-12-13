//go:build windows

package remotedesktop

import (
	"errors"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32RD                 = windows.NewLazySystemDLL("kernel32.dll")
	procGetClipboardSequenceNum   = modUser32RD.NewProc("GetClipboardSequenceNumber")
	procOpenClipboard             = modUser32RD.NewProc("OpenClipboard")
	procCloseClipboard            = modUser32RD.NewProc("CloseClipboard")
	procEmptyClipboard            = modUser32RD.NewProc("EmptyClipboard")
	procGetClipboardData          = modUser32RD.NewProc("GetClipboardData")
	procSetClipboardData          = modUser32RD.NewProc("SetClipboardData")
	procIsClipboardFormatAvail    = modUser32RD.NewProc("IsClipboardFormatAvailable")
	procGlobalAlloc               = modKernel32RD.NewProc("GlobalAlloc")
	procGlobalFree                = modKernel32RD.NewProc("GlobalFree")
	procGlobalLock                = modKernel32RD.NewProc("GlobalLock")
	procGlobalUnlock              = modKernel32RD.NewProc("GlobalUnlock")
	procGlobalSize                = modKernel32RD.NewProc("GlobalSize")
)

const (
	cfUnicodeText = 13
	gmemMoveable  = 0x0002
)

// WinClipboardIO implements ClipboardIO using standard Win32 CF_UNICODETEXT APIs.
type WinClipboardIO struct{}

func NewWinClipboardIO() *WinClipboardIO { return &WinClipboardIO{} }

func (w *WinClipboardIO) Sequence() uint32 {
	r, _, _ := procGetClipboardSequenceNum.Call()
	return uint32(r)
}

func (w *WinClipboardIO) ReadText() (string, error) {
	if avail, _, _ := procIsClipboardFormatAvail.Call(cfUnicodeText); avail == 0 {
		return "", nil
	}
	if ok, _, _ := procOpenClipboard.Call(0); ok == 0 {
		return "", errors.New("OpenClipboard failed")
	}
	defer procCloseClipboard.Call()

	hMem, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if hMem == 0 {
		return "", nil
	}
	sizeBytes, _, _ := procGlobalSize.Call(hMem)
	if sizeBytes == 0 || sizeBytes > MaxClipboardBytes*2 {
		return "", nil
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		return "", errors.New("GlobalLock failed")
	}
	defer procGlobalUnlock.Call(hMem)

	maxUnits := int(sizeBytes / 2)
	u16 := unsafe.Slice((*uint16)(nativePtr(ptr)), maxUnits)
	n := 0
	for n < len(u16) && u16[n] != 0 {
		n++
	}
	return string(utf16.Decode(u16[:n])), nil
}

func (w *WinClipboardIO) WriteText(text string) error {
	if len(text) > MaxClipboardBytes {
		return errors.New("clipboard text too large")
	}
	units := utf16.Encode([]rune(text))
	units = append(units, 0)
	byteLen := uintptr(len(units) * 2)

	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return errors.New("GlobalAlloc failed")
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		procGlobalFree.Call(hMem)
		return errors.New("GlobalLock failed")
	}
	dst := unsafe.Slice((*uint16)(nativePtr(ptr)), len(units))
	copy(dst, units)
	procGlobalUnlock.Call(hMem)

	if ok, _, _ := procOpenClipboard.Call(0); ok == 0 {
		procGlobalFree.Call(hMem)
		return errors.New("OpenClipboard failed")
	}
	defer procCloseClipboard.Call()
	procEmptyClipboard.Call()
	if r, _, _ := procSetClipboardData.Call(cfUnicodeText, hMem); r == 0 {
		procGlobalFree.Call(hMem)
		return errors.New("SetClipboardData failed")
	}
	return nil
}
