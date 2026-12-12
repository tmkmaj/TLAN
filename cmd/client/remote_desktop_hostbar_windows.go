//go:build windows

package main

import (
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"github.com/lxn/win"
	"github.com/private-radminlan/lanmesh/internal/remotedesktop"
	"golang.org/x/sys/windows"
)

// rdHostBanner renders a sleek, topmost, draggable floating pill at the top
// center of the host screen whenever one or more peers are actively controlling
// this computer, with a one-click Disconnect button and Ctrl+Alt+Pause
// emergency disconnect global hotkey.
type rdHostBanner struct {
	mu           sync.Mutex
	started      bool
	closed       bool
	hwnd         uintptr
	active       []remotedesktop.SessionSnapshot
	onDisconnect func(reasonCode string)
	btnRect      viewerRect
	hoverBtn     bool
	dragging     bool
	dragOffsetX  int32
	dragOffsetY  int32
}

var (
	globalHostBannerMu sync.Mutex
	globalHostBanner   *rdHostBanner
	hostBarClassOnce   sync.Once
	hostBarClassName   = windows.StringToUTF16Ptr("TLANRemoteDesktopHostBanner")
	hostBarProcCB      uintptr
)

const (
	hostBarHotkeyID = 0x544C // "TL"
	modAltKey       = 0x0001
	modCtrlKey      = 0x0002
	vkPauseKey      = 0x13
)

func newRDHostBanner(onDisconnect func(reasonCode string)) *rdHostBanner {
	b := &rdHostBanner{onDisconnect: onDisconnect}
	globalHostBannerMu.Lock()
	globalHostBanner = b
	globalHostBannerMu.Unlock()
	return b
}

// Update shows the banner when active incoming sessions exist, or hides it when empty.
func (b *rdHostBanner) Update(active []remotedesktop.SessionSnapshot) {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	cp := make([]remotedesktop.SessionSnapshot, len(active))
	copy(cp, active)
	b.active = cp
	needStart := !b.started && len(cp) > 0
	if needStart {
		b.started = true
	}
	hwnd := b.hwnd
	b.mu.Unlock()

	if needStart {
		ready := make(chan struct{}, 1)
		go b.runLoop(ready)
		<-ready
		b.mu.Lock()
		hwnd = b.hwnd
		b.mu.Unlock()
	}
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppHostBar, 0, 0)
	}
}

func (b *rdHostBanner) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.closed = true
	hwnd := b.hwnd
	b.mu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, win.WM_CLOSE, 0, 0)
	}
}

func (b *rdHostBanner) runLoop(ready chan<- struct{}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hostBarClassOnce.Do(func() {
		hostBarProcCB = syscall.NewCallback(rdHostBannerProc)
		hInst := uintptr(win.GetModuleHandle(nil))
		arrow, _, _ := procLoadCursorW.Call(0, 32512)
		wc := viewerWndClassEx{
			cbSize:        uint32(unsafe.Sizeof(viewerWndClassEx{})),
			lpfnWndProc:   hostBarProcCB,
			hInstance:     hInst,
			hCursor:       arrow,
			lpszClassName: hostBarClassName,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	})

	hInst := uintptr(win.GetModuleHandle(nil))
	sw := int32(win.GetSystemMetrics(win.SM_CXSCREEN))
	w, h := int32(430), int32(36)
	x := max(16, (sw-w)/2)
	y := int32(10)

	exStyle := uintptr(win.WS_EX_TOPMOST | win.WS_EX_TOOLWINDOW | win.WS_EX_NOACTIVATE)
	style := uintptr(win.WS_POPUP)
	hwnd, _, _ := procCreateWindowExW.Call(
		exStyle,
		uintptr(unsafe.Pointer(hostBarClassName)),
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("TLAN Remote Control Active"))),
		style,
		uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		0, 0, hInst, 0,
	)
	if hwnd != 0 {
		rgn, _, _ := procCreateRoundRectRgn.Call(0, 0, uintptr(w+1), uintptr(h+1), 16, 16)
		if rgn != 0 {
			procSetWindowRgn.Call(hwnd, rgn, 1)
		}
		b.mu.Lock()
		b.hwnd = hwnd
		b.mu.Unlock()
	}
	ready <- struct{}{}
	if hwnd == 0 {
		return
	}

	var msg viewerMsg
	for {
		r, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}
}

func (b *rdHostBanner) syncVisibility() {
	b.mu.Lock()
	count := len(b.active)
	hwnd := b.hwnd
	b.mu.Unlock()
	if hwnd == 0 {
		return
	}
	if count > 0 {
		procRegisterHotKey.Call(hwnd, hostBarHotkeyID, modCtrlKey|modAltKey, vkPauseKey)
		procShowWindow.Call(hwnd, win.SW_SHOWNOACTIVATE)
		procInvalidateRect.Call(hwnd, 0, 0)
	} else {
		procUnregisterHotKey.Call(hwnd, hostBarHotkeyID)
		procShowWindow.Call(hwnd, win.SW_HIDE)
	}
}

func (b *rdHostBanner) paint(hwnd, hdc uintptr) {
	var rc viewerRect
	procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	if rc.width() <= 0 || rc.height() <= 0 {
		return
	}

	b.mu.Lock()
	active := append([]remotedesktop.SessionSnapshot(nil), b.active...)
	hover := b.hoverBtn
	b.mu.Unlock()

	colBg := rgbColor(15, 23, 42)
	colBorder := rgbColor(59, 130, 246)
	colGreen := rgbColor(34, 197, 94)
	colWhite := rgbColor(248, 250, 252)
	colBtn := rgbColor(220, 38, 38)
	if hover {
		colBtn = rgbColor(239, 68, 68)
	}

	drawRoundPill(hdc, rc, 16, colBg, colBorder)
	drawDot(hdc, 16, rc.height()/2, 5, colGreen)

	var label string
	switch len(active) {
	case 0:
		label = tr("远程控制已结束", "Remote control ended")
	case 1:
		mode := tr("远程控制", "controlling")
		if active[0].ViewOnly {
			mode = tr("远程观看", "viewing")
		}
		label = fmt.Sprintf("%s %s (%s) · Ctrl+Alt+Pause", tr("正在被", "Controlled by"), active[0].PeerName, mode)
	default:
		label = fmt.Sprintf("%s %d %s · Ctrl+Alt+Pause", tr("正在被", "Active remote:"), len(active), tr("位成员连接", "peer(s)"))
	}

	btnW := int32(66)
	btnRc := viewerRect{rc.Right - btnW - 8, 6, rc.Right - 8, rc.Bottom - 6}
	b.btnRect = btnRc

	font := createViewerFont(13, true, false)
	defer procDeleteObjectV.Call(font)

	const dtFlags = 0x0020 | 0x0004 | 0x8000 | 0x0800
	drawTextBox(hdc, font, label, viewerRect{28, 0, btnRc.Left - 8, rc.Bottom}, colWhite, dtFlags)
	drawRoundPill(hdc, btnRc, 10, colBtn, colBtn)
	drawTextBox(hdc, font, tr("断开", "Stop"), btnRc, colWhite, 0x0020|0x0004|0x0001|0x0800)
}

func rdHostBannerProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	globalHostBannerMu.Lock()
	b := globalHostBanner
	globalHostBannerMu.Unlock()
	if b == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}

	switch msg {
	case wmAppHostBar:
		b.syncVisibility()
		return 0

	case win.WM_HOTKEY:
		if wParam == hostBarHotkeyID && b.onDisconnect != nil {
			go b.onDisconnect(remotedesktop.ReasonEmergencyHotkey)
		}
		return 0

	case win.WM_ERASEBKGND:
		return 1

	case win.WM_PAINT:
		var ps viewerPaintStruct
		hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		if hdc != 0 {
			b.paint(hwnd, hdc)
			procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		}
		return 0

	case win.WM_LBUTTONDOWN:
		x, y := lParamXY(lParam)
		if b.btnRect.contains(x, y) {
			if b.onDisconnect != nil {
				go b.onDisconnect(remotedesktop.ReasonHostDisconnected)
			}
			return 0
		}
		b.dragging = true
		b.dragOffsetX = x
		b.dragOffsetY = y
		procSetCapture.Call(hwnd)
		return 0

	case win.WM_MOUSEMOVE:
		x, y := lParamXY(lParam)
		if b.dragging {
			var pt viewerPoint
			procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
			procSetWindowPos.Call(hwnd, ^uintptr(0), uintptr(pt.X-b.dragOffsetX), uintptr(pt.Y-b.dragOffsetY), 0, 0, win.SWP_NOSIZE|win.SWP_NOACTIVATE)
			return 0
		}
		hov := b.btnRect.contains(x, y)
		if hov != b.hoverBtn {
			b.hoverBtn = hov
			procInvalidateRect.Call(hwnd, 0, 0)
		}
		return 0

	case win.WM_LBUTTONUP:
		if b.dragging {
			b.dragging = false
			procReleaseCapture.Call()
		}
		return 0

	case win.WM_CLOSE:
		procUnregisterHotKey.Call(hwnd, hostBarHotkeyID)
		procDestroyWindow.Call(hwnd)
		return 0

	case win.WM_DESTROY:
		b.mu.Lock()
		b.hwnd = 0
		b.mu.Unlock()
		procPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}
