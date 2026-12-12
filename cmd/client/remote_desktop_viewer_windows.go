//go:build windows

package main

import (
	"fmt"
	"math"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/lxn/win"
	"github.com/private-radminlan/lanmesh/internal/remotedesktop"
	"golang.org/x/sys/windows"
)

var (
	modUser32Viewer          = windows.NewLazySystemDLL("user32.dll")
	modGDI32Viewer           = windows.NewLazySystemDLL("gdi32.dll")
	procCreateWindowExW      = modUser32Viewer.NewProc("CreateWindowExW")
	procRegisterClassExW     = modUser32Viewer.NewProc("RegisterClassExW")
	procDefWindowProcW       = modUser32Viewer.NewProc("DefWindowProcW")
	procGetMessageW          = modUser32Viewer.NewProc("GetMessageW")
	procTranslateMessage     = modUser32Viewer.NewProc("TranslateMessage")
	procDispatchMessageW     = modUser32Viewer.NewProc("DispatchMessageW")
	procPostMessageW         = modUser32Viewer.NewProc("PostMessageW")
	procPostQuitMessage      = modUser32Viewer.NewProc("PostQuitMessage")
	procDestroyWindow        = modUser32Viewer.NewProc("DestroyWindow")
	procShowWindow           = modUser32Viewer.NewProc("ShowWindow")
	procSetForegroundWindow  = modUser32Viewer.NewProc("SetForegroundWindow")
	procGetClientRect        = modUser32Viewer.NewProc("GetClientRect")
	procGetWindowRect        = modUser32Viewer.NewProc("GetWindowRect")
	procInvalidateRect       = modUser32Viewer.NewProc("InvalidateRect")
	procBeginPaint           = modUser32Viewer.NewProc("BeginPaint")
	procEndPaint             = modUser32Viewer.NewProc("EndPaint")
	procSetCapture           = modUser32Viewer.NewProc("SetCapture")
	procReleaseCapture       = modUser32Viewer.NewProc("ReleaseCapture")
	procGetCursorPos         = modUser32Viewer.NewProc("GetCursorPos")
	procScreenToClient       = modUser32Viewer.NewProc("ScreenToClient")
	procClientToScreen       = modUser32Viewer.NewProc("ClientToScreen")
	procSetWindowTextW       = modUser32Viewer.NewProc("SetWindowTextW")
	procSetWindowPos         = modUser32Viewer.NewProc("SetWindowPos")
	procGetWindowLongPtrW    = modUser32Viewer.NewProc("GetWindowLongPtrW")
	procSetWindowLongPtrW    = modUser32Viewer.NewProc("SetWindowLongPtrW")
	procCreatePopupMenu      = modUser32Viewer.NewProc("CreatePopupMenu")
	procAppendMenuW          = modUser32Viewer.NewProc("AppendMenuW")
	procTrackPopupMenu       = modUser32Viewer.NewProc("TrackPopupMenu")
	procDestroyMenu          = modUser32Viewer.NewProc("DestroyMenu")
	procLoadCursorW          = modUser32Viewer.NewProc("LoadCursorW")
	procSetCursor            = modUser32Viewer.NewProc("SetCursor")
	procGetDpiForWindow      = modUser32Viewer.NewProc("GetDpiForWindow")
	procSetTimer             = modUser32Viewer.NewProc("SetTimer")
	procKillTimer            = modUser32Viewer.NewProc("KillTimer")
	procMonitorFromWindow    = modUser32Viewer.NewProc("MonitorFromWindow")
	procGetMonitorInfoW      = modUser32Viewer.NewProc("GetMonitorInfoW")
	procTrackMouseEvent      = modUser32Viewer.NewProc("TrackMouseEvent")
	procSetWindowRgn         = modUser32Viewer.NewProc("SetWindowRgn")
	procRegisterHotKey       = modUser32Viewer.NewProc("RegisterHotKey")
	procUnregisterHotKey     = modUser32Viewer.NewProc("UnregisterHotKey")
	procDrawTextW            = modUser32Viewer.NewProc("DrawTextW")
	procFillRect             = modUser32Viewer.NewProc("FillRect")
	procSetBkMode            = modGDI32Viewer.NewProc("SetBkMode")
	procSetTextColor         = modGDI32Viewer.NewProc("SetTextColor")
	procCreateFontW          = modGDI32Viewer.NewProc("CreateFontW")
	procCreateSolidBrush     = modGDI32Viewer.NewProc("CreateSolidBrush")
	procCreatePen            = modGDI32Viewer.NewProc("CreatePen")
	procRoundRect            = modGDI32Viewer.NewProc("RoundRect")
	procCreateRoundRectRgn   = modGDI32Viewer.NewProc("CreateRoundRectRgn")
	procCreateCompatibleDCV  = modGDI32Viewer.NewProc("CreateCompatibleDC")
	procDeleteDCV            = modGDI32Viewer.NewProc("DeleteDC")
	procCreateDIBSectionV    = modGDI32Viewer.NewProc("CreateDIBSection")
	procSelectObjectV        = modGDI32Viewer.NewProc("SelectObject")
	procDeleteObjectV        = modGDI32Viewer.NewProc("DeleteObject")
	procBitBltV              = modGDI32Viewer.NewProc("BitBlt")
	procStretchDIBitsV       = modGDI32Viewer.NewProc("StretchDIBits")
	procSetStretchBltMode    = modGDI32Viewer.NewProc("SetStretchBltMode")
	procMoveToEx             = modGDI32Viewer.NewProc("MoveToEx")
	procLineTo               = modGDI32Viewer.NewProc("LineTo")
	procEllipse              = modGDI32Viewer.NewProc("Ellipse")
)

const (
	wmAppViewerExec = win.WM_APP + 41
	wmAppHostBar    = win.WM_APP + 42

	rdHudModeCompact  = 0
	rdHudModeDetailed = 1
	rdHudModeHidden   = 2

	rdTabBarHeightDP  = 36
	rdToolbarHeightDP = 38
	rdTabMaxWidthDP   = 244
	rdTabMinWidthDP   = 118
	rdTearOffThreshDP = 36

	// Popup menu command IDs
	cmdQual360   = 1001
	cmdQual480   = 1002
	cmdQual720   = 1003
	cmdQual1080  = 1004
	cmdQualNat   = 1005
	cmdFPS30     = 1101
	cmdFPS60     = 1102
	cmdFPS90     = 1103
	cmdFPS120    = 1104
	cmdFPSMax    = 1105
	cmdKeyWin    = 1201
	cmdKeyAltTab = 1202
	cmdKeyTask   = 1203
	cmdKeyRelAll = 1204
)

type viewerRect struct {
	Left, Top, Right, Bottom int32
}

func (r viewerRect) contains(x, y int32) bool {
	return x >= r.Left && x < r.Right && y >= r.Top && y < r.Bottom
}

func (r viewerRect) width() int32  { return r.Right - r.Left }
func (r viewerRect) height() int32 { return r.Bottom - r.Top }

type viewerPoint struct {
	X, Y int32
}

type viewerWndClassEx struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type viewerMsg struct {
	hwnd    uintptr
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      viewerPoint
}

type viewerPaintStruct struct {
	hdc         uintptr
	fErase      int32
	rcPaint     viewerRect
	fRestore    int32
	fIncUpdate  int32
	rgbReserved [32]byte
}

type viewerBitmapInfoHeader struct {
	biSize          uint32
	biWidth         int32
	biHeight        int32
	biPlanes        uint16
	biBitCount      uint16
	biCompression   uint32
	biSizeImage     uint32
	biXPelsPerMeter int32
	biYPelsPerMeter int32
	biClrUsed       uint32
	biClrImportant  uint32
}

type viewerBitmapInfo struct {
	bmiHeader viewerBitmapInfoHeader
	bmiColors [3]uint32
}

type viewerTrackMouseEvent struct {
	cbSize      uint32
	dwFlags     uint32
	hwndTrack   uintptr
	dwHoverTime uint32
}

type viewerMonitorInfo struct {
	cbSize    uint32
	rcMonitor viewerRect
	rcWork    viewerRect
	dwFlags   uint32
}

// rdTabEntry wraps either a live *remotedesktop.ClientSession or a preview stub
// so the viewer window can be both run live and visually smoke-tested.
type rdTabEntry struct {
	id           string
	peerName     string
	peerIP       string
	session      *remotedesktop.ClientSession
	framePending atomic.Bool

	// Preview/cached fallback data when session == nil (smoke/UI check mode).
	previewFrame *remotedesktop.DecodedFrame
	previewStats remotedesktop.SessionStats
}

func (t *rdTabEntry) stats() remotedesktop.SessionStats {
	if t.session != nil {
		return t.session.Stats()
	}
	return t.previewStats
}

func (t *rdTabEntry) latestFrame() *remotedesktop.DecodedFrame {
	if t.session != nil {
		return t.session.LatestFrame()
	}
	return t.previewFrame
}

func (t *rdTabEntry) streamConfig() remotedesktop.StreamConfig {
	if t.session != nil {
		return t.session.StreamConfig()
	}
	return remotedesktop.StreamConfig{
		Quality:  t.previewStats.Quality,
		FPS:      t.previewStats.RequestedFPS,
		ViewOnly: t.previewStats.ViewOnly,
	}
}

type toolbarButtonHit struct {
	id   string
	rect viewerRect
}

type tabHitArea struct {
	tabIdx    int
	rect      viewerRect
	popoutRc  viewerRect
	closeRc   viewerRect
}

// rdViewerWindow is one browser-style remote desktop window that holds 1..N
// session tabs. Tabs can be dragged horizontally to reorder, dragged downward
// (> 36dp) or popped out via button into a brand-new standalone window, and
// docked back into any other viewer window without dropping the connection.
type rdViewerWindow struct {
	mgr      *rdViewerManager
	hwnd     uintptr
	isPrimary bool

	tabs      []*rdTabEntry
	activeIdx int

	hudMode          int // 0=compact, 1=detailed, 2=hidden
	fullscreen       bool
	fsRevealChrome   bool
	savedStyle       uintptr
	savedRect        viewerRect

	// Cached hit rectangles computed during each paint pass
	tabHits     []tabHitArea
	toolbarHits []toolbarButtonHit
	hudRect     viewerRect
	videoRect   viewerRect
	hoverBtnID  string
	hoverTabIdx int

	// Tab drag / browser tear-off state
	draggingTab    bool
	dragTabIdx     int
	dragStartPt    viewerPoint
	dragCurPt      viewerPoint
	dragMoved      bool
	trackingMouse  bool

	// Reusable offscreen backbuffer (0 child HWNDs, atomic flicker-free BitBlt)
	bbDC      uintptr
	bbBmp     uintptr
	bbOld     uintptr
	bbBits    uintptr
	bbW, bbH  int
	dirty     bool

	// Cached GDI fonts (recreated only when DPI changes, released on WM_DESTROY)
	fontDPI      int32
	fontUIBold   uintptr
	fontSmall    uintptr
	fontMono     uintptr
	fontMonoBold uintptr
}

// rdViewerManager coordinates all browser-style remote desktop windows on one
// dedicated Win32 message-loop thread so detaching/docking tabs across windows
// is atomic and rendering at 120fps+ never blocks TLAN's main walk UI.
type rdViewerManager struct {
	mu           sync.Mutex
	started      bool
	closed       bool
	dispatchHWND uintptr
	execMu       sync.Mutex
	execQueue    []func()
	windows      map[uintptr]*rdViewerWindow
	primary      *rdViewerWindow
	bySession    map[string]*rdViewerWindow
	onNotify     func(msg string)
}

var (
	globalViewerMgrMu sync.Mutex
	globalViewerMgr   *rdViewerManager
	viewerClassOnce   sync.Once
	viewerClassName   = windows.StringToUTF16Ptr("TLANRemoteDesktopViewerWnd")
	viewerDispClass   = windows.StringToUTF16Ptr("TLANRemoteDesktopDispatchWnd")
	viewerWndProcCB   uintptr
	viewerDispProcCB  uintptr
)

func newRDViewerManager(onNotify func(msg string)) *rdViewerManager {
	m := &rdViewerManager{
		windows:   make(map[uintptr]*rdViewerWindow),
		bySession: make(map[string]*rdViewerWindow),
		onNotify:  onNotify,
	}
	globalViewerMgrMu.Lock()
	globalViewerMgr = m
	globalViewerMgrMu.Unlock()
	return m
}

func (m *rdViewerManager) ensureStarted() error {
	m.mu.Lock()
	if m.started && !m.closed {
		m.mu.Unlock()
		return nil
	}
	if m.closed {
		m.mu.Unlock()
		return fmt.Errorf("viewer manager closed")
	}
	m.started = true
	m.mu.Unlock()

	ready := make(chan error, 1)
	go m.runLoop(ready)
	return <-ready
}

func (m *rdViewerManager) post(fn func()) {
	if err := m.ensureStarted(); err != nil {
		return
	}
	m.execMu.Lock()
	m.execQueue = append(m.execQueue, fn)
	hwnd := m.dispatchHWND
	m.execMu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppViewerExec, 0, 0)
	}
}

func (m *rdViewerManager) drainQueue() {
	for {
		m.execMu.Lock()
		if len(m.execQueue) == 0 {
			m.execMu.Unlock()
			return
		}
		batch := m.execQueue
		m.execQueue = nil
		m.execMu.Unlock()
		for _, fn := range batch {
			fn()
		}
	}
}

func (m *rdViewerManager) runLoop(ready chan<- error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	viewerClassOnce.Do(func() {
		viewerWndProcCB = syscall.NewCallback(rdViewerWndProc)
		viewerDispProcCB = syscall.NewCallback(rdDispatchWndProc)

		hInst := uintptr(win.GetModuleHandle(nil))
		arrow, _, _ := procLoadCursorW.Call(0, 32512) // IDC_ARROW

		wc := viewerWndClassEx{
			cbSize:        uint32(unsafe.Sizeof(viewerWndClassEx{})),
			style:         0x0008, // CS_DBLCLKS
			lpfnWndProc:   viewerWndProcCB,
			hInstance:     hInst,
			hCursor:       arrow,
			lpszClassName: viewerClassName,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

		dc := viewerWndClassEx{
			cbSize:        uint32(unsafe.Sizeof(viewerWndClassEx{})),
			lpfnWndProc:   viewerDispProcCB,
			hInstance:     hInst,
			lpszClassName: viewerDispClass,
		}
		procRegisterClassExW.Call(uintptr(unsafe.Pointer(&dc)))
	})

	hInst := uintptr(win.GetModuleHandle(nil))
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(viewerDispClass)),
		uintptr(unsafe.Pointer(viewerDispClass)),
		0, 0, 0, 0, 0,
		^uintptr(2), // HWND_MESSAGE (-3)
		0, hInst, 0,
	)
	if hwnd == 0 {
		ready <- fmt.Errorf("create viewer dispatch window failed")
		return
	}
	m.execMu.Lock()
	m.dispatchHWND = hwnd
	m.execMu.Unlock()
	ready <- nil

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

func rdDispatchWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if msg == wmAppViewerExec {
		globalViewerMgrMu.Lock()
		m := globalViewerMgr
		globalViewerMgrMu.Unlock()
		if m != nil {
			m.drainQueue()
		}
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

// OpenSession opens (or focuses if already open) a remote desktop ClientSession
// in the primary browser-style tabbed viewer window.
func (m *rdViewerManager) OpenSession(sess *remotedesktop.ClientSession) {
	if m == nil || sess == nil {
		return
	}
	m.post(func() {
		m.openSessionOnThread(sess, false, 0, 0)
	})
}

// PopOutSessionByID pops a session out into its own standalone viewer window
// (or opens it directly as a standalone window if not yet shown).
func (m *rdViewerManager) PopOutSessionByID(sess *remotedesktop.ClientSession) {
	if m == nil || sess == nil {
		return
	}
	m.post(func() {
		if w, ok := m.bySession[sess.SessionID()]; ok {
			if len(w.tabs) <= 1 {
				procShowWindow.Call(w.hwnd, win.SW_RESTORE)
				procSetForegroundWindow.Call(w.hwnd)
				return
			}
			for idx, t := range w.tabs {
				if t.id == sess.SessionID() {
					m.detachTabToNewWindow(w, idx, 0, 0)
					return
				}
			}
		}
		m.openSessionOnThread(sess, true, 0, 0)
	})
}

// FocusSession brings the window containing sessionID to the foreground and
// activates its tab.
func (m *rdViewerManager) FocusSession(sessionID string) bool {
	if m == nil || sessionID == "" {
		return false
	}
	done := make(chan bool, 1)
	m.post(func() {
		w, ok := m.bySession[sessionID]
		if !ok || w == nil {
			done <- false
			return
		}
		for i, t := range w.tabs {
			if t.id == sessionID {
				w.activeIdx = i
				break
			}
		}
		w.updateTitle()
		w.markDirty()
		procShowWindow.Call(w.hwnd, win.SW_RESTORE)
		procSetForegroundWindow.Call(w.hwnd)
		done <- true
	})
	select {
	case ok := <-done:
		return ok
	case <-time.After(1 * time.Second):
		return false
	}
}

// CloseAll closes all viewer windows and stops the viewer message loop.
func (m *rdViewerManager) CloseAll() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if !m.started || m.closed {
		m.closed = true
		m.mu.Unlock()
		return
	}
	m.closed = true
	m.mu.Unlock()

	m.execMu.Lock()
	m.execQueue = append(m.execQueue, func() {
		for hwnd := range m.windows {
			procDestroyWindow.Call(hwnd)
		}
		if m.dispatchHWND != 0 {
			procDestroyWindow.Call(m.dispatchHWND)
			m.dispatchHWND = 0
		}
		procPostQuitMessage.Call(0)
	})
	hwnd := m.dispatchHWND
	m.execMu.Unlock()
	if hwnd != 0 {
		procPostMessageW.Call(hwnd, wmAppViewerExec, 0, 0)
	}
}

func (m *rdViewerManager) openSessionOnThread(sess *remotedesktop.ClientSession, standalone bool, x, y int32) {
	sid := sess.SessionID()
	if existing, ok := m.bySession[sid]; ok && existing != nil {
		for i, t := range existing.tabs {
			if t.id == sid {
				existing.activeIdx = i
				break
			}
		}
		existing.updateTitle()
		existing.markDirty()
		procShowWindow.Call(existing.hwnd, win.SW_RESTORE)
		procSetForegroundWindow.Call(existing.hwnd)
		return
	}

	entry := &rdTabEntry{
		id:       sid,
		peerName: sess.PeerName(),
		peerIP:   sess.PeerIP(),
		session:  sess,
	}

	// Bind session callbacks once; callbacks always look up the session's CURRENT
	// owner window in m.bySession so detaching/docking seamlessly redirects redraws!
	// Coalesce high-FPS frame notifications so the Win32 queue never backs up.
	sess.SetCallbacks(
		func(_ *remotedesktop.DecodedFrame) {
			if !entry.framePending.CompareAndSwap(false, true) {
				return
			}
			m.post(func() {
				entry.framePending.Store(false)
				if w := m.bySession[sid]; w != nil {
					if act := w.activeTab(); act != nil && act.id == sid {
						w.markDirty()
					}
				}
			})
		},
		func(_ remotedesktop.SessionStats) {
			m.post(func() {
				if w := m.bySession[sid]; w != nil {
					w.markDirty()
				}
			})
		},
		func(reason string) {
			m.post(func() {
				if w := m.bySession[sid]; w != nil {
					w.removeTabByID(sid, false)
				}
				if m.onNotify != nil && reason != remotedesktop.ReasonUserClosed {
					m.onNotify(trf("远程桌面已断开：%s (%s)", "Remote desktop disconnected: %s (%s)", entry.peerName, reason))
				}
			})
		},
	)

	var target *rdViewerWindow
	if !standalone && m.primary != nil {
		target = m.primary
	} else {
		target = m.createViewerWindow(!standalone && m.primary == nil, x, y, 1240, 780)
		if target == nil {
			return
		}
	}
	target.tabs = append(target.tabs, entry)
	target.activeIdx = len(target.tabs) - 1
	m.bySession[sid] = target
	target.updateTitle()
	target.markDirty()
	procShowWindow.Call(target.hwnd, win.SW_SHOW)
	procSetForegroundWindow.Call(target.hwnd)
}

func (m *rdViewerManager) createViewerWindow(primary bool, x, y, width, height int32) *rdViewerWindow {
	hInst := uintptr(win.GetModuleHandle(nil))
	if x == 0 && y == 0 {
		sw := int32(win.GetSystemMetrics(win.SM_CXSCREEN))
		sh := int32(win.GetSystemMetrics(win.SM_CYSCREEN))
		if width > sw-80 {
			width = sw - 80
		}
		if height > sh-80 {
			height = sh - 80
		}
		offset := int32(len(m.windows) * 28)
		x = max(20, (sw-width)/2+offset)
		y = max(20, (sh-height)/2+offset)
	}

	style := uintptr(win.WS_OVERLAPPEDWINDOW | win.WS_CLIPCHILDREN)
	title := windows.StringToUTF16Ptr(tr("TLAN 远程桌面", "TLAN Remote Desktop"))
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(viewerClassName)),
		uintptr(unsafe.Pointer(title)),
		style,
		uintptr(x), uintptr(y), uintptr(width), uintptr(height),
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return nil
	}
	w := &rdViewerWindow{
		mgr:         m,
		hwnd:        hwnd,
		isPrimary:   primary,
		hudMode:     rdHudModeCompact,
		hoverTabIdx: -1,
		dragTabIdx:  -1,
	}
	m.windows[hwnd] = w
	if primary || m.primary == nil {
		w.isPrimary = true
		m.primary = w
	}
	// 500ms HUD refresh timer so RTT/FPS/Bitrate stay smooth even on static screens.
	procSetTimer.Call(hwnd, 1, 500, 0)
	return w
}

// detachTabToNewWindow tears a tab out of src into an independent browser-style
// window WITHOUT disconnecting the underlying remote desktop session.
func (m *rdViewerManager) detachTabToNewWindow(src *rdViewerWindow, tabIdx int, screenX, screenY int32) {
	if src == nil || tabIdx < 0 || tabIdx >= len(src.tabs) {
		return
	}
	entry := src.tabs[tabIdx]
	// Remove from src without disconnecting session.
	src.tabs = append(src.tabs[:tabIdx], src.tabs[tabIdx+1:]...)
	if src.activeIdx >= len(src.tabs) {
		src.activeIdx = len(src.tabs) - 1
	}

	var wx, wy int32
	if screenX > 0 || screenY > 0 {
		wx = max(16, screenX-140)
		wy = max(16, screenY-20)
	}
	dst := m.createViewerWindow(false, wx, wy, 1180, 740)
	if dst == nil {
		// Restore if window creation failed.
		src.tabs = append(src.tabs, entry)
		src.activeIdx = len(src.tabs) - 1
		return
	}
	dst.tabs = []*rdTabEntry{entry}
	dst.activeIdx = 0
	dst.hudMode = src.hudMode
	m.bySession[entry.id] = dst
	dst.updateTitle()
	dst.markDirty()
	procShowWindow.Call(dst.hwnd, win.SW_SHOW)
	procSetForegroundWindow.Call(dst.hwnd)

	if len(src.tabs) == 0 {
		procDestroyWindow.Call(src.hwnd)
	} else {
		src.updateTitle()
		src.markDirty()
	}
}

// dockWindowInto merges all tabs from src into dst (the primary tabbed window
// or drop target) WITHOUT disconnecting any session.
func (m *rdViewerManager) dockWindowInto(src, dst *rdViewerWindow) {
	if src == nil || dst == nil || src == dst || len(src.tabs) == 0 {
		return
	}
	for _, entry := range src.tabs {
		dst.tabs = append(dst.tabs, entry)
		m.bySession[entry.id] = dst
	}
	dst.activeIdx = len(dst.tabs) - 1
	src.tabs = nil
	src.activeIdx = -1
	procDestroyWindow.Call(src.hwnd)
	dst.updateTitle()
	dst.markDirty()
	procShowWindow.Call(dst.hwnd, win.SW_RESTORE)
	procSetForegroundWindow.Call(dst.hwnd)
}

func (m *rdViewerManager) findDockTarget(src *rdViewerWindow, screenPt viewerPoint) *rdViewerWindow {
	for _, w := range m.windows {
		if w == src || w == nil || w.hwnd == 0 {
			continue
		}
		var rc viewerRect
		procGetWindowRect.Call(w.hwnd, uintptr(unsafe.Pointer(&rc)))
		// Drop zone is the top 96px of another viewer window (tab bar + toolbar).
		if screenPt.X >= rc.Left && screenPt.X <= rc.Right && screenPt.Y >= rc.Top && screenPt.Y <= rc.Top+96 {
			return w
		}
	}
	return nil
}

func (m *rdViewerManager) anotherWindow(exclude *rdViewerWindow) *rdViewerWindow {
	if m.primary != nil && m.primary != exclude {
		return m.primary
	}
	for _, w := range m.windows {
		if w != exclude {
			return w
		}
	}
	return nil
}

// --- Window Methods ---

func (w *rdViewerWindow) activeTab() *rdTabEntry {
	if w == nil || w.activeIdx < 0 || w.activeIdx >= len(w.tabs) {
		return nil
	}
	return w.tabs[w.activeIdx]
}

func (w *rdViewerWindow) dpi() int32 {
	if procGetDpiForWindow.Find() == nil && w.hwnd != 0 {
		if d, _, _ := procGetDpiForWindow.Call(w.hwnd); d >= 96 {
			return int32(d)
		}
	}
	return 96
}

func (w *rdViewerWindow) dp(v int32) int32 {
	return (v*w.dpi() + 48) / 96
}

func (w *rdViewerWindow) chromeVisible() bool {
	return !w.fullscreen || w.fsRevealChrome
}

func (w *rdViewerWindow) chromeHeight() int32 {
	if !w.chromeVisible() {
		return 0
	}
	return w.dp(rdTabBarHeightDP + rdToolbarHeightDP)
}

func (w *rdViewerWindow) markDirty() {
	if w == nil || w.hwnd == 0 {
		return
	}
	if w.dirty {
		return
	}
	w.dirty = true
	procInvalidateRect.Call(w.hwnd, 0, 0)
}

func (w *rdViewerWindow) updateTitle() {
	if w == nil || w.hwnd == 0 {
		return
	}
	title := tr("TLAN 远程桌面", "TLAN Remote Desktop")
	if act := w.activeTab(); act != nil {
		if len(w.tabs) > 1 {
			title = fmt.Sprintf("%s (%s) — %d %s | TLAN", act.peerName, act.peerIP, len(w.tabs), tr("个标签页", "tabs"))
		} else {
			title = fmt.Sprintf("%s (%s) | TLAN %s", act.peerName, act.peerIP, tr("远程桌面", "Remote Desktop"))
		}
	}
	procSetWindowTextW.Call(w.hwnd, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(title))))
}

func (w *rdViewerWindow) removeTabByID(sessionID string, disconnect bool) {
	for i, t := range w.tabs {
		if t.id == sessionID {
			w.closeTabAt(i, disconnect)
			return
		}
	}
}

func (w *rdViewerWindow) closeTabAt(idx int, disconnect bool) {
	if idx < 0 || idx >= len(w.tabs) {
		return
	}
	entry := w.tabs[idx]
	w.tabs = append(w.tabs[:idx], w.tabs[idx+1:]...)
	if w.mgr != nil && w.mgr.bySession[entry.id] == w {
		delete(w.mgr.bySession, entry.id)
	}
	if disconnect && entry.session != nil {
		entry.session.SetCallbacks(nil, nil, nil)
		entry.session.Disconnect(remotedesktop.ReasonUserClosed)
	}
	if len(w.tabs) == 0 {
		procDestroyWindow.Call(w.hwnd)
		return
	}
	if w.activeIdx >= len(w.tabs) {
		w.activeIdx = len(w.tabs) - 1
	}
	w.updateTitle()
	w.markDirty()
}

func (w *rdViewerWindow) toggleFullscreen() {
	if w.hwnd == 0 {
		return
	}
	if !w.fullscreen {
		w.savedStyle, _, _ = procGetWindowLongPtrW.Call(w.hwnd, ^uintptr(15)) // GWL_STYLE (-16)
		procGetWindowRect.Call(w.hwnd, uintptr(unsafe.Pointer(&w.savedRect)))
		mon, _, _ := procMonitorFromWindow.Call(w.hwnd, 2) // MONITOR_DEFAULTTONEAREST
		var mi viewerMonitorInfo
		mi.cbSize = uint32(unsafe.Sizeof(mi))
		if ok, _, _ := procGetMonitorInfoW.Call(mon, uintptr(unsafe.Pointer(&mi))); ok != 0 {
			newStyle := w.savedStyle &^ uintptr(win.WS_OVERLAPPEDWINDOW)
			procSetWindowLongPtrW.Call(w.hwnd, ^uintptr(15), newStyle)
			procSetWindowPos.Call(
				w.hwnd, 0,
				uintptr(mi.rcMonitor.Left), uintptr(mi.rcMonitor.Top),
				uintptr(mi.rcMonitor.width()), uintptr(mi.rcMonitor.height()),
				win.SWP_NOOWNERZORDER|win.SWP_FRAMECHANGED,
			)
			w.fullscreen = true
			w.fsRevealChrome = false
			w.markDirty()
		}
	} else {
		procSetWindowLongPtrW.Call(w.hwnd, ^uintptr(15), w.savedStyle)
		procSetWindowPos.Call(
			w.hwnd, 0,
			uintptr(w.savedRect.Left), uintptr(w.savedRect.Top),
			uintptr(w.savedRect.width()), uintptr(w.savedRect.height()),
			win.SWP_NOOWNERZORDER|win.SWP_FRAMECHANGED,
		)
		w.fullscreen = false
		w.fsRevealChrome = false
		w.markDirty()
	}
}

func (w *rdViewerWindow) ensureBackbuffer(hdc uintptr, width, height int) bool {
	if width <= 0 || height <= 0 {
		return false
	}
	if w.bbDC != 0 && w.bbBmp != 0 && w.bbW == width && w.bbH == height {
		return true
	}
	w.releaseBackbuffer()
	memDC, _, _ := procCreateCompatibleDCV.Call(hdc)
	if memDC == 0 {
		return false
	}
	bi := viewerBitmapInfo{
		bmiHeader: viewerBitmapInfoHeader{
			biSize:        uint32(unsafe.Sizeof(viewerBitmapInfoHeader{})),
			biWidth:       int32(width),
			biHeight:      -int32(height), // top-down BGRA
			biPlanes:      1,
			biBitCount:    32,
			biCompression: 0,
		},
	}
	var bits uintptr
	bmp, _, _ := procCreateDIBSectionV.Call(memDC, uintptr(unsafe.Pointer(&bi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == 0 {
		procDeleteDCV.Call(memDC)
		return false
	}
	oldObj, _, _ := procSelectObjectV.Call(memDC, bmp)
	w.bbDC = memDC
	w.bbBmp = bmp
	w.bbOld = oldObj
	w.bbBits = bits
	w.bbW = width
	w.bbH = height
	return true
}

func (w *rdViewerWindow) releaseBackbuffer() {
	if w.bbDC != 0 && w.bbOld != 0 {
		procSelectObjectV.Call(w.bbDC, w.bbOld)
		w.bbOld = 0
	}
	if w.bbBmp != 0 {
		procDeleteObjectV.Call(w.bbBmp)
		w.bbBmp = 0
	}
	if w.bbDC != 0 {
		procDeleteDCV.Call(w.bbDC)
		w.bbDC = 0
	}
	w.bbBits = 0
	w.bbW, w.bbH = 0, 0
}

// --- Painting (Chrome Tab Bar + UU-Style Control Toolbar + Video + Translucent HUD) ---

func rgbColor(r, g, b byte) uintptr {
	return uintptr(uint32(r) | (uint32(g) << 8) | (uint32(b) << 16))
}

func fillSolid(hdc uintptr, rc viewerRect, col uintptr) {
	br, _, _ := procCreateSolidBrush.Call(col)
	if br != 0 {
		procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), br)
		procDeleteObjectV.Call(br)
	}
}

func drawRoundPill(hdc uintptr, rc viewerRect, radius int32, fillCol, borderCol uintptr) {
	br, _, _ := procCreateSolidBrush.Call(fillCol)
	pen, _, _ := procCreatePen.Call(0, 1, borderCol)
	oldBr, _, _ := procSelectObjectV.Call(hdc, br)
	oldPen, _, _ := procSelectObjectV.Call(hdc, pen)
	procRoundRect.Call(hdc, uintptr(rc.Left), uintptr(rc.Top), uintptr(rc.Right), uintptr(rc.Bottom), uintptr(radius), uintptr(radius))
	procSelectObjectV.Call(hdc, oldBr)
	procSelectObjectV.Call(hdc, oldPen)
	procDeleteObjectV.Call(br)
	procDeleteObjectV.Call(pen)
}

func drawDot(hdc uintptr, cx, cy, r int32, col uintptr) {
	br, _, _ := procCreateSolidBrush.Call(col)
	pen, _, _ := procCreatePen.Call(5, 0, 0) // PS_NULL
	oldBr, _, _ := procSelectObjectV.Call(hdc, br)
	oldPen, _, _ := procSelectObjectV.Call(hdc, pen)
	procEllipse.Call(hdc, uintptr(cx-r), uintptr(cy-r), uintptr(cx+r), uintptr(cy+r))
	procSelectObjectV.Call(hdc, oldBr)
	procSelectObjectV.Call(hdc, oldPen)
	procDeleteObjectV.Call(br)
	procDeleteObjectV.Call(pen)
}

func createViewerFont(height int32, bold bool, mono bool) uintptr {
	weight := uintptr(400)
	if bold {
		weight = 600
	}
	face := "Microsoft YaHei UI"
	if mono {
		face = "Consolas"
	}
	f, _, _ := procCreateFontW.Call(
		uintptr(int32(-height)), 0, 0, 0, weight,
		0, 0, 0, 1, 0, 0, 5, 0, // CLEARTYPE_QUALITY = 5
		uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(face))),
	)
	return f
}

func drawTextBox(hdc uintptr, font uintptr, text string, rc viewerRect, color uintptr, flags uintptr) {
	if text == "" {
		return
	}
	oldFont, _, _ := procSelectObjectV.Call(hdc, font)
	procSetBkMode.Call(hdc, 1) // TRANSPARENT
	procSetTextColor.Call(hdc, color)
	u16 := windows.StringToUTF16(text)
	n := len(u16) - 1
	if n > 0 {
		procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u16[0])), uintptr(n), uintptr(unsafe.Pointer(&rc)), flags)
	}
	procSelectObjectV.Call(hdc, oldFont)
}

func (w *rdViewerWindow) ensureFonts() {
	curDPI := w.dpi()
	if w.fontDPI == curDPI && w.fontUIBold != 0 {
		return
	}
	w.releaseFonts()
	w.fontDPI = curDPI
	w.fontUIBold = createViewerFont(w.dp(13), true, false)
	w.fontSmall = createViewerFont(w.dp(12), false, false)
	w.fontMono = createViewerFont(w.dp(12), false, true)
	w.fontMonoBold = createViewerFont(w.dp(12), true, true)
}

func (w *rdViewerWindow) releaseFonts() {
	for _, f := range []*uintptr{&w.fontUIBold, &w.fontSmall, &w.fontMono, &w.fontMonoBold} {
		if *f != 0 {
			procDeleteObjectV.Call(*f)
			*f = 0
		}
	}
	w.fontDPI = 0
}

func fillCanvasRectPixels(bits uintptr, bufW, bufH int, rc viewerRect) {
	if bits == 0 || bufW <= 0 || bufH <= 0 {
		return
	}
	x0 := max(0, int(rc.Left))
	y0 := max(0, int(rc.Top))
	x1 := min(bufW, int(rc.Right))
	y1 := min(bufH, int(rc.Bottom))
	if x0 >= x1 || y0 >= y1 {
		return
	}
	pix := unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&bits))), bufW*bufH*4)
	for y := y0; y < y1; y++ {
		off := (y*bufW + x0) * 4
		end := (y*bufW + x1) * 4
		for i := off; i < end; i += 4 {
			pix[i+0] = 23 // B (#020617)
			pix[i+1] = 6  // G
			pix[i+2] = 2  // R
			pix[i+3] = 255
		}
	}
}

func buildViewerBilinearTable(srcN, dstN int) (idx0, idx1, weight []int) {
	idx0 = make([]int, dstN)
	idx1 = make([]int, dstN)
	weight = make([]int, dstN)
	if srcN <= 0 || dstN <= 0 {
		return idx0, idx1, weight
	}
	maxSrc := srcN - 1
	scale := float64(srcN) / float64(dstN)
	for i := 0; i < dstN; i++ {
		pos := (float64(i)+0.5)*scale - 0.5
		if pos < 0 {
			pos = 0
		} else if pos > float64(maxSrc) {
			pos = float64(maxSrc)
		}
		p0 := int(pos)
		p1 := p0 + 1
		if p1 > maxSrc {
			p1 = maxSrc
		}
		w := int((pos-float64(p0))*256.0 + 0.5)
		if w < 0 {
			w = 0
		} else if w > 256 {
			w = 256
		}
		idx0[i] = p0
		idx1[i] = p1
		weight[i] = w
	}
	return idx0, idx1, weight
}

// blitBGRAToBackbuffer writes a top-down BGRA video frame directly into the
// DIBSection backbuffer using parallel 2D bilinear (and area-box filtering when
// downscaling >1.7x, e.g. 2K/4K -> windowed viewer) so fine text and UI edges
// stay crisp at every window size without nearest-neighbor pixel dropping.
func blitBGRAToBackbuffer(dstBits uintptr, bufW, bufH int, dstX, dstY, dstW, dstH int, src []byte, srcW, srcH, srcStride int) {
	if dstBits == 0 || bufW <= 0 || bufH <= 0 || dstW <= 0 || dstH <= 0 || srcW <= 0 || srcH <= 0 {
		return
	}
	if srcStride <= 0 {
		srcStride = srcW * 4
	}
	if len(src) < srcStride*srcH {
		return
	}
	dstPix := unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&dstBits))), bufW*bufH*4)

	x0 := max(0, dstX)
	y0 := max(0, dstY)
	x1 := min(bufW, dstX+dstW)
	y1 := min(bufH, dstY+dstH)
	if x0 >= x1 || y0 >= y1 {
		return
	}

	sameSize := srcW == dstW && srcH == dstH
	// Use area-box averaging when downscaling > 1.7x (e.g. 2560x1440 -> 1240x700)
	// so every source pixel contributes to the output and 1px font strokes never vanish.
	useAreaBox := !sameSize && (srcW*10 > dstW*17 || srcH*10 > dstH*17)

	var x0Tab, x1Tab, wxTab []int
	var y0Tab, y1Tab, wyTab []int
	if !sameSize && !useAreaBox {
		x0Tab, x1Tab, wxTab = buildViewerBilinearTable(srcW, dstW)
		y0Tab, y1Tab, wyTab = buildViewerBilinearTable(srcH, dstH)
	}

	var boxXStart, boxXEnd, boxYStart, boxYEnd []int
	if useAreaBox {
		boxXStart = make([]int, dstW)
		boxXEnd = make([]int, dstW)
		for dx := 0; dx < dstW; dx++ {
			sx0 := (dx * srcW) / dstW
			sx1 := ((dx + 1) * srcW) / dstW
			if sx1 <= sx0 {
				sx1 = sx0 + 1
			}
			if sx1 > srcW {
				sx1 = srcW
			}
			boxXStart[dx] = sx0
			boxXEnd[dx] = sx1
		}
		boxYStart = make([]int, dstH)
		boxYEnd = make([]int, dstH)
		for dy := 0; dy < dstH; dy++ {
			sy0 := (dy * srcH) / dstH
			sy1 := ((dy + 1) * srcH) / dstH
			if sy1 <= sy0 {
				sy1 = sy0 + 1
			}
			if sy1 > srcH {
				sy1 = srcH
			}
			boxYStart[dy] = sy0
			boxYEnd[dy] = sy1
		}
	}

	runBand := func(yStart, yEnd int) {
		if sameSize {
			sx0 := (x0 - dstX) * 4
			copyLen := (x1 - x0) * 4
			for y := yStart; y < yEnd; y++ {
				sRow := src[(y-dstY)*srcStride:]
				dRow := dstPix[y*bufW*4:]
				copy(dRow[x0*4:x0*4+copyLen], sRow[sx0:sx0+copyLen])
			}
			return
		}
		if useAreaBox {
			for y := yStart; y < yEnd; y++ {
				dy := y - dstY
				sy0, sy1 := boxYStart[dy], boxYEnd[dy]
				dRow := dstPix[y*bufW*4:]
				for x := x0; x < x1; x++ {
					dx := x - dstX
					sx0, sx1 := boxXStart[dx], boxXEnd[dx]
					var sb, sg, sr, cnt int
					for sy := sy0; sy < sy1; sy++ {
						sRow := src[sy*srcStride:]
						for sx := sx0; sx < sx1; sx++ {
							sOff := sx * 4
							sb += int(sRow[sOff+0])
							sg += int(sRow[sOff+1])
							sr += int(sRow[sOff+2])
							cnt++
						}
					}
					dOff := x * 4
					if cnt > 0 {
						half := cnt >> 1
						dRow[dOff+0] = byte((sb + half) / cnt)
						dRow[dOff+1] = byte((sg + half) / cnt)
						dRow[dOff+2] = byte((sr + half) / cnt)
					}
					dRow[dOff+3] = 255
				}
			}
			return
		}
		for y := yStart; y < yEnd; y++ {
			dy := y - dstY
			r0 := src[y0Tab[dy]*srcStride:]
			r1 := src[y1Tab[dy]*srcStride:]
			wy := wyTab[dy]
			iwy := 256 - wy
			dRow := dstPix[y*bufW*4:]
			for x := x0; x < x1; x++ {
				dx := x - dstX
				o0 := x0Tab[dx] * 4
				o1 := x1Tab[dx] * 4
				wx := wxTab[dx]
				iwx := 256 - wx
				w00 := iwx * iwy
				w10 := wx * iwy
				w01 := iwx * wy
				w11 := wx * wy
				dOff := x * 4
				dRow[dOff+0] = byte((int(r0[o0+0])*w00 + int(r0[o1+0])*w10 + int(r1[o0+0])*w01 + int(r1[o1+0])*w11 + 32768) >> 16)
				dRow[dOff+1] = byte((int(r0[o0+1])*w00 + int(r0[o1+1])*w10 + int(r1[o0+1])*w01 + int(r1[o1+1])*w11 + 32768) >> 16)
				dRow[dOff+2] = byte((int(r0[o0+2])*w00 + int(r0[o1+2])*w10 + int(r1[o0+2])*w01 + int(r1[o1+2])*w11 + 32768) >> 16)
				dRow[dOff+3] = 255
			}
		}
	}

	workers := min(runtime.GOMAXPROCS(0), 6)
	if workers <= 1 || (y1-y0) < 120 {
		runBand(y0, y1)
		return
	}
	step := max(16, (y1-y0)/workers)
	var wg sync.WaitGroup
	for y := y0; y < y1; y += step {
		end := min(y+step, y1)
		wg.Add(1)
		go func(s, e int) {
			defer wg.Done()
			runBand(s, e)
		}(y, end)
	}
	wg.Wait()
}

// blendAlphaRect paints a true translucent dark rounded overlay directly onto
// the top-down BGRA backbuffer so the UU-style HUD hovers cleanly over live video.
func blendAlphaRect(bits uintptr, bufW, bufH int, rc viewerRect, r, g, b byte, alpha uint8, borderR, borderG, borderB byte) {
	if bits == 0 || bufW <= 0 || bufH <= 0 {
		return
	}
	x0 := max(0, int(rc.Left))
	y0 := max(0, int(rc.Top))
	x1 := min(bufW, int(rc.Right))
	y1 := min(bufH, int(rc.Bottom))
	if x0 >= x1 || y0 >= y1 {
		return
	}
	pix := unsafe.Slice((*byte)(*(*unsafe.Pointer)(unsafe.Pointer(&bits))), bufW*bufH*4)
	a := int(alpha)
	invA := 255 - a
	for y := y0; y < y1; y++ {
		isBorderY := y == y0 || y == y1-1
		rowOff := y * bufW * 4
		for x := x0; x < x1; x++ {
			// Softly round the 4 outer corners (2px corner clip)
			dx := min(x-x0, x1-1-x)
			dy := min(y-y0, y1-1-y)
			if dx+dy < 2 {
				continue
			}
			off := rowOff + x*4
			if isBorderY || x == x0 || x == x1-1 || dx+dy == 2 {
				pix[off+0] = byte((int(borderB)*180 + int(pix[off+0])*75) >> 8)
				pix[off+1] = byte((int(borderG)*180 + int(pix[off+1])*75) >> 8)
				pix[off+2] = byte((int(borderR)*180 + int(pix[off+2])*75) >> 8)
				pix[off+3] = 255
				continue
			}
			pix[off+0] = byte((int(b)*a + int(pix[off+0])*invA) >> 8)
			pix[off+1] = byte((int(g)*a + int(pix[off+1])*invA) >> 8)
			pix[off+2] = byte((int(r)*a + int(pix[off+2])*invA) >> 8)
			pix[off+3] = 255
		}
	}
}

func (w *rdViewerWindow) paint(hdc uintptr) {
	var rc viewerRect
	procGetClientRect.Call(w.hwnd, uintptr(unsafe.Pointer(&rc)))
	cw, ch := int(rc.width()), int(rc.height())
	if cw <= 0 || ch <= 0 {
		return
	}
	if !w.ensureBackbuffer(hdc, cw, ch) {
		return
	}
	w.renderIntoDC(w.bbDC, w.bbBits, cw, ch)
	procBitBltV.Call(hdc, 0, 0, uintptr(cw), uintptr(ch), w.bbDC, 0, 0, 0x00CC0020)
	w.dirty = false
}

func (w *rdViewerWindow) renderIntoDC(dc uintptr, bits uintptr, cw, ch int) {
	const (
		dtSingleLine = 0x0020
		dtVCenter    = 0x0004
		dtCenter     = 0x0001
		dtLeft       = 0x0000
		dtRight      = 0x0002
		dtEndEllip   = 0x8000
		dtNoPrefix   = 0x0800
	)

	colBgCanvas := rgbColor(2, 6, 23)     // #020617
	colTabStrip := rgbColor(15, 23, 42)   // #0F172A
	colTabActive := rgbColor(30, 41, 59)  // #1E293B
	colTabHover := rgbColor(23, 33, 51)   // #172133
	colToolbar := rgbColor(30, 41, 59)    // #1E293B
	colBorder := rgbColor(51, 65, 85)     // #334155
	colBtnFill := rgbColor(51, 65, 85)    // #334155
	colBtnHover := rgbColor(71, 85, 105)  // #475569
	colBlue := rgbColor(59, 130, 246)     // #3B82F6
	colGreen := rgbColor(34, 197, 94)     // #22C55E
	colAmber := rgbColor(245, 158, 11)    // #F59E0B
	colRed := rgbColor(239, 68, 68)       // #EF4444
	colWhite := rgbColor(248, 250, 252)   // #F8FAFC
	colMuted := rgbColor(148, 163, 184)   // #94A3B8

	w.ensureFonts()
	fontUIBold := w.fontUIBold
	fontSmall := w.fontSmall
	fontMono := w.fontMono
	fontMonoBold := w.fontMonoBold

	chromeH := w.chromeHeight()
	videoArea := viewerRect{0, chromeH, int32(cw), int32(ch)}
	w.videoRect = videoArea
	act := w.activeTab()

	// 1. Render remote video frame into videoArea preserving exact aspect ratio.
	// Clear ONLY letterbox strips around the video rect (skipping the 95% of pixels
	// about to be overwritten by blitBGRAToBackbuffer) for maximum 120fps throughput.
	frameRendered := false
	if act != nil {
		frame := act.latestFrame()
		stats := act.stats()
		if frame != nil && frame.Width > 0 && frame.Height > 0 && len(frame.BGRA) >= frame.Width*frame.Height*4 {
			availW := float64(videoArea.width())
			availH := float64(videoArea.height())
			if availW > 0 && availH > 0 {
				scale := math.Min(availW/float64(frame.Width), availH/float64(frame.Height))
				dstW := max(1, int32(float64(frame.Width)*scale+0.5))
				dstH := max(1, int32(float64(frame.Height)*scale+0.5))
				dstX := videoArea.Left + (videoArea.width()-dstW)/2
				dstY := videoArea.Top + (videoArea.height()-dstH)/2
				w.videoRect = viewerRect{dstX, dstY, dstX + dstW, dstY + dstH}

				if bits != 0 {
					if dstY > videoArea.Top {
						fillCanvasRectPixels(bits, cw, ch, viewerRect{videoArea.Left, videoArea.Top, videoArea.Right, dstY})
					}
					if dstY+dstH < videoArea.Bottom {
						fillCanvasRectPixels(bits, cw, ch, viewerRect{videoArea.Left, dstY + dstH, videoArea.Right, videoArea.Bottom})
					}
					if dstX > videoArea.Left {
						fillCanvasRectPixels(bits, cw, ch, viewerRect{videoArea.Left, dstY, dstX, dstY + dstH})
					}
					if dstX+dstW < videoArea.Right {
						fillCanvasRectPixels(bits, cw, ch, viewerRect{dstX + dstW, dstY, videoArea.Right, dstY + dstH})
					}
				} else {
					fillSolid(dc, videoArea, colBgCanvas)
				}
				blitBGRAToBackbuffer(bits, cw, ch, int(dstX), int(dstY), int(dstW), int(dstH), frame.BGRA, frame.Width, frame.Height, frame.Stride)
				frameRendered = true
			}
		}
		if !frameRendered {
			if bits != 0 {
				fillCanvasRectPixels(bits, cw, ch, videoArea)
			} else {
				fillSolid(dc, videoArea, colBgCanvas)
			}
			msg := trf("正在连接 %s (%s) 并建立低延迟视频流…", "Connecting to %s (%s) and starting video stream…", act.peerName, act.peerIP)
			drawTextBox(dc, fontUIBold, msg, videoArea, colMuted, dtSingleLine|dtCenter|dtVCenter|dtNoPrefix)
		}

		if stats.SecureDesktop {
			banner := viewerRect{
				Left:   videoArea.Left + (videoArea.width()-w.dp(480))/2,
				Top:    videoArea.Top + (videoArea.height()-w.dp(54))/2,
				Right:  videoArea.Left + (videoArea.width()+w.dp(480))/2,
				Bottom: videoArea.Top + (videoArea.height()+w.dp(54))/2,
			}
			blendAlphaRect(bits, cw, ch, banner, 15, 23, 42, 225, 245, 158, 11)
			drawTextBox(dc, fontUIBold, tr("被控端处于锁屏或 UAC 安全桌面，退出后将自动恢复画面", "Host is on Lock Screen or UAC Secure Desktop — stream will resume automatically"), banner, colAmber, dtSingleLine|dtCenter|dtVCenter|dtNoPrefix)
		}

		// 2. Render UU-style Translucent Floating Network Telemetry HUD (Top-Right).
		w.paintHUD(dc, bits, cw, ch, videoArea, stats, fontMono, fontMonoBold, fontSmall)
	} else {
		if bits != 0 {
			fillCanvasRectPixels(bits, cw, ch, videoArea)
		} else {
			fillSolid(dc, videoArea, colBgCanvas)
		}
		w.hudRect = viewerRect{}
	}

	// 3. Render Browser-Style Top Tab Bar + Streaming Control Toolbar.
	w.tabHits = w.tabHits[:0]
	w.toolbarHits = w.toolbarHits[:0]
	if w.chromeVisible() {
		tabBarH := w.dp(rdTabBarHeightDP)
		toolBarH := w.dp(rdToolbarHeightDP)

		// Tab strip background
		fillSolid(dc, viewerRect{0, 0, int32(cw), tabBarH}, colTabStrip)
		// Toolbar background + hairline border
		fillSolid(dc, viewerRect{0, tabBarH, int32(cw), tabBarH + toolBarH}, colToolbar)
		fillSolid(dc, viewerRect{0, tabBarH + toolBarH - 1, int32(cw), tabBarH + toolBarH}, colBorder)

		// Draw tabs (Chrome/Edge style)
		nTabs := len(w.tabs)
		if nTabs > 0 {
			padL := w.dp(8)
			gap := w.dp(4)
			avail := int32(cw) - padL*2 - gap*int32(max(nTabs-1, 0))
			tabW := avail / int32(nTabs)
			if tabW > w.dp(rdTabMaxWidthDP) {
				tabW = w.dp(rdTabMaxWidthDP)
			}
			if tabW < w.dp(rdTabMinWidthDP) {
				tabW = w.dp(rdTabMinWidthDP)
			}

			curX := padL
			for i, tab := range w.tabs {
				isAct := i == w.activeIdx
				tabRc := viewerRect{curX, w.dp(5), curX + tabW, tabBarH}
				bg := colTabStrip
				if isAct {
					bg = colTabActive
				} else if i == w.hoverTabIdx {
					bg = colTabHover
				}
				fillSolid(dc, tabRc, bg)
				if isAct {
					fillSolid(dc, viewerRect{tabRc.Left, tabRc.Top, tabRc.Right, tabRc.Top + w.dp(2)}, colBlue)
				}

				st := tab.stats()
				dotCol := healthColor(st.RTTMs, st.PacketLossPct, colGreen, colAmber, colRed)
				drawDot(dc, tabRc.Left+w.dp(12), (tabRc.Top+tabRc.Bottom)/2, w.dp(4), dotCol)

				closeRc := viewerRect{tabRc.Right - w.dp(24), tabRc.Top + w.dp(6), tabRc.Right - w.dp(6), tabRc.Bottom - w.dp(6)}
				popRc := viewerRect{closeRc.Left - w.dp(22), tabRc.Top + w.dp(6), closeRc.Left - w.dp(4), tabRc.Bottom - w.dp(6)}

				titleRight := popRc.Left - w.dp(4)
				label := tab.peerName
				if st.RTTMs > 0 {
					label = fmt.Sprintf("%s  %.0fms", tab.peerName, st.RTTMs)
				}
				txtCol := colMuted
				txtFont := fontSmall
				if isAct {
					txtCol = colWhite
					txtFont = fontUIBold
				}
				drawTextBox(dc, txtFont, label, viewerRect{tabRc.Left + w.dp(22), tabRc.Top, titleRight, tabRc.Bottom}, txtCol, dtSingleLine|dtLeft|dtVCenter|dtEndEllip|dtNoPrefix)

				// Pop-out icon (↗) and Close icon (×)
				drawTextBox(dc, fontSmall, "↗", popRc, colMuted, dtSingleLine|dtCenter|dtVCenter|dtNoPrefix)
				drawTextBox(dc, fontSmall, "×", closeRc, colMuted, dtSingleLine|dtCenter|dtVCenter|dtNoPrefix)

				w.tabHits = append(w.tabHits, tabHitArea{
					tabIdx:   i,
					rect:     tabRc,
					popoutRc: popRc,
					closeRc:  closeRc,
				})
				curX += tabW + gap
			}

			// Drag hint on far right of tab strip when >1 tabs or standalone
			hintRight := int32(cw) - w.dp(12)
			if hintRight > curX+w.dp(150) {
				hint := tr("拖拽标签页向下可拆出独立窗口", "Drag any tab downward to pop out into a standalone window")
				drawTextBox(dc, fontSmall, hint, viewerRect{curX + w.dp(10), 0, hintRight, tabBarH}, colMuted, dtSingleLine|dtRight|dtVCenter|dtEndEllip|dtNoPrefix)
			}
		}

		// Draw streaming control toolbar
		if act != nil {
			st := act.stats()
			cfg := act.streamConfig()
			tbTop := tabBarH + w.dp(5)
			tbBot := tabBarH + toolBarH - w.dp(6)
			padX := w.dp(10)
			gap := w.dp(6)

			addBtn := func(id string, x, width int32, text string, fill, textCol uintptr) int32 {
				rc := viewerRect{x, tbTop, x + width, tbBot}
				if w.hoverBtnID == id && fill == colBtnFill {
					fill = colBtnHover
				}
				drawRoundPill(dc, rc, w.dp(8), fill, colBorder)
				drawTextBox(dc, fontSmall, text, rc, textCol, dtSingleLine|dtCenter|dtVCenter|dtNoPrefix)
				w.toolbarHits = append(w.toolbarHits, toolbarButtonHit{id: id, rect: rc})
				return x + width + gap
			}

			x := padX
			// Mode toggle: Controlling vs View-Only
			if cfg.ViewOnly {
				x = addBtn("mode", x, w.dp(82), tr("👁 仅观看", "👁 View Only"), rgbColor(120, 53, 15), colAmber)
			} else {
				x = addBtn("mode", x, w.dp(82), tr("🖱 控制中", "🖱 Control"), rgbColor(30, 58, 138), colWhite)
			}

			// Resolution selector pill
			qualText := fmt.Sprintf("%s: %s ▾", tr("画质", "Quality"), qualityLabel(cfg.Quality))
			x = addBtn("quality", x, w.dp(118), qualText, colBtnFill, colWhite)

			// FPS selector pill (shows host ceiling adaptation!)
			fpsText := fmt.Sprintf("%s: %s ▾", tr("帧率", "FPS"), fpsLabel(cfg.FPS, st.TargetFPS, st.HostMaxFPS, st.FPSClamped))
			x = addBtn("fps", x, w.dp(146), fpsText, colBtnFill, colWhite)

			// Special keys menu
			x = addBtn("keys", x, w.dp(86), tr("⌨ 快捷键 ▾", "⌨ Keys ▾"), colBtnFill, colWhite)

			// Right-aligned toolbar actions
			rx := int32(cw) - padX
			addRightBtn := func(id string, width int32, text string, fill, textCol uintptr) {
				rx -= width
				rc := viewerRect{rx, tbTop, rx + width, tbBot}
				if w.hoverBtnID == id && fill == colBtnFill {
					fill = colBtnHover
				}
				drawRoundPill(dc, rc, w.dp(8), fill, colBorder)
				drawTextBox(dc, fontSmall, text, rc, textCol, dtSingleLine|dtCenter|dtVCenter|dtNoPrefix)
				w.toolbarHits = append(w.toolbarHits, toolbarButtonHit{id: id, rect: rc})
				rx -= gap
			}

			addRightBtn("disconnect", w.dp(68), tr("断开", "End"), rgbColor(153, 27, 27), colWhite)

			fsLabel := tr("⛶ 全屏", "⛶ Full")
			if w.fullscreen {
				fsLabel = tr("⛶ 退出", "⛶ Exit")
			}
			addRightBtn("fullscreen", w.dp(74), fsLabel, colBtnFill, colWhite)

			// Pop-out or Dock-back button depending on window state
			if len(w.tabs) > 1 {
				addRightBtn("popout", w.dp(84), tr("↗ 拆出窗口", "↗ Pop Out"), colBtnFill, colWhite)
			} else if w.mgr != nil && w.mgr.anotherWindow(w) != nil {
				addRightBtn("dock", w.dp(84), tr("↙ 合并标签", "↙ Dock Tab"), colBtnFill, colWhite)
			} else {
				addRightBtn("popout", w.dp(84), tr("↗ 独立窗口", "↗ Window"), colBtnFill, colMuted)
			}

			hudLbl := tr("📊 监控", "📊 HUD")
			hudFill := colBtnFill
			if w.hudMode != rdHudModeHidden {
				hudFill = rgbColor(29, 78, 216)
			}
			addRightBtn("hud", w.dp(74), hudLbl, hudFill, colWhite)

			// If space remains in center, display live peer IP & native resolution badge
			if rx > x+w.dp(120) && st.Width > 0 && st.Height > 0 {
				info := fmt.Sprintf("%s · %dx%d · %s", act.peerIP, st.Width, st.Height, st.Codec)
				drawTextBox(dc, fontMono, info, viewerRect{x + w.dp(4), tbTop, rx - w.dp(6), tbBot}, colMuted, dtSingleLine|dtLeft|dtVCenter|dtEndEllip|dtNoPrefix)
			}
		}
	}
}

func (w *rdViewerWindow) paintHUD(
	dc uintptr,
	bits uintptr,
	cw, ch int,
	videoArea viewerRect,
	st remotedesktop.SessionStats,
	fontMono, fontMonoBold, fontSmall uintptr,
) {
	if w.hudMode == rdHudModeHidden || videoArea.width() < w.dp(240) || videoArea.height() < w.dp(80) {
		w.hudRect = viewerRect{}
		return
	}
	const (
		dtSingleLine = 0x0020
		dtVCenter    = 0x0004
		dtLeft       = 0x0000
		dtRight      = 0x0002
		dtNoPrefix   = 0x0800
	)
	colWhite := rgbColor(248, 250, 252)
	colMuted := rgbColor(148, 163, 184)
	colGreen := rgbColor(34, 197, 94)
	colAmber := rgbColor(245, 158, 11)
	colRed := rgbColor(239, 68, 68)
	colSky := rgbColor(56, 189, 248)

	dotCol := healthColor(st.RTTMs, st.PacketLossPct, colGreen, colAmber, colRed)
	pathText := localizedNetworkPath(st.NetworkPath)
	rateText := formatStreamBitrate(st.BitrateBPS)
	pingText := fmt.Sprintf("%.0fms", st.RTTMs)
	if st.RTTMs > 0 && st.RTTMs < 10 {
		pingText = fmt.Sprintf("%.1fms", st.RTTMs)
	}
	fpsTarget := st.TargetFPS
	if fpsTarget <= 0 {
		fpsTarget = 60
	}

	margin := w.dp(12)
	if w.hudMode == rdHudModeCompact {
		pillW := w.dp(410)
		pillH := w.dp(28)
		rc := viewerRect{
			Left:   videoArea.Right - margin - pillW,
			Top:    videoArea.Top + margin,
			Right:  videoArea.Right - margin,
			Bottom: videoArea.Top + margin + pillH,
		}
		if rc.Left < videoArea.Left+margin {
			rc.Left = videoArea.Left + margin
		}
		w.hudRect = rc
		blendAlphaRect(bits, cw, ch, rc, 15, 23, 42, 212, 100, 116, 139)
		drawDot(dc, rc.Left+w.dp(12), (rc.Top+rc.Bottom)/2, w.dp(4), dotCol)
		summary := fmt.Sprintf("%s  |  Ping %s  |  %s  |  %.0f/%d FPS  |  %s %.1f%%",
			pathText, pingText, rateText, st.CurrentFPS, fpsTarget, tr("丢包", "Loss"), st.PacketLossPct)
		drawTextBox(dc, fontMono, summary, viewerRect{rc.Left + w.dp(22), rc.Top, rc.Right - w.dp(8), rc.Bottom}, colWhite, dtSingleLine|dtLeft|dtVCenter|dtNoPrefix)
		return
	}

	// Detailed HUD Card (UU-style live telemetry overlay)
	cardW := w.dp(296)
	rowH := w.dp(20)
	cardH := w.dp(34) + rowH*6 + w.dp(12)
	rc := viewerRect{
		Left:   videoArea.Right - margin - cardW,
		Top:    videoArea.Top + margin,
		Right:  videoArea.Right - margin,
		Bottom: videoArea.Top + margin + cardH,
	}
	if rc.Left < videoArea.Left+margin {
		rc.Left = videoArea.Left + margin
	}
	w.hudRect = rc
	blendAlphaRect(bits, cw, ch, rc, 15, 23, 42, 224, 100, 116, 139)

	// Header row
	hdrRc := viewerRect{rc.Left + w.dp(12), rc.Top + w.dp(6), rc.Right - w.dp(12), rc.Top + w.dp(28)}
	drawDot(dc, hdrRc.Left+w.dp(4), (hdrRc.Top+hdrRc.Bottom)/2, w.dp(4), dotCol)
	drawTextBox(dc, fontMonoBold, tr("网络与串流监控", "Network & Stream HUD"), viewerRect{hdrRc.Left + w.dp(14), hdrRc.Top, hdrRc.Right - w.dp(80), hdrRc.Bottom}, colWhite, dtSingleLine|dtLeft|dtVCenter|dtNoPrefix)
	pathCol := colGreen
	if strings.Contains(strings.ToLower(st.NetworkPath), "relay") {
		pathCol = colAmber
	}
	drawTextBox(dc, fontMonoBold, pathText, hdrRc, pathCol, dtSingleLine|dtRight|dtVCenter|dtNoPrefix)

	// Divider
	fillSolid(dc, viewerRect{rc.Left + w.dp(10), rc.Top + w.dp(30), rc.Right - w.dp(10), rc.Top + w.dp(31)}, rgbColor(51, 65, 85))

	y := rc.Top + w.dp(35)
	drawRow := func(label, val string, valCol uintptr) {
		rRc := viewerRect{rc.Left + w.dp(12), y, rc.Right - w.dp(12), y + rowH}
		drawTextBox(dc, fontSmall, label, rRc, colMuted, dtSingleLine|dtLeft|dtVCenter|dtNoPrefix)
		drawTextBox(dc, fontMonoBold, val, rRc, valCol, dtSingleLine|dtRight|dtVCenter|dtNoPrefix)
		y += rowH
	}

	pingCol := healthColor(st.RTTMs, 0, colGreen, colAmber, colRed)
	lossCol := healthColor(0, st.PacketLossPct, colGreen, colAmber, colRed)
	drawRow(tr("Ping 延迟", "Ping RTT"), pingText, pingCol)
	drawRow(tr("传输速率", "Throughput"), fmt.Sprintf("%s (%s)", rateText, formatBytesPerSec(st.BytesPerSec)), colSky)
	fpsVal := fmt.Sprintf("%.0f / %d FPS", st.CurrentFPS, fpsTarget)
	if st.HostMaxFPS > 0 {
		fpsVal = fmt.Sprintf("%.0f / %d FPS (%dHz)", st.CurrentFPS, fpsTarget, st.HostMaxFPS)
	}
	drawRow(tr("当前帧数", "Frame Rate"), fpsVal, colWhite)
	drawRow(tr("丢包率", "Packet Loss"), fmt.Sprintf("%.1f%% (NACK %d)", st.PacketLossPct, st.NACKCount), lossCol)

	resVal := fmt.Sprintf("%dx%d", st.Width, st.Height)
	if st.NativeWidth > 0 && (st.NativeWidth != st.Width || st.NativeHeight != st.Height) {
		resVal = fmt.Sprintf("%dx%d (%s %dx%d)", st.Width, st.Height, tr("原", "Src"), st.NativeWidth, st.NativeHeight)
	}
	drawRow(tr("画面分辨率", "Resolution"), resVal, colWhite)

	codecVal := st.Codec
	if st.CaptureMode != "" {
		codecVal = fmt.Sprintf("%s · %s", st.Codec, st.CaptureMode)
	}
	if st.EncodeMs > 0 || st.DecodeMs > 0 {
		codecVal = fmt.Sprintf("%s (%.1f/%.1fms)", st.Codec, st.EncodeMs, st.DecodeMs)
	}
	drawRow(tr("编解码", "Codec"), codecVal, colMuted)
}

func healthColor(rttMs, lossPct float64, good, warn, bad uintptr) uintptr {
	if lossPct >= 5.0 || rttMs >= 140.0 {
		return bad
	}
	if lossPct >= 1.5 || rttMs >= 60.0 {
		return warn
	}
	return good
}

func localizedNetworkPath(path string) string {
	low := strings.ToLower(strings.TrimSpace(path))
	switch {
	case strings.Contains(low, "direct"):
		return tr("P2P 直连", "P2P Direct")
	case strings.Contains(low, "relay"):
		return tr("服务端中继", "Server Relay")
	default:
		return tr("虚拟局域网", "Virtual LAN")
	}
}

func qualityLabel(q remotedesktop.QualityPreset) string {
	switch remotedesktop.NormalizeQualityPreset(string(q)) {
	case remotedesktop.Quality360p:
		return "360p"
	case remotedesktop.Quality480p:
		return "480p"
	case remotedesktop.Quality720p:
		return "720p"
	case remotedesktop.Quality1080p:
		return "1080p"
	case remotedesktop.QualityNative:
		return tr("原画", "Native")
	default:
		return "1080p"
	}
}

func fpsLabel(reqFPS, effFPS, hostMaxFPS int, clamped bool) string {
	if reqFPS == remotedesktop.FPSMax {
		if hostMaxFPS > 0 {
			return fmt.Sprintf("%s(%dHz)", tr("最高", "Max"), hostMaxFPS)
		}
		return tr("最高(自动)", "Max(Auto)")
	}
	if clamped && effFPS > 0 {
		return fmt.Sprintf("%dfps→%dHz", reqFPS, effFPS)
	}
	return fmt.Sprintf("%dfps", reqFPS)
}

func formatStreamBitrate(bps int64) string {
	if bps < 0 {
		bps = 0
	}
	if bps >= 1_000_000 {
		return fmt.Sprintf("%.2f Mbps", float64(bps)/1_000_000.0)
	}
	return fmt.Sprintf("%.0f Kbps", float64(bps)/1000.0)
}

func formatBytesPerSec(b int64) string {
	if b < 0 {
		b = 0
	}
	if b >= 1024*1024 {
		return fmt.Sprintf("%.2f MB/s", float64(b)/(1024.0*1024.0))
	}
	return fmt.Sprintf("%.0f KB/s", float64(b)/1024.0)
}

// --- Popup Menus for Resolution, FPS, and Special Keys ---

func (w *rdViewerWindow) showQualityMenu(anchor viewerRect) {
	act := w.activeTab()
	if act == nil {
		return
	}
	cur := act.streamConfig().Quality
	st := act.stats()
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	nativeHint := tr("原画 (与被控端一致)", "Native (Original)")
	if st.NativeWidth > 0 && st.NativeHeight > 0 {
		nativeHint = fmt.Sprintf("%s (%dx%d)", tr("原画", "Native"), st.NativeWidth, st.NativeHeight)
	}
	items := []struct {
		id     uintptr
		preset remotedesktop.QualityPreset
		label  string
	}{
		{cmdQual360, remotedesktop.Quality360p, tr("360p · 省流流畅", "360p · Ultra Smooth")},
		{cmdQual480, remotedesktop.Quality480p, tr("480p · 标清", "480p · Standard")},
		{cmdQual720, remotedesktop.Quality720p, tr("720p · 高清", "720p · HD")},
		{cmdQual1080, remotedesktop.Quality1080p, tr("1080p · 超清", "1080p · Full HD")},
		{cmdQualNat, remotedesktop.QualityNative, nativeHint},
	}
	for _, it := range items {
		flags := uintptr(0) // MF_STRING
		if cur == it.preset {
			flags |= 0x0008 // MF_CHECKED
		}
		procAppendMenuW.Call(hMenu, flags, it.id, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(it.label))))
	}
	pt := viewerPoint{X: anchor.Left, Y: anchor.Bottom}
	procClientToScreen.Call(w.hwnd, uintptr(unsafe.Pointer(&pt)))
	cmd, _, _ := procTrackPopupMenu.Call(hMenu, 0x0100|0x0002, uintptr(pt.X), uintptr(pt.Y), 0, w.hwnd, 0) // TPM_RETURNCMD | TPM_RIGHTBUTTON
	for _, it := range items {
		if cmd == it.id {
			cfg := act.streamConfig()
			cfg.Quality = it.preset
			if act.session != nil {
				_ = act.session.UpdateStreamConfig(cfg)
			} else {
				act.previewStats.Quality = it.preset
			}
			w.markDirty()
			return
		}
	}
}

func (w *rdViewerWindow) showFPSMenu(anchor viewerRect) {
	act := w.activeTab()
	if act == nil {
		return
	}
	cur := act.streamConfig().FPS
	st := act.stats()
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	maxHint := tr("最高 · 自动适配被控端最高帧率", "Max · Auto-adapt to host max Hz")
	if st.HostMaxFPS > 0 {
		maxHint = fmt.Sprintf("%s (%dHz)", tr("最高 · 自动适配被控端", "Max · Host Ceiling"), st.HostMaxFPS)
	}
	items := []struct {
		id    uintptr
		fps   int
		label string
	}{
		{cmdFPS30, remotedesktop.FPS30, "30 fps"},
		{cmdFPS60, remotedesktop.FPS60, "60 fps"},
		{cmdFPS90, remotedesktop.FPS90, "90 fps"},
		{cmdFPS120, remotedesktop.FPS120, "120 fps"},
		{cmdFPSMax, remotedesktop.FPSMax, maxHint},
	}
	for _, it := range items {
		flags := uintptr(0)
		if cur == it.fps {
			flags |= 0x0008 // MF_CHECKED
		}
		procAppendMenuW.Call(hMenu, flags, it.id, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(it.label))))
	}
	pt := viewerPoint{X: anchor.Left, Y: anchor.Bottom}
	procClientToScreen.Call(w.hwnd, uintptr(unsafe.Pointer(&pt)))
	cmd, _, _ := procTrackPopupMenu.Call(hMenu, 0x0100|0x0002, uintptr(pt.X), uintptr(pt.Y), 0, w.hwnd, 0)
	for _, it := range items {
		if cmd == it.id {
			cfg := act.streamConfig()
			cfg.FPS = it.fps
			if act.session != nil {
				_ = act.session.UpdateStreamConfig(cfg)
			} else {
				act.previewStats.RequestedFPS = it.fps
			}
			w.markDirty()
			return
		}
	}
}

func (w *rdViewerWindow) showSpecialKeysMenu(anchor viewerRect) {
	act := w.activeTab()
	if act == nil || act.session == nil {
		return
	}
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	procAppendMenuW.Call(hMenu, 0, cmdKeyWin, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(tr("发送 Win 键", "Send Windows Key")))))
	procAppendMenuW.Call(hMenu, 0, cmdKeyAltTab, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(tr("发送 Alt + Tab", "Send Alt + Tab")))))
	procAppendMenuW.Call(hMenu, 0, cmdKeyTask, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(tr("发送 Ctrl + Shift + Esc (任务管理器)", "Send Ctrl + Shift + Esc (Task Manager)")))))
	procAppendMenuW.Call(hMenu, 0, cmdKeyRelAll, uintptr(unsafe.Pointer(windows.StringToUTF16Ptr(tr("释放所有卡住的按键", "Release All Keys")))))

	pt := viewerPoint{X: anchor.Left, Y: anchor.Bottom}
	procClientToScreen.Call(w.hwnd, uintptr(unsafe.Pointer(&pt)))
	cmd, _, _ := procTrackPopupMenu.Call(hMenu, 0x0100|0x0002, uintptr(pt.X), uintptr(pt.Y), 0, w.hwnd, 0)

	sendChord := func(vks ...uint16) {
		for _, vk := range vks {
			act.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputKeyDown, VKey: vk})
		}
		for i := len(vks) - 1; i >= 0; i-- {
			act.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputKeyUp, VKey: vks[i]})
		}
	}
	switch cmd {
	case cmdKeyWin:
		sendChord(0x5B) // VK_LWIN
	case cmdKeyAltTab:
		sendChord(0x12, 0x09) // VK_MENU + VK_TAB
	case cmdKeyTask:
		sendChord(0x11, 0x10, 0x1B) // VK_CONTROL + VK_SHIFT + VK_ESCAPE
	case cmdKeyRelAll:
		act.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputReleaseAll})
	}
}

func (w *rdViewerWindow) handleToolbarClick(id string, rc viewerRect) {
	act := w.activeTab()
	switch id {
	case "mode":
		if act != nil {
			cfg := act.streamConfig()
			cfg.ViewOnly = !cfg.ViewOnly
			if act.session != nil {
				_ = act.session.UpdateStreamConfig(cfg)
			} else {
				act.previewStats.ViewOnly = cfg.ViewOnly
			}
			w.markDirty()
		}
	case "quality":
		w.showQualityMenu(rc)
	case "fps":
		w.showFPSMenu(rc)
	case "keys":
		w.showSpecialKeysMenu(rc)
	case "hud":
		w.hudMode = (w.hudMode + 1) % 3
		w.markDirty()
	case "fullscreen":
		w.toggleFullscreen()
	case "popout":
		if act != nil && len(w.tabs) > 1 {
			w.mgr.detachTabToNewWindow(w, w.activeIdx, 0, 0)
		}
	case "dock":
		if dst := w.mgr.anotherWindow(w); dst != nil {
			w.mgr.dockWindowInto(w, dst)
		}
	case "disconnect":
		w.closeTabAt(w.activeIdx, true)
	}
}

func (w *rdViewerWindow) mapVideoPoint(x, y int32) (uint16, uint16, bool) {
	rc := w.videoRect
	if rc.width() <= 0 || rc.height() <= 0 || !rc.contains(x, y) {
		return 0, 0, false
	}
	nx := int64(x-rc.Left) * 65535 / int64(max(rc.width()-1, 1))
	ny := int64(y-rc.Top) * 65535 / int64(max(rc.height()-1, 1))
	if nx < 0 {
		nx = 0
	} else if nx > 65535 {
		nx = 65535
	}
	if ny < 0 {
		ny = 0
	} else if ny > 65535 {
		ny = 65535
	}
	return uint16(nx), uint16(ny), true
}

func lParamXY(lp uintptr) (int32, int32) {
	return int32(int16(lp & 0xFFFF)), int32(int16((lp >> 16) & 0xFFFF))
}

// --- Win32 Window Procedure ---

func rdViewerWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	globalViewerMgrMu.Lock()
	mgr := globalViewerMgr
	globalViewerMgrMu.Unlock()
	if mgr == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}
	w := mgr.windows[hwnd]
	if w == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}

	switch msg {
	case win.WM_ERASEBKGND:
		return 1

	case win.WM_PAINT:
		var ps viewerPaintStruct
		hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		if hdc != 0 {
			w.paint(hdc)
			procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		}
		return 0

	case win.WM_SIZE:
		w.markDirty()
		return 0

	case win.WM_TIMER:
		w.markDirty()
		return 0

	case win.WM_LBUTTONDOWN:
		x, y := lParamXY(lParam)
		// Clicking HUD toggles Compact <-> Detailed.
		if w.hudRect.contains(x, y) {
			if w.hudMode == rdHudModeCompact {
				w.hudMode = rdHudModeDetailed
			} else {
				w.hudMode = rdHudModeCompact
			}
			w.markDirty()
			return 0
		}
		// Check tab bar clicks & browser tear-off drag start.
		if w.chromeVisible() && y < w.dp(rdTabBarHeightDP) {
			for _, hit := range w.tabHits {
				if hit.closeRc.contains(x, y) {
					w.closeTabAt(hit.tabIdx, true)
					return 0
				}
				if hit.popoutRc.contains(x, y) {
					if len(w.tabs) > 1 {
						w.mgr.detachTabToNewWindow(w, hit.tabIdx, 0, 0)
					} else if dst := w.mgr.anotherWindow(w); dst != nil {
						w.mgr.dockWindowInto(w, dst)
					}
					return 0
				}
				if hit.rect.contains(x, y) {
					if w.activeIdx != hit.tabIdx {
						if prev := w.activeTab(); prev != nil && prev.session != nil {
							prev.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputReleaseAll})
						}
						w.activeIdx = hit.tabIdx
						w.updateTitle()
						w.markDirty()
					}
					w.draggingTab = true
					w.dragTabIdx = hit.tabIdx
					w.dragStartPt = viewerPoint{X: x, Y: y}
					w.dragCurPt = viewerPoint{X: x, Y: y}
					w.dragMoved = false
					procSetCapture.Call(hwnd)
					return 0
				}
			}
			return 0
		}
		// Check toolbar button clicks.
		if w.chromeVisible() && y < w.chromeHeight() {
			for _, btn := range w.toolbarHits {
				if btn.rect.contains(x, y) {
					w.handleToolbarClick(btn.id, btn.rect)
					return 0
				}
			}
			return 0
		}
		// Video canvas click -> forward remote mouse down.
		if act := w.activeTab(); act != nil && act.session != nil {
			if nx, ny, ok := w.mapVideoPoint(x, y); ok {
				act.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputMouseDown, Button: remotedesktop.MouseBtnLeft, X: nx, Y: ny})
			}
		}
		return 0

	case win.WM_LBUTTONUP:
		x, y := lParamXY(lParam)
		if w.draggingTab {
			procReleaseCapture.Call()
			dragIdx := w.dragTabIdx
			moved := w.dragMoved
			w.draggingTab = false
			w.dragTabIdx = -1
			w.dragMoved = false
			if moved {
				var pt viewerPoint
				procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
				if dst := w.mgr.findDockTarget(w, pt); dst != nil {
					if len(w.tabs) == 1 {
						w.mgr.dockWindowInto(w, dst)
					} else if dragIdx >= 0 && dragIdx < len(w.tabs) {
						entry := w.tabs[dragIdx]
						w.tabs = append(w.tabs[:dragIdx], w.tabs[dragIdx+1:]...)
						if w.activeIdx >= len(w.tabs) {
							w.activeIdx = len(w.tabs) - 1
						}
						dst.tabs = append(dst.tabs, entry)
						dst.activeIdx = len(dst.tabs) - 1
						w.mgr.bySession[entry.id] = dst
						w.updateTitle()
						w.markDirty()
						dst.updateTitle()
						dst.markDirty()
					}
					return 0
				}
			}
			return 0
		}
		if act := w.activeTab(); act != nil && act.session != nil {
			if nx, ny, ok := w.mapVideoPoint(x, y); ok {
				act.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputMouseUp, Button: remotedesktop.MouseBtnLeft, X: nx, Y: ny})
			}
		}
		return 0

	case win.WM_MOUSEMOVE:
		x, y := lParamXY(lParam)
		if !w.trackingMouse {
			var tme viewerTrackMouseEvent
			tme.cbSize = uint32(unsafe.Sizeof(tme))
			tme.dwFlags = 0x00000002 // TME_LEAVE
			tme.hwndTrack = hwnd
			procTrackMouseEvent.Call(uintptr(unsafe.Pointer(&tme)))
			w.trackingMouse = true
		}

		// Fullscreen auto-reveal top bar when cursor approaches top edge.
		if w.fullscreen {
			wantReveal := y <= w.dp(8) || (w.fsRevealChrome && y <= w.dp(rdTabBarHeightDP+rdToolbarHeightDP+12))
			if wantReveal != w.fsRevealChrome {
				w.fsRevealChrome = wantReveal
				w.markDirty()
			}
		}

		// Handle browser-style tab reordering & downward tear-off into standalone window!
		if w.draggingTab && w.dragTabIdx >= 0 && w.dragTabIdx < len(w.tabs) {
			w.dragCurPt = viewerPoint{X: x, Y: y}
			dy := y - w.dragStartPt.Y
			dx := x - w.dragStartPt.X
			if dy < 0 {
				dy = -dy
			}
			if dx < 0 {
				dx = -dx
			}
			if dx > w.dp(6) || dy > w.dp(6) {
				w.dragMoved = true
			}
			// Tear-off threshold: dragging tab vertically away from strip detaches live!
			if len(w.tabs) > 1 && (y > w.dp(rdTabBarHeightDP+rdTearOffThreshDP) || y < -w.dp(rdTearOffThreshDP)) {
				idx := w.dragTabIdx
				w.draggingTab = false
				w.dragTabIdx = -1
				w.dragMoved = false
				procReleaseCapture.Call()
				var screenPt viewerPoint
				procGetCursorPos.Call(uintptr(unsafe.Pointer(&screenPt)))
				w.mgr.detachTabToNewWindow(w, idx, screenPt.X, screenPt.Y)
				return 0
			}
			// Horizontal reorder within tab strip.
			for _, hit := range w.tabHits {
				if hit.tabIdx != w.dragTabIdx && x >= hit.rect.Left && x < hit.rect.Right {
					w.tabs[w.dragTabIdx], w.tabs[hit.tabIdx] = w.tabs[hit.tabIdx], w.tabs[w.dragTabIdx]
					w.dragTabIdx = hit.tabIdx
					w.activeIdx = hit.tabIdx
					w.markDirty()
					break
				}
			}
			return 0
		}

		// Update hover highlights for chrome buttons/tabs.
		if w.chromeVisible() && y < w.chromeHeight() {
			newHoverBtn := ""
			newHoverTab := -1
			for _, btn := range w.toolbarHits {
				if btn.rect.contains(x, y) {
					newHoverBtn = btn.id
					break
				}
			}
			for _, hit := range w.tabHits {
				if hit.rect.contains(x, y) {
					newHoverTab = hit.tabIdx
					break
				}
			}
			if newHoverBtn != w.hoverBtnID || newHoverTab != w.hoverTabIdx {
				w.hoverBtnID = newHoverBtn
				w.hoverTabIdx = newHoverTab
				w.markDirty()
			}
			return 0
		}
		if w.hoverBtnID != "" || w.hoverTabIdx != -1 {
			w.hoverBtnID = ""
			w.hoverTabIdx = -1
			w.markDirty()
		}

		if act := w.activeTab(); act != nil && act.session != nil {
			if nx, ny, ok := w.mapVideoPoint(x, y); ok {
				act.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputMouseMove, X: nx, Y: ny})
			}
		}
		return 0

	case win.WM_MOUSELEAVE:
		w.trackingMouse = false
		if w.hoverBtnID != "" || w.hoverTabIdx != -1 {
			w.hoverBtnID = ""
			w.hoverTabIdx = -1
			w.markDirty()
		}
		return 0

	case win.WM_RBUTTONDOWN, win.WM_RBUTTONUP, win.WM_MBUTTONDOWN, win.WM_MBUTTONUP, win.WM_XBUTTONDOWN, win.WM_XBUTTONUP:
		x, y := lParamXY(lParam)
		if act := w.activeTab(); act != nil && act.session != nil {
			if nx, ny, ok := w.mapVideoPoint(x, y); ok {
				var kind remotedesktop.InputKind
				var btn uint8
				switch msg {
				case win.WM_RBUTTONDOWN:
					kind, btn = remotedesktop.InputMouseDown, remotedesktop.MouseBtnRight
				case win.WM_RBUTTONUP:
					kind, btn = remotedesktop.InputMouseUp, remotedesktop.MouseBtnRight
				case win.WM_MBUTTONDOWN:
					kind, btn = remotedesktop.InputMouseDown, remotedesktop.MouseBtnMiddle
				case win.WM_MBUTTONUP:
					kind, btn = remotedesktop.InputMouseUp, remotedesktop.MouseBtnMiddle
				case win.WM_XBUTTONDOWN:
					kind = remotedesktop.InputMouseDown
					if (wParam>>16)&0xFFFF == 1 {
						btn = remotedesktop.MouseBtnX1
					} else {
						btn = remotedesktop.MouseBtnX2
					}
				case win.WM_XBUTTONUP:
					kind = remotedesktop.InputMouseUp
					if (wParam>>16)&0xFFFF == 1 {
						btn = remotedesktop.MouseBtnX1
					} else {
						btn = remotedesktop.MouseBtnX2
					}
				}
				act.session.SendInput(remotedesktop.InputEvent{Kind: kind, Button: btn, X: nx, Y: ny})
			}
		}
		return 0

	case win.WM_MOUSEWHEEL, 0x020E: // WM_MOUSEHWHEEL
		if act := w.activeTab(); act != nil && act.session != nil {
			delta := int16((wParam >> 16) & 0xFFFF)
			kind := remotedesktop.InputMouseWheel
			if msg == 0x020E {
				kind = remotedesktop.InputMouseHWheel
			}
			act.session.SendInput(remotedesktop.InputEvent{Kind: kind, Delta: delta})
		}
		return 0

	case win.WM_KEYDOWN, win.WM_SYSKEYDOWN:
		vk := uint16(wParam & 0xFFFF)
		// Local viewer shortcuts: F11 fullscreen, Ctrl+Shift+D HUD toggle.
		if vk == win.VK_F11 {
			w.toggleFullscreen()
			return 0
		}
		if vk == 'D' && win.GetKeyState(win.VK_CONTROL) < 0 && win.GetKeyState(win.VK_SHIFT) < 0 {
			w.hudMode = (w.hudMode + 1) % 3
			w.markDirty()
			return 0
		}
		if act := w.activeTab(); act != nil && act.session != nil {
			scan := int16((lParam >> 16) & 0xFF)
			var flags uint8
			if (lParam>>24)&1 != 0 {
				flags = 1
			}
			act.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputKeyDown, VKey: vk, Delta: scan, Flags: flags})
		}
		return 0

	case win.WM_KEYUP, win.WM_SYSKEYUP:
		vk := uint16(wParam & 0xFFFF)
		if vk == win.VK_F11 {
			return 0
		}
		if act := w.activeTab(); act != nil && act.session != nil {
			scan := int16((lParam >> 16) & 0xFF)
			var flags uint8
			if (lParam>>24)&1 != 0 {
				flags = 1
			}
			act.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputKeyUp, VKey: vk, Delta: scan, Flags: flags})
		}
		return 0

	case win.WM_KILLFOCUS:
		if act := w.activeTab(); act != nil && act.session != nil {
			act.session.SendInput(remotedesktop.InputEvent{Kind: remotedesktop.InputReleaseAll})
		}
		return 0

	case win.WM_CLOSE:
		// Disconnect all sessions owned by this window cleanly.
		for len(w.tabs) > 0 {
			entry := w.tabs[len(w.tabs)-1]
			w.tabs = w.tabs[:len(w.tabs)-1]
			if mgr.bySession[entry.id] == w {
				delete(mgr.bySession, entry.id)
			}
			if entry.session != nil {
				entry.session.SetCallbacks(nil, nil, nil)
				entry.session.Disconnect(remotedesktop.ReasonUserClosed)
			}
		}
		procDestroyWindow.Call(hwnd)
		return 0

	case win.WM_DESTROY:
		procKillTimer.Call(hwnd, 1)
		w.releaseFonts()
		w.releaseBackbuffer()
		delete(mgr.windows, hwnd)
		if mgr.primary == w {
			mgr.primary = nil
			for _, other := range mgr.windows {
				other.isPrimary = true
				mgr.primary = other
				break
			}
		}
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

// openPreviewMultiTabViewer opens a fixture-populated browser-style multi-tab
// remote desktop viewer window for UI preview / visual verification.
func (m *rdViewerManager) openPreviewMultiTabViewer(detailedHUD bool) {
	m.post(func() {
		makeMockScreen := func(w, h int, accentR, accentG, accentB byte) *remotedesktop.DecodedFrame {
			buf := make([]byte, w*h*4)
			for y := 0; y < h; y++ {
				for x := 0; x < w; x++ {
					off := (y*w + x) * 4
					// Modern dark desktop wallpaper gradient + mock app window
					bgR := byte(18 + (x*24)/w)
					bgG := byte(24 + (y*28)/h)
					bgB := byte(42 + ((x+y)*36)/(w+h))
					if y >= h-42 {
						// Windows-style taskbar
						bgR, bgG, bgB = 15, 23, 38
					} else if x >= 90 && x < w-280 && y >= 70 && y < h-90 {
						// Mock editor/dashboard window
						if y < 104 {
							bgR, bgG, bgB = accentR, accentG, accentB
						} else {
							bgR, bgG, bgB = 26, 32, 48
						}
					}
					buf[off+0] = bgB
					buf[off+1] = bgG
					buf[off+2] = bgR
					buf[off+3] = 255
				}
			}
			return &remotedesktop.DecodedFrame{
				FrameID: 120, Width: w, Height: h, Stride: w * 4, BGRA: buf, Codec: "H.264 (HW)",
			}
		}

		w := m.createViewerWindow(true, 100, 80, 1180, 740)
		if w == nil {
			return
		}
		if detailedHUD {
			w.hudMode = rdHudModeDetailed
		} else {
			w.hudMode = rdHudModeCompact
		}
		w.tabs = []*rdTabEntry{
			{
				id:           "rd-preview-1",
				peerName:     "DESKTOP-ALICE",
				peerIP:       "10.77.0.3",
				previewFrame: makeMockScreen(1280, 720, 37, 99, 235),
				previewStats: remotedesktop.SessionStats{
					RTTMs:         11.4,
					BitrateBPS:    9_420_000,
					BytesPerSec:   1_177_500,
					CurrentFPS:    119,
					TargetFPS:     120,
					RequestedFPS:  120,
					HostMaxFPS:    180,
					PacketLossPct: 0.0,
					NACKCount:     0,
					Width:         1920,
					Height:        1080,
					NativeWidth:   2560,
					NativeHeight:  1440,
					Quality:       remotedesktop.Quality1080p,
					Codec:         "H.264 (HW)",
					CaptureMode:   "DXGI",
					EncodeMs:      1.4,
					DecodeMs:      1.1,
					NetworkPath:   "direct UDP",
				},
			},
			{
				id:           "rd-preview-2",
				peerName:     "WORKSTATION-STUDIO",
				peerIP:       "10.77.0.5",
				previewFrame: makeMockScreen(1280, 720, 16, 185, 129),
				previewStats: remotedesktop.SessionStats{
					RTTMs:         28.2,
					BitrateBPS:    4_850_000,
					BytesPerSec:   606_250,
					CurrentFPS:    60,
					TargetFPS:     60,
					RequestedFPS:  remotedesktop.FPSMax,
					HostMaxFPS:    60,
					PacketLossPct: 0.2,
					NACKCount:     2,
					Width:         1280,
					Height:        720,
					NativeWidth:   1920,
					NativeHeight:  1080,
					Quality:       remotedesktop.Quality720p,
					Codec:         "H.264 (HW)",
					CaptureMode:   "DXGI",
					EncodeMs:      2.1,
					DecodeMs:      1.5,
					NetworkPath:   "relay TCP/TLS",
				},
			},
		}
		w.activeIdx = 0
		m.bySession["rd-preview-1"] = w
		m.bySession["rd-preview-2"] = w
		w.updateTitle()
		w.markDirty()
		procShowWindow.Call(w.hwnd, win.SW_SHOW)
		procSetForegroundWindow.Call(w.hwnd)
	})
}
