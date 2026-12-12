//go:build windows

package main

import (
	"fmt"
	"math"
	"sync"
	"syscall"
	"unsafe"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"github.com/private-radminlan/lanmesh/core"
	"golang.org/x/sys/windows"
)

// Palette tokens matching the flagship TLAN desktop design system.
var (
	colCanvas       = walk.RGB(244, 248, 255)
	colSurface      = walk.RGB(255, 255, 255)
	colSurfaceAlt   = walk.RGB(241, 246, 254)
	colBorder       = walk.RGB(209, 223, 245)
	colBorderStrong = walk.RGB(168, 192, 232)
	colInk          = walk.RGB(11, 21, 40)
	colMuted        = walk.RGB(82, 103, 138)

	colBlue        = walk.RGB(37, 99, 235)
	colBlueDeep    = walk.RGB(29, 78, 216)
	colBlueHover   = walk.RGB(59, 130, 246)
	colBlueSoft    = walk.RGB(235, 244, 255)
	colBlueBorder  = walk.RGB(56, 189, 248)
	colHeroTop     = walk.RGB(7, 16, 34)
	colHeroBot     = walk.RGB(16, 36, 76)
	colHeroCard    = walk.RGB(12, 24, 50)
	colHeroLine    = walk.RGB(30, 58, 110)
	colHeroText    = walk.RGB(240, 246, 255)
	colHeroMuted   = walk.RGB(148, 174, 214)
	colSuccess     = walk.RGB(16, 185, 129)
	colSuccessSoft = walk.RGB(236, 253, 245)
	colSuccessDeep = walk.RGB(5, 150, 105)
	colDanger      = walk.RGB(220, 38, 38)
	colDangerHover = walk.RGB(239, 68, 68)
	colDangerDeep  = walk.RGB(185, 28, 28)
	colDangerSoft  = walk.RGB(254, 242, 242)
)

// Minimal Win32 GDI+ wrapper for crisp anti-aliased custom installer surfaces.
var (
	gdipDLL         = windows.NewLazySystemDLL("gdiplus.dll")
	gpStartup       = gdipDLL.NewProc("GdiplusStartup")
	gpShutdown      = gdipDLL.NewProc("GdiplusShutdown")
	gpFromDC        = gdipDLL.NewProc("GdipCreateFromHDC")
	gpDeleteGfx     = gdipDLL.NewProc("GdipDeleteGraphics")
	gpSmoothing     = gdipDLL.NewProc("GdipSetSmoothingMode")
	gpSolidBrush    = gdipDLL.NewProc("GdipCreateSolidFill")
	gpLineBrush     = gdipDLL.NewProc("GdipCreateLineBrushI")
	gpDeleteBrush   = gdipDLL.NewProc("GdipDeleteBrush")
	gpPen           = gdipDLL.NewProc("GdipCreatePen1")
	gpDeletePen     = gdipDLL.NewProc("GdipDeletePen")
	gpStartCap      = gdipDLL.NewProc("GdipSetPenStartCap")
	gpEndCap        = gdipDLL.NewProc("GdipSetPenEndCap")
	gpSetDash       = gdipDLL.NewProc("GdipSetPenDashStyle")
	gpFillEllipse   = gdipDLL.NewProc("GdipFillEllipseI")
	gpDrawEllipse   = gdipDLL.NewProc("GdipDrawEllipseI")
	gpDrawLine      = gdipDLL.NewProc("GdipDrawLineI")
	gpCreatePath    = gdipDLL.NewProc("GdipCreatePath")
	gpAddArc        = gdipDLL.NewProc("GdipAddPathArcI")
	gpClosePath     = gdipDLL.NewProc("GdipClosePathFigure")
	gpDeletePath    = gdipDLL.NewProc("GdipDeletePath")
	gpFillPath      = gdipDLL.NewProc("GdipFillPath")
	gpDrawPath      = gdipDLL.NewProc("GdipDrawPath")
	gpFillRect      = gdipDLL.NewProc("GdipFillRectangleI")
	gpClear         = gdipDLL.NewProc("GdipGraphicsClear")

	gdi32DLL        = windows.NewLazySystemDLL("gdi32.dll")
	procCreateFontW = gdi32DLL.NewProc("CreateFontW")
	user32DLL       = windows.NewLazySystemDLL("user32.dll")
	procDrawTextW   = user32DLL.NewProc("DrawTextW")
	comctl32DLL     = windows.NewLazySystemDLL("comctl32.dll")
	procSetSubclass = comctl32DLL.NewProc("SetWindowSubclass")
	procDefSubclass = comctl32DLL.NewProc("DefSubclassProc")

	gdipOnce  sync.Once
	gdipToken uintptr
	gdipErr   error

	btnRegistryMu sync.Mutex
	btnRegistry   = map[win.HWND]*modernButton{}
	btnSubclassCb = syscall.NewCallback(modernButtonSubclassProc)
)

func modernButtonSubclassProc(hwnd, msg, wParam, lParam, uIdSubclass, dwRefData uintptr) uintptr {
	h := win.HWND(hwnd)
	btnRegistryMu.Lock()
	b := btnRegistry[h]
	btnRegistryMu.Unlock()
	if b != nil {
		switch uint32(msg) {
		case win.WM_SETCURSOR:
			if b.enabled {
				if cur := win.LoadCursor(0, win.MAKEINTRESOURCE(win.IDC_HAND)); cur != 0 {
					win.SetCursor(cur)
					return 1
				}
			}
		case win.WM_MOUSELEAVE:
			if b.hovered || b.pressed {
				b.hovered = false
				b.pressed = false
				if b.widget != nil && !b.widget.IsDisposed() {
					_ = b.widget.Invalidate()
				}
			}
		case win.WM_NCDESTROY:
			btnRegistryMu.Lock()
			delete(btnRegistry, h)
			btnRegistryMu.Unlock()
		}
	}
	ret, _, _ := procDefSubclass.Call(hwnd, msg, wParam, lParam)
	return ret
}

func (b *modernButton) attachHoverSubclass() {
	if b == nil || b.widget == nil || b.widget.IsDisposed() {
		return
	}
	if procSetSubclass.Find() != nil || procDefSubclass.Find() != nil {
		return
	}
	h := b.widget.Handle()
	if h == 0 {
		return
	}
	btnRegistryMu.Lock()
	btnRegistry[h] = b
	btnRegistryMu.Unlock()
	_, _, _ = procSetSubclass.Call(uintptr(h), btnSubclassCb, 1, 0)
}

func initGDIPlus() error {
	gdipOnce.Do(func() {
		input := struct {
			Version        uint32
			DebugCallback  uintptr
			SuppressThread int32
			SuppressCodecs int32
		}{Version: 1}
		status, _, _ := gpStartup.Call(uintptr(unsafe.Pointer(&gdipToken)), uintptr(unsafe.Pointer(&input)), 0)
		if status != 0 {
			gdipErr = fmt.Errorf("gdiplus startup failed: %d", status)
		}
	})
	return gdipErr
}

func f32(v float32) uintptr { return uintptr(math.Float32bits(v)) }

func argb(c walk.Color, a uint8) uintptr {
	return uintptr(uint32(a)<<24 | uint32(c&255)<<16 | uint32(c&0xff00) | uint32(c>>16)&255)
}

type gpCanvas struct {
	g uintptr
}

func newGPCanvas(dc win.HDC) *gpCanvas {
	var g uintptr
	gpFromDC.Call(uintptr(dc), uintptr(unsafe.Pointer(&g)))
	if g != 0 {
		gpSmoothing.Call(g, 4) // SmoothingModeAntiAlias
	}
	return &gpCanvas{g: g}
}

func (c *gpCanvas) close() {
	if c.g != 0 {
		gpDeleteGfx.Call(c.g)
		c.g = 0
	}
}

func (c *gpCanvas) clear(col walk.Color) {
	if c.g != 0 {
		gpClear.Call(c.g, argb(col, 255))
	}
}

func (c *gpCanvas) roundPath(x, y, w, h, r int) uintptr {
	if w <= 0 || h <= 0 {
		return 0
	}
	var p uintptr
	gpCreatePath.Call(0, uintptr(unsafe.Pointer(&p)))
	if p == 0 {
		return 0
	}
	d := r * 2
	if d > w {
		d = w
	}
	if d > h {
		d = h
	}
	if d < 2 {
		d = 2
	}
	gpAddArc.Call(p, uintptr(x), uintptr(y), uintptr(d), uintptr(d), f32(180), f32(90))
	gpAddArc.Call(p, uintptr(x+w-d), uintptr(y), uintptr(d), uintptr(d), f32(270), f32(90))
	gpAddArc.Call(p, uintptr(x+w-d), uintptr(y+h-d), uintptr(d), uintptr(d), f32(0), f32(90))
	gpAddArc.Call(p, uintptr(x), uintptr(y+h-d), uintptr(d), uintptr(d), f32(90), f32(90))
	gpClosePath.Call(p)
	return p
}

func (c *gpCanvas) fillRounded(x, y, w, h, r int, fill walk.Color, alpha uint8, border *walk.Color, borderAlpha uint8) {
	p := c.roundPath(x, y, w, h, r)
	if p == 0 {
		return
	}
	defer gpDeletePath.Call(p)
	var b uintptr
	gpSolidBrush.Call(argb(fill, alpha), uintptr(unsafe.Pointer(&b)))
	if b != 0 {
		gpFillPath.Call(c.g, b, p)
		gpDeleteBrush.Call(b)
	}
	if border != nil {
		var pen uintptr
		gpPen.Call(argb(*border, borderAlpha), f32(1.0), 2, uintptr(unsafe.Pointer(&pen)))
		if pen != 0 {
			gpDrawPath.Call(c.g, pen, p)
			gpDeletePen.Call(pen)
		}
	}
}

func (c *gpCanvas) fillRoundedGradient(x, y, w, h, r int, topCol, botCol walk.Color, border *walk.Color, borderAlpha uint8) {
	p := c.roundPath(x, y, w, h, r)
	if p == 0 {
		return
	}
	defer gpDeletePath.Call(p)
	p1 := win.POINT{X: int32(x), Y: int32(y)}
	p2 := win.POINT{X: int32(x), Y: int32(y + h)}
	if p2.Y <= p1.Y {
		p2.Y = p1.Y + 1
	}
	var b uintptr
	gpLineBrush.Call(uintptr(unsafe.Pointer(&p1)), uintptr(unsafe.Pointer(&p2)), argb(topCol, 255), argb(botCol, 255), 3, uintptr(unsafe.Pointer(&b)))
	if b != 0 {
		gpFillPath.Call(c.g, b, p)
		gpDeleteBrush.Call(b)
	}
	if border != nil {
		var pen uintptr
		gpPen.Call(argb(*border, borderAlpha), f32(1.0), 2, uintptr(unsafe.Pointer(&pen)))
		if pen != 0 {
			gpDrawPath.Call(c.g, pen, p)
			gpDeletePen.Call(pen)
		}
	}
}

func (c *gpCanvas) fillRectGradient(x, y, w, h int, topCol, botCol walk.Color) {
	if w <= 0 || h <= 0 {
		return
	}
	p1 := win.POINT{X: int32(x), Y: int32(y)}
	p2 := win.POINT{X: int32(x), Y: int32(y + h)}
	if p2.Y <= p1.Y {
		p2.Y = p1.Y + 1
	}
	var b uintptr
	gpLineBrush.Call(uintptr(unsafe.Pointer(&p1)), uintptr(unsafe.Pointer(&p2)), argb(topCol, 255), argb(botCol, 255), 3, uintptr(unsafe.Pointer(&b)))
	if b != 0 {
		gpFillRect.Call(c.g, b, uintptr(x), uintptr(y), uintptr(w), uintptr(h))
		gpDeleteBrush.Call(b)
	}
}

func (c *gpCanvas) fillCircle(cx, cy, r int, col walk.Color, alpha uint8) {
	if r <= 0 || alpha == 0 {
		return
	}
	var b uintptr
	gpSolidBrush.Call(argb(col, alpha), uintptr(unsafe.Pointer(&b)))
	if b != 0 {
		gpFillEllipse.Call(c.g, b, uintptr(cx-r), uintptr(cy-r), uintptr(r*2), uintptr(r*2))
		gpDeleteBrush.Call(b)
	}
}

func (c *gpCanvas) strokeCircle(cx, cy, r int, col walk.Color, alpha uint8, width float32) {
	if r <= 0 || alpha == 0 {
		return
	}
	var pen uintptr
	gpPen.Call(argb(col, alpha), f32(width), 2, uintptr(unsafe.Pointer(&pen)))
	if pen != 0 {
		gpDrawEllipse.Call(c.g, pen, uintptr(cx-r), uintptr(cy-r), uintptr(r*2), uintptr(r*2))
		gpDeletePen.Call(pen)
	}
}

func (c *gpCanvas) drawLine(x1, y1, x2, y2 int, col walk.Color, alpha uint8, width float32, dashed bool) {
	var pen uintptr
	gpPen.Call(argb(col, alpha), f32(width), 2, uintptr(unsafe.Pointer(&pen)))
	if pen != 0 {
		gpStartCap.Call(pen, 2)
		gpEndCap.Call(pen, 2)
		if dashed {
			gpSetDash.Call(pen, 1) // DashStyleDash
		}
		gpDrawLine.Call(c.g, pen, uintptr(x1), uintptr(y1), uintptr(x2), uintptr(y2))
		gpDeletePen.Call(pen)
	}
}

// drawBrandEmblem renders the official TLAN blue squircle with T-mesh nodes.
func (c *gpCanvas) drawBrandEmblem(x, y, sz int) {
	if sz < 16 {
		return
	}
	rad := int(math.Round(float64(sz) * 0.24))
	brd := colBlueBorder
	c.fillRoundedGradient(x, y, sz, sz, rad, colBlueHover, colBlueDeep, &brd, 150)

	cx := x + sz/2
	topY := y + int(math.Round(float64(sz)*0.31))
	botY := y + int(math.Round(float64(sz)*0.72))
	span := int(math.Round(float64(sz) * 0.24))
	stroke := float32(math.Max(2.2, float64(sz)*0.115))
	nodeR := int(math.Max(3, math.Round(float64(sz)*0.105)))
	innerR := int(math.Max(1, math.Round(float64(sz)*0.05)))

	// Subtle halo ring behind T hub
	c.strokeCircle(cx, topY, int(math.Round(float64(sz)*0.17)), walk.RGB(255, 255, 255), 55, 1.2)
	// T strokes
	white := walk.RGB(255, 255, 255)
	c.drawLine(cx-span, topY, cx+span, topY, white, 255, stroke, false)
	c.drawLine(cx, topY, cx, botY, white, 255, stroke, false)
	// 3 hollow node circles
	for _, pt := range [][2]int{{cx - span, topY}, {cx + span, topY}, {cx, botY}} {
		c.fillCircle(pt[0], pt[1], nodeR, white, 255)
		c.fillCircle(pt[0], pt[1], innerR, colBlue, 255)
	}
}

func drawWinText(dc win.HDC, text string, rect win.RECT, color walk.Color, ptSize int, dpi int, bold bool, flags uint32) {
	if text == "" {
		return
	}
	if dpi <= 0 {
		dpi = 96
	}
	height := -int32(math.Round(float64(ptSize) * float64(dpi) / 72.0))
	weight := int32(400)
	if bold {
		weight = 700
	}
	facePtr, _ := syscall.UTF16PtrFromString("Segoe UI")
	hFont, _, _ := procCreateFontW.Call(
		uintptr(height), 0, 0, 0, uintptr(weight),
		0, 0, 0, win.DEFAULT_CHARSET, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(facePtr)),
	)
	if hFont == 0 {
		return
	}
	defer win.DeleteObject(win.HGDIOBJ(hFont))
	oldFont := win.SelectObject(dc, win.HGDIOBJ(hFont))
	defer win.SelectObject(dc, oldFont)
	oldMode := win.SetBkMode(dc, win.TRANSPARENT)
	defer win.SetBkMode(dc, oldMode)
	oldCol := win.SetTextColor(dc, win.COLORREF(color))
	defer win.SetTextColor(dc, oldCol)
	utf16, _ := syscall.UTF16FromString(text)
	if len(utf16) > 1 {
		procDrawTextW.Call(uintptr(dc), uintptr(unsafe.Pointer(&utf16[0])), uintptr(len(utf16)-1), uintptr(unsafe.Pointer(&rect)), uintptr(flags|win.DT_NOPREFIX))
	}
}

func drawBuffered(dc win.HDC, r win.RECT, fn func(mdc win.HDC, c *gpCanvas, w, h int)) error {
	w := int(r.Right - r.Left)
	h := int(r.Bottom - r.Top)
	if w <= 0 || h <= 0 {
		return nil
	}
	mdc := win.CreateCompatibleDC(dc)
	if mdc == 0 {
		c := newGPCanvas(dc)
		defer c.close()
		fn(dc, c, w, h)
		return nil
	}
	defer win.DeleteDC(mdc)
	bmp := win.CreateCompatibleBitmap(dc, int32(w), int32(h))
	if bmp == 0 {
		c := newGPCanvas(dc)
		defer c.close()
		fn(dc, c, w, h)
		return nil
	}
	defer win.DeleteObject(win.HGDIOBJ(bmp))
	old := win.SelectObject(mdc, win.HGDIOBJ(bmp))
	defer win.SelectObject(mdc, old)
	c := newGPCanvas(mdc)
	fn(mdc, c, w, h)
	c.close()
	win.BitBlt(dc, r.Left, r.Top, int32(w), int32(h), mdc, 0, 0, win.SRCCOPY)
	return nil
}

// paintHeroSidebar paints the deep aerospace left branding column of the installer.
func paintHeroSidebar(canvas *walk.Canvas, bounds walk.Rectangle, dpi int) error {
	scale := float64(dpi) / 96.0
	if scale < 1 {
		scale = 1
	}
	dp := func(v int) int { return int(math.Round(float64(v) * scale)) }
	r := win.RECT{Left: int32(bounds.X), Top: int32(bounds.Y), Right: int32(bounds.X + bounds.Width), Bottom: int32(bounds.Y + bounds.Height)}
	return drawBuffered(canvas.HDC(), r, func(mdc win.HDC, c *gpCanvas, w, h int) {
		c.clear(colHeroTop)
		c.fillRectGradient(-1, -1, w+2, h+2, colHeroTop, colHeroBot)
		// Subtle radial accent glow at top-left
		c.fillCircle(dp(44), dp(42), dp(125), colBlue, 38)
		c.fillCircle(w-dp(18), h-dp(60), dp(110), colBlueBorder, 24)
		// Faint aerospace grid
		step := dp(28)
		for gx := step; gx < w; gx += step {
			c.drawLine(gx, 0, gx, h, colBlueBorder, 14, 1.0, false)
		}
		for gy := step; gy < h; gy += step {
			c.drawLine(0, gy, w, gy, colBlueBorder, 14, 1.0, false)
		}
		// Right edge highlight divider
		c.drawLine(w-1, 0, w-1, h, colBlueBorder, 70, 1.0, false)

		// Brand header
		pad := dp(22)
		emblemSz := dp(44)
		c.drawBrandEmblem(pad, dp(24), emblemSz)
		drawWinText(mdc, "TLAN", win.RECT{Left: int32(pad + emblemSz + dp(12)), Top: int32(dp(23)), Right: int32(w - pad), Bottom: int32(dp(50))}, colHeroText, 16, dpi, true, win.DT_LEFT|win.DT_SINGLELINE)
		// Version pill
		pillX := pad + emblemSz + dp(12)
		pillY := dp(50)
		pillW := dp(max(62, 18+len(core.CurrentVersionTag)*7))
		if maxW := w - pillX - pad; maxW > dp(62) && pillW > maxW {
			pillW = maxW
		}
		pillH := dp(20)
		pBrd := colBlueBorder
		c.fillRounded(pillX, pillY, pillW, pillH, dp(10), colHeroCard, 220, &pBrd, 140)
		drawWinText(mdc, core.CurrentVersionTag, win.RECT{Left: int32(pillX), Top: int32(pillY), Right: int32(pillX + pillW), Bottom: int32(pillY + pillH)}, colBlueBorder, 8, dpi, true, win.DT_CENTER|win.DT_VCENTER|win.DT_SINGLELINE)

		// Mesh topology preview card
		cardX := pad
		cardY := dp(94)
		cardW := w - pad*2
		cardH := dp(138)
		cBrd := colHeroLine
		c.fillRounded(cardX, cardY, cardW, cardH, dp(11), colHeroCard, 230, &cBrd, 220)
		// Tactical corner ticks
		arm := dp(7)
		ins := dp(6)
		c.drawLine(cardX+ins, cardY+ins+arm, cardX+ins, cardY+ins, colBlueBorder, 150, 1.3, false)
		c.drawLine(cardX+ins, cardY+ins, cardX+ins+arm, cardY+ins, colBlueBorder, 150, 1.3, false)
		c.drawLine(cardX+cardW-ins-arm, cardY+ins, cardX+cardW-ins, cardY+ins, colBlueBorder, 150, 1.3, false)
		c.drawLine(cardX+cardW-ins, cardY+ins, cardX+cardW-ins, cardY+ins+arm, colBlueBorder, 150, 1.3, false)
		c.drawLine(cardX+ins, cardY+cardH-ins-arm, cardX+ins, cardY+cardH-ins, colBlueBorder, 150, 1.3, false)
		c.drawLine(cardX+ins, cardY+cardH-ins, cardX+ins+arm, cardY+cardH-ins, colBlueBorder, 150, 1.3, false)
		c.drawLine(cardX+cardW-ins-arm, cardY+cardH-ins, cardX+cardW-ins, cardY+cardH-ins, colBlueBorder, 150, 1.3, false)
		c.drawLine(cardX+cardW-ins, cardY+cardH-ins, cardX+cardW-ins, cardY+cardH-ins-arm, colBlueBorder, 150, 1.3, false)

		// Mesh nodes inside card
		mcx := cardX + cardW/2
		topNodeY := cardY + dp(26)
		hubY := cardY + dp(68)
		botY := cardY + dp(112)
		peerSpan := dp(54)

		c.strokeCircle(mcx, hubY, dp(36), colHeroLine, 160, 1.0)
		c.strokeCircle(mcx, hubY, dp(22), colBlue, 95, 1.0)
		c.drawLine(mcx, topNodeY, mcx, hubY, colBlueBorder, 210, 1.8, false)
		c.drawLine(mcx, hubY, mcx-peerSpan, botY, colBlueHover, 215, 1.8, false)
		c.drawLine(mcx, hubY, mcx, botY, colBlueHover, 215, 1.8, false)
		c.drawLine(mcx, hubY, mcx+peerSpan, botY, colBlueHover, 215, 1.8, false)
		c.drawLine(mcx-peerSpan, botY, mcx+peerSpan, botY, colSuccess, 160, 1.3, true)

		// Control node (top)
		c.fillCircle(mcx, topNodeY, dp(8), colHeroCard, 255)
		c.strokeCircle(mcx, topNodeY, dp(8), colBlueBorder, 240, 1.8)
		c.fillCircle(mcx, topNodeY, dp(3), colBlueBorder, 255)
		// Hub node (center)
		c.fillCircle(mcx, hubY, dp(13), colBlue, 75)
		c.fillCircle(mcx, hubY, dp(7), colBlueHover, 255)
		c.fillCircle(mcx, hubY, dp(3), walk.RGB(255, 255, 255), 255)
		// 3 Peer nodes (bottom)
		for _, px := range []int{mcx - peerSpan, mcx, mcx + peerSpan} {
			c.fillCircle(px, botY, dp(8), colHeroCard, 255)
			c.strokeCircle(px, botY, dp(8), colSuccess, 240, 1.8)
			c.fillCircle(px, botY, dp(3), colSuccess, 255)
		}

		// Feature highlight list
		feats := []struct {
			title string
			sub   string
			dot   walk.Color
		}{
			{
				tr3("私有加密虚拟局域网", "Private Encrypted LAN", "Частная зашифр. LAN"),
				tr3("WireGuard + Wintun 驱动集成", "WireGuard + Wintun bundled", "WireGuard + Wintun в комплекте"),
				colSuccess,
			},
			{
				tr3("P2P 直连 + 中继兜底", "P2P Direct + TLS Relay", "P2P прямое + релей TLS"),
				tr3("STUN 自动打洞与零断线切换", "Auto NAT traversal & failover", "Авто NAT-обход и резерв"),
				colBlueBorder,
			},
			{
				tr3("进程级 FRP 端口映射", "Built-in FRP Port Mapping", "Встроенный проброс FRP"),
				tr3("点选本地进程一键发布端口", "Expose local apps in one click", "Публикация портов в 1 клик"),
				walk.RGB(167, 139, 250),
			},
		}
		fy := cardY + cardH + dp(22)
		for _, f := range feats {
			c.fillCircle(pad+dp(5), fy+dp(7), dp(4), f.dot, 255)
			drawWinText(mdc, f.title, win.RECT{Left: int32(pad + dp(16)), Top: int32(fy - dp(2)), Right: int32(w - pad), Bottom: int32(fy + dp(18))}, colHeroText, 9, dpi, true, win.DT_LEFT|win.DT_SINGLELINE|win.DT_END_ELLIPSIS)
			drawWinText(mdc, f.sub, win.RECT{Left: int32(pad + dp(16)), Top: int32(fy + dp(16)), Right: int32(w - pad), Bottom: int32(fy + dp(34))}, colHeroMuted, 8, dpi, false, win.DT_LEFT|win.DT_SINGLELINE|win.DT_END_ELLIPSIS)
			fy += dp(46)
		}

		// Bottom footer badge
		c.drawLine(pad, h-dp(42), w-pad, h-dp(42), colHeroLine, 180, 1.0, false)
		drawWinText(mdc, tr3("Windows 10/11 (x64) · MIT 开源", "Windows 10/11 (x64) · MIT License", "Windows 10/11 (x64) · Лицензия MIT"),
			win.RECT{Left: int32(pad), Top: int32(h - dp(32)), Right: int32(w - pad), Bottom: int32(h - dp(12))},
			colHeroMuted, 8, dpi, false, win.DT_LEFT|win.DT_SINGLELINE)
	})
}

// paintProgressBar renders a smooth rounded gradient progress bar with percentage text.
func paintProgressBar(canvas *walk.Canvas, bounds walk.Rectangle, dpi int, pct int) error {
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	scale := float64(dpi) / 96.0
	if scale < 1 {
		scale = 1
	}
	dp := func(v int) int { return int(math.Round(float64(v) * scale)) }
	r := win.RECT{Left: int32(bounds.X), Top: int32(bounds.Y), Right: int32(bounds.X + bounds.Width), Bottom: int32(bounds.Y + bounds.Height)}
	return drawBuffered(canvas.HDC(), r, func(mdc win.HDC, c *gpCanvas, w, h int) {
		c.clear(colSurface)
		barH := dp(12)
		barY := (h - barH) / 2
		rad := barH / 2
		trackBrd := colBorder
		c.fillRounded(1, barY, w-2, barH, rad, colSurfaceAlt, 255, &trackBrd, 255)
		fillW := int(math.Round(float64(w-2) * float64(pct) / 100.0))
		if fillW > 0 {
			if fillW < barH {
				fillW = barH
			}
			if pct >= 100 {
				c.fillRoundedGradient(1, barY, fillW, barH, rad, colSuccess, colSuccessDeep, nil, 0)
			} else {
				c.fillRoundedGradient(1, barY, fillW, barH, rad, colBlueBorder, colBlue, nil, 0)
			}
		}
	})
}

// paintSuccessBadge renders a smooth emerald completion badge with vector checkmark.
func paintSuccessBadge(canvas *walk.Canvas, bounds walk.Rectangle, dpi int) error {
	r := win.RECT{Left: int32(bounds.X), Top: int32(bounds.Y), Right: int32(bounds.X + bounds.Width), Bottom: int32(bounds.Y + bounds.Height)}
	return drawBuffered(canvas.HDC(), r, func(mdc win.HDC, c *gpCanvas, w, h int) {
		c.clear(colSurface)
		sz := w
		if h < sz {
			sz = h
		}
		cx, cy := w/2, h/2
		c.fillCircle(cx, cy, sz/2-2, colSuccess, 36)
		c.fillCircle(cx, cy, int(float64(sz)*0.36), colSuccess, 255)
		// Checkmark vector lines
		x1 := cx - int(float64(sz)*0.14)
		y1 := cy + int(float64(sz)*0.01)
		x2 := cx - int(float64(sz)*0.03)
		y2 := cy + int(float64(sz)*0.12)
		x3 := cx + int(float64(sz)*0.16)
		y3 := cy - int(float64(sz)*0.11)
		white := walk.RGB(255, 255, 255)
		stroke := float32(math.Max(2.6, float64(sz)*0.065))
		c.drawLine(x1, y1, x2, y2, white, 255, stroke, false)
		c.drawLine(x2, y2, x3, y3, white, 255, stroke, false)
	})
}

// customButton creates a crisp GDI+ painted modern rounded button using a walk.CustomWidget.
type btnKind int

const (
	btnPrimary btnKind = iota
	btnSecondary
	btnDanger
)

type modernButton struct {
	widget  *walk.CustomWidget
	text    string
	kind    btnKind
	enabled bool
	hovered bool
	pressed bool
	onClick func()
}

func newModernButton(text string, kind btnKind, width, height int, onClick func()) (*modernButton, CustomWidget) {
	b := &modernButton{
		text:    text,
		kind:    kind,
		enabled: true,
		onClick: onClick,
	}
	cw := CustomWidget{
		AssignTo:            &b.widget,
		MinSize:             Size{Width: width, Height: height},
		MaxSize:             Size{Width: width, Height: height},
		ClearsBackground:    false,
		InvalidatesOnResize: true,
		Paint: func(canvas *walk.Canvas, updateBounds walk.Rectangle) error {
			return b.paint(canvas)
		},
		OnMouseMove: func(_, _ int, _ walk.MouseButton) {
			if !b.hovered && b.enabled {
				b.hovered = true
				_ = b.widget.Invalidate()
				var tme win.TRACKMOUSEEVENT
				tme.CbSize = uint32(unsafe.Sizeof(tme))
				tme.DwFlags = win.TME_LEAVE
				tme.HwndTrack = b.widget.Handle()
				win.TrackMouseEvent(&tme)
			}
		},
		OnMouseDown: func(_, _ int, button walk.MouseButton) {
			if button == walk.LeftButton && b.enabled {
				b.pressed = true
				_ = b.widget.Invalidate()
			}
		},
		OnMouseUp: func(x, y int, button walk.MouseButton) {
			wasPressed := b.pressed
			b.pressed = false
			if b.widget != nil {
				_ = b.widget.Invalidate()
			}
			if button == walk.LeftButton && wasPressed && b.enabled {
				bounds := b.widget.ClientBoundsPixels()
				if x >= 0 && y >= 0 && x <= bounds.Width && y <= bounds.Height && b.onClick != nil {
					b.onClick()
				}
			}
		},
	}
	return b, cw
}

func (b *modernButton) SetText(s string) {
	b.text = s
	if b.widget != nil && !b.widget.IsDisposed() {
		_ = b.widget.Invalidate()
	}
}

func (b *modernButton) SetEnabled(enabled bool) {
	b.enabled = enabled
	if !enabled {
		b.hovered = false
		b.pressed = false
	}
	if b.widget != nil && !b.widget.IsDisposed() {
		b.widget.SetEnabled(enabled)
		_ = b.widget.Invalidate()
	}
}

func (b *modernButton) SetVisible(visible bool) {
	if b.widget != nil && !b.widget.IsDisposed() {
		b.widget.SetVisible(visible)
	}
}

func (b *modernButton) paint(canvas *walk.Canvas) error {
	if b.widget == nil || b.widget.IsDisposed() {
		return nil
	}
	cb := b.widget.ClientBoundsPixels()
	dpi := b.widget.DPI()
	scale := float64(dpi) / 96.0
	if scale < 1 {
		scale = 1
	}
	rad := int(math.Round(8.0 * scale))
	r := win.RECT{Right: int32(cb.Width), Bottom: int32(cb.Height)}

	return drawBuffered(canvas.HDC(), r, func(mdc win.HDC, c *gpCanvas, w, h int) {
		parentBg := colSurface
		if p := b.widget.Parent(); p != nil {
			if sb, ok := p.Background().(*walk.SolidColorBrush); ok {
				parentBg = sb.Color()
			}
		}
		c.clear(parentBg)

		var textCol walk.Color
		switch b.kind {
		case btnPrimary:
			top, bot, brd := colBlueHover, colBlueDeep, colBlueDeep
			textCol = walk.RGB(255, 255, 255)
			if !b.enabled {
				top, bot, brd = walk.RGB(156, 184, 232), walk.RGB(142, 172, 224), walk.RGB(142, 172, 224)
			} else if b.pressed {
				top, bot = colBlueDeep, walk.RGB(23, 62, 178)
			} else if b.hovered {
				top, bot = walk.RGB(79, 146, 252), colBlue
			}
			c.fillRoundedGradient(1, 1, w-2, h-2, rad, top, bot, &brd, 220)
		case btnDanger:
			top, bot, brd := colDangerHover, colDangerDeep, colDangerDeep
			textCol = walk.RGB(255, 255, 255)
			if !b.enabled {
				top, bot, brd = walk.RGB(235, 168, 168), walk.RGB(224, 152, 152), walk.RGB(224, 152, 152)
			} else if b.pressed {
				top, bot = colDangerDeep, walk.RGB(153, 27, 27)
			} else if b.hovered {
				top, bot = walk.RGB(248, 113, 113), colDanger
			}
			c.fillRoundedGradient(1, 1, w-2, h-2, rad, top, bot, &brd, 220)
		default:
			fill, brd := colSurface, colBorderStrong
			textCol = colInk
			if !b.enabled {
				fill, brd, textCol = colSurfaceAlt, colBorder, colMuted
			} else if b.pressed {
				fill, brd = colBlueSoft, colBlue
			} else if b.hovered {
				fill, brd = colSurfaceAlt, colBlue
			}
			c.fillRounded(1, 1, w-2, h-2, rad, fill, 255, &brd, 255)
		}
		drawWinText(mdc, b.text, win.RECT{Left: 4, Top: 0, Right: int32(w - 4), Bottom: int32(h)}, textCol, 9, dpi, b.kind != btnSecondary, win.DT_CENTER|win.DT_VCENTER|win.DT_SINGLELINE|win.DT_END_ELLIPSIS)
	})
}

func centerWindowOnScreen(mw *walk.MainWindow) {
	if mw == nil || mw.IsDisposed() {
		return
	}
	sw := int(win.GetSystemMetrics(win.SM_CXSCREEN))
	sh := int(win.GetSystemMetrics(win.SM_CYSCREEN))
	b := mw.BoundsPixels()
	if sw > b.Width && sh > b.Height {
		_ = mw.SetBoundsPixels(walk.Rectangle{
			X:      (sw - b.Width) / 2,
			Y:      (sh - b.Height) / 2,
			Width:  b.Width,
			Height: b.Height,
		})
	}
}
