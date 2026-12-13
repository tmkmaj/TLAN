//go:build windows

package remotedesktop

import (
	"errors"
	"fmt"
	"runtime"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modGDI32RD             = windows.NewLazySystemDLL("gdi32.dll")
	procGetDC              = modUser32RD.NewProc("GetDC")
	procReleaseDC          = modUser32RD.NewProc("ReleaseDC")
	procOpenInputDesktop   = modUser32RD.NewProc("OpenInputDesktop")
	procSetThreadDesktop   = modUser32RD.NewProc("SetThreadDesktop")
	procCloseDesktop       = modUser32RD.NewProc("CloseDesktop")
	procCreateCompatibleDC = modGDI32RD.NewProc("CreateCompatibleDC")
	procDeleteDC           = modGDI32RD.NewProc("DeleteDC")
	procCreateDIBSection   = modGDI32RD.NewProc("CreateDIBSection")
	procSelectObject       = modGDI32RD.NewProc("SelectObject")
	procDeleteObject       = modGDI32RD.NewProc("DeleteObject")
	procBitBlt             = modGDI32RD.NewProc("BitBlt")
)

const (
	srccopy      = 0x00CC0020
	captureBlt   = 0x40000000
	dibRGBColors = 0
)

type winBitmapInfoHeader struct {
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

type winBitmapInfo struct {
	bmiHeader winBitmapInfoHeader
	bmiColors [3]uint32
}

type winPoint struct {
	x, y int32
}

// --- DXGI structs verified against dxgi1_2.h & d3d11.h ---

type dxgiOutduplPointerPosition struct {
	position winPoint
	visible  int32
}

type dxgiOutduplFrameInfo struct {
	lastPresentTime           int64
	lastMouseUpdateTime       int64
	accumulatedFrames         uint32
	rectsCoalesced            int32
	protectedContentMaskedOut int32
	pointerPosition           dxgiOutduplPointerPosition
	totalMetadataBufferSize   uint32
	pointerShapeBufferSize    uint32
}

type dxgiSampleDesc struct {
	count   uint32
	quality uint32
}

type d3d11Texture2DDesc struct {
	width          uint32
	height         uint32
	mipLevels      uint32
	arraySize      uint32
	format         uint32
	sampleDesc     dxgiSampleDesc
	usage          uint32
	bindFlags      uint32
	cpuAccessFlags uint32
	miscFlags      uint32
}

type d3d11MappedSubresource struct {
	pData      uintptr
	rowPitch   uint32
	depthPitch uint32
}

// HybridCapturer prefers DXGI Desktop Duplication (low-CPU GPU capture) and
// transparently falls back to GDI BitBlt if DXGI is unavailable (e.g. headless
// VM or non-WDDM session).
type HybridCapturer struct {
	mu     sync.Mutex
	dxgi   *DXGICapturer
	gdi    *GDICapturer
	closed bool
}

// NewHybridCapturer creates a DXGI-first capturer with automatic GDI fallback.
func NewHybridCapturer() (*HybridCapturer, error) {
	hc := &HybridCapturer{}
	if d, err := NewDXGICapturer(); err == nil {
		hc.dxgi = d
		return hc, nil
	}
	g, err := NewGDICapturer()
	if err != nil {
		return nil, err
	}
	hc.gdi = g
	return hc, nil
}

func (h *HybridCapturer) Mode() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dxgi != nil {
		return "DXGI"
	}
	return "GDI"
}

func (h *HybridCapturer) NativeSize() (int, int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.dxgi != nil {
		return h.dxgi.NativeSize()
	}
	if h.gdi != nil {
		return h.gdi.NativeSize()
	}
	d := QueryPrimaryDisplayInfo()
	return d.Width, d.Height
}

func (h *HybridCapturer) Capture(timeoutMs uint32) (*CapturedFrame, error) {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil, errors.New("capturer closed")
	}
	dxgi := h.dxgi
	gdi := h.gdi
	h.mu.Unlock()

	if dxgi != nil {
		frame, err := dxgi.Capture(timeoutMs)
		if err == nil {
			return frame, nil
		}
		// If DXGI fails permanently (e.g. session switched to headless), fall back to GDI.
		h.mu.Lock()
		if h.dxgi == dxgi {
			_ = dxgi.Close()
			h.dxgi = nil
			if h.gdi == nil {
				if g, gErr := NewGDICapturer(); gErr == nil {
					h.gdi = g
				}
			}
			gdi = h.gdi
		}
		h.mu.Unlock()
	}
	if gdi != nil {
		return gdi.Capture(timeoutMs)
	}
	return nil, errors.New("no screen capturer available")
}

func (h *HybridCapturer) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	var err1, err2 error
	if h.dxgi != nil {
		err1 = h.dxgi.Close()
		h.dxgi = nil
	}
	if h.gdi != nil {
		err2 = h.gdi.Close()
		h.gdi = nil
	}
	return errors.Join(err1, err2)
}

// DXGICapturer captures the primary desktop via IDXGIOutputDuplication on a
// dedicated COM-initialized OS thread.
type DXGICapturer struct {
	reqCh  chan dxgiReq
	doneCh chan struct{}
	width  int
	height int
}

type dxgiReq struct {
	close     bool
	timeoutMs uint32
	respCh    chan dxgiResp
}

type dxgiResp struct {
	frame *CapturedFrame
	err   error
}

// NewDXGICapturer initializes D3D11 + IDXGIOutputDuplication on a locked thread.
func NewDXGICapturer() (*DXGICapturer, error) {
	initCh := make(chan struct {
		w, h int
		err  error
	}, 1)
	c := &DXGICapturer{
		reqCh:  make(chan dxgiReq, 1),
		doneCh: make(chan struct{}),
	}
	go c.runThread(initCh)
	res := <-initCh
	if res.err != nil {
		return nil, res.err
	}
	c.width = res.w
	c.height = res.h
	return c, nil
}

func (c *DXGICapturer) Mode() string           { return "DXGI" }
func (c *DXGICapturer) NativeSize() (int, int) { return c.width, c.height }

func (c *DXGICapturer) Capture(timeoutMs uint32) (*CapturedFrame, error) {
	respCh := make(chan dxgiResp, 1)
	select {
	case c.reqCh <- dxgiReq{timeoutMs: timeoutMs, respCh: respCh}:
	case <-c.doneCh:
		return nil, errors.New("dxgi capturer closed")
	}
	select {
	case r := <-respCh:
		if r.frame != nil && r.frame.Width > 0 && r.frame.Height > 0 {
			c.width, c.height = r.frame.Width, r.frame.Height
		}
		return r.frame, r.err
	case <-c.doneCh:
		return nil, errors.New("dxgi capturer closed")
	}
}

func (c *DXGICapturer) Close() error {
	respCh := make(chan dxgiResp, 1)
	select {
	case c.reqCh <- dxgiReq{close: true, respCh: respCh}:
		<-respCh
	case <-c.doneCh:
	}
	return nil
}

type dxgiState struct {
	device   uintptr
	context  uintptr
	dupl     uintptr
	staging  uintptr
	width    int
	height   int
	hasFrame bool
	bufs     [2][]byte
	bufIdx   int
}

func (s *dxgiState) release() {
	comRelease(s.staging)
	comRelease(s.dupl)
	comRelease(s.context)
	comRelease(s.device)
	s.staging, s.dupl, s.context, s.device = 0, 0, 0, 0
}

func attachThreadToInputDesktop() {
	// DESKTOP_READOBJECTS(0x01) | DESKTOP_CREATEWINDOW(0x02) | DESKTOP_CREATEMENU(0x04) |
	// DESKTOP_HOOKCONTROL(0x08) | DESKTOP_JOURNALRECORD(0x10) | DESKTOP_JOURNALPLAYBACK(0x20) |
	// DESKTOP_ENUMERATE(0x40) | DESKTOP_WRITEOBJECTS(0x80) | DESKTOP_SWITCHDESKTOP(0x100)
	const desktopAccess = 0x01FF
	hDesk, _, _ := procOpenInputDesktop.Call(0, 0, desktopAccess)
	if hDesk != 0 {
		procSetThreadDesktop.Call(hDesk)
		procCloseDesktop.Call(hDesk)
	}
}

func initDXGIState() (*dxgiState, error) {
	attachThreadToInputDesktop()
	var device, ctx uintptr
	var featureLevel uint32
	hr, _, _ := procD3D11CreateDevice.Call(
		0,
		d3dDriverTypeHardware,
		0,
		d3d11CreateDeviceBGRASupport,
		0,
		0,
		d3d11SDKVersion,
		uintptr(unsafe.Pointer(&device)),
		uintptr(unsafe.Pointer(&featureLevel)),
		uintptr(unsafe.Pointer(&ctx)),
	)
	if !hrSucceeded(hr) || device == 0 || ctx == 0 {
		return nil, hrErr("D3D11CreateDevice", hr)
	}
	if mt, qErr := comQueryInterface(ctx, &iidID3D11Multithread); qErr == nil && mt != 0 {
		comCall(mt, 5, 1) // SetMultithreadProtected(TRUE)
		comRelease(mt)
	}

	dxgiDev, err := comQueryInterface(device, &iidIDXGIDevice)
	if err != nil {
		comRelease(ctx)
		comRelease(device)
		return nil, err
	}
	defer comRelease(dxgiDev)

	var adapter uintptr
	if hr = comCall(dxgiDev, 7, uintptr(unsafe.Pointer(&adapter))); !hrSucceeded(hr) || adapter == 0 {
		comRelease(ctx)
		comRelease(device)
		return nil, hrErr("IDXGIDevice.GetAdapter", hr)
	}
	defer comRelease(adapter)

	var output uintptr
	if hr = comCall(adapter, 7, 0, uintptr(unsafe.Pointer(&output))); !hrSucceeded(hr) || output == 0 {
		comRelease(ctx)
		comRelease(device)
		return nil, hrErr("IDXGIAdapter.EnumOutputs", hr)
	}
	defer comRelease(output)

	output1, err := comQueryInterface(output, &iidIDXGIOutput1)
	if err != nil {
		comRelease(ctx)
		comRelease(device)
		return nil, err
	}
	defer comRelease(output1)

	var dupl uintptr
	// IDXGIOutput1::DuplicateOutput is vtable slot 22 (verified from dxgi1_2.h).
	if hr = comCall(output1, 22, device, uintptr(unsafe.Pointer(&dupl))); !hrSucceeded(hr) || dupl == 0 {
		comRelease(ctx)
		comRelease(device)
		return nil, hrErr("IDXGIOutput1.DuplicateOutput", hr)
	}

	disp := QueryPrimaryDisplayInfo()
	return &dxgiState{
		device:  device,
		context: ctx,
		dupl:    dupl,
		width:   disp.Width,
		height:  disp.Height,
	}, nil
}

func (s *dxgiState) ensureStaging(desc *d3d11Texture2DDesc) error {
	w, h := int(desc.width), int(desc.height)
	if s.staging != 0 && s.width == w && s.height == h {
		return nil
	}
	comRelease(s.staging)
	s.staging = 0

	stageDesc := d3d11Texture2DDesc{
		width:          desc.width,
		height:         desc.height,
		mipLevels:      1,
		arraySize:      1,
		format:         desc.format,
		sampleDesc:     dxgiSampleDesc{count: 1, quality: 0},
		usage:          d3d11UsageStaging,
		bindFlags:      0,
		cpuAccessFlags: d3d11CPUAccessRead,
		miscFlags:      0,
	}
	var staging uintptr
	// ID3D11Device::CreateTexture2D is vtable slot 5.
	hr := comCall(s.device, 5, uintptr(unsafe.Pointer(&stageDesc)), 0, uintptr(unsafe.Pointer(&staging)))
	if !hrSucceeded(hr) || staging == 0 {
		return hrErr("CreateTexture2D(staging)", hr)
	}
	s.staging = staging
	s.width = w
	s.height = h
	s.bufs[0] = make([]byte, w*h*4)
	s.bufs[1] = make([]byte, w*h*4)
	s.bufIdx = 0
	return nil
}

func (c *DXGICapturer) runThread(initCh chan struct {
	w, h int
	err  error
}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(c.doneCh)

	needUninit, _ := coInitMTA()
	defer coUninit(needUninit)

	state, err := initDXGIState()
	if err != nil {
		initCh <- struct {
			w, h int
			err  error
		}{err: err}
		return
	}
	defer func() {
		if state != nil {
			state.release()
		}
	}()
	initCh <- struct {
		w, h int
		err  error
	}{w: state.width, h: state.height}

	accessLostCount := 0
	for req := range c.reqCh {
		if req.close {
			req.respCh <- dxgiResp{}
			return
		}
		if state == nil {
			st, reErr := initDXGIState()
			if reErr != nil {
				accessLostCount++
				if accessLostCount > 20 {
					req.respCh <- dxgiResp{err: reErr}
					continue
				}
				req.respCh <- dxgiResp{frame: &CapturedFrame{SecureDesktop: true, CaptureMode: "DXGI"}}
				continue
			}
			state = st
			accessLostCount = 0
		}

		var info dxgiOutduplFrameInfo
		var res uintptr
		// IDXGIOutputDuplication::AcquireNextFrame is slot 8.
		hr := comCall(state.dupl, 8, uintptr(req.timeoutMs), uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&res)))
		code := uint32(hr)
		if code == dxgiErrorWaitTimeout {
			req.respCh <- dxgiResp{frame: &CapturedFrame{Unchanged: true, Width: state.width, Height: state.height, CaptureMode: "DXGI"}}
			continue
		}
		if code == dxgiErrorAccessLost || code == dxgiErrorDeviceRemoved || code == dxgiErrorDeviceReset {
			state.release()
			state = nil
			req.respCh <- dxgiResp{frame: &CapturedFrame{SecureDesktop: true, CaptureMode: "DXGI"}}
			continue
		}
		if !hrSucceeded(hr) || res == 0 {
			req.respCh <- dxgiResp{err: hrErr("AcquireNextFrame", hr)}
			continue
		}
		// Skip cursor-only pointer updates once we have an initial frame: the
		// controller renders its own local cursor and does not display the host cursor.
		if state.hasFrame && info.lastPresentTime == 0 && info.accumulatedFrames == 0 {
			comRelease(res)
			comCall(state.dupl, 14) // ReleaseFrame
			req.respCh <- dxgiResp{frame: &CapturedFrame{Unchanged: true, Width: state.width, Height: state.height, CaptureMode: "DXGI"}}
			continue
		}

		tex, qErr := comQueryInterface(res, &iidID3D11Texture2D)
		comRelease(res)
		if qErr != nil {
			comCall(state.dupl, 14) // ReleaseFrame
			req.respCh <- dxgiResp{err: qErr}
			continue
		}

		var desc d3d11Texture2DDesc
		// ID3D11Texture2D::GetDesc is slot 10.
		comCall(tex, 10, uintptr(unsafe.Pointer(&desc)))

		if err := state.ensureStaging(&desc); err != nil {
			comRelease(tex)
			comCall(state.dupl, 14)
			req.respCh <- dxgiResp{err: err}
			continue
		}

		// ID3D11DeviceContext::CopyResource is slot 47.
		comCall(state.context, 47, state.staging, tex)
		comRelease(tex)
		// IDXGIOutputDuplication::ReleaseFrame is slot 14.
		comCall(state.dupl, 14)

		var mapped d3d11MappedSubresource
		// ID3D11DeviceContext::Map is slot 14.
		hr = comCall(state.context, 14, state.staging, 0, d3d11MapRead, 0, uintptr(unsafe.Pointer(&mapped)))
		if !hrSucceeded(hr) || mapped.pData == 0 {
			req.respCh <- dxgiResp{err: hrErr("ID3D11DeviceContext.Map", hr)}
			continue
		}

		w, h := state.width, state.height
		rowBytes := w * 4
		pitch := int(mapped.rowPitch)
		src := unsafe.Slice((*byte)(nativePtr(mapped.pData)), pitch*h)
		need := rowBytes * h
		slot := state.bufIdx
		state.bufIdx ^= 1
		if len(state.bufs[slot]) != need {
			state.bufs[slot] = make([]byte, need)
		}
		out := state.bufs[slot]
		if pitch == rowBytes {
			copy(out, src[:need])
		} else {
			for y := 0; y < h; y++ {
				copy(out[y*rowBytes:(y+1)*rowBytes], src[y*pitch:y*pitch+rowBytes])
			}
		}
		// ID3D11DeviceContext::Unmap is slot 15.
		comCall(state.context, 15, state.staging, 0)
		state.hasFrame = true

		// Do not composite the host's hardware cursor onto the remote stream;
		// the controller uses its own local cursor for zero-lag tracking.
		req.respCh <- dxgiResp{
			frame: &CapturedFrame{
				Width:       w,
				Height:      h,
				Stride:      rowBytes,
				BGRA:        out,
				CaptureMode: "DXGI",
			},
		}
	}
}

// GDICapturer captures the primary screen using Win32 BitBlt + DIBSection as an
// automatic fallback when DXGI Desktop Duplication is unavailable.
type GDICapturer struct {
	mu      sync.Mutex
	width   int
	height  int
	memDC   uintptr
	bitmap  uintptr
	oldObj  uintptr
	bitsPtr uintptr
	bufs    [2][]byte
	bufIdx  int
	closed  bool
}

func NewGDICapturer() (*GDICapturer, error) {
	disp := QueryPrimaryDisplayInfo()
	g := &GDICapturer{}
	if err := g.ensureSurface(disp.Width, disp.Height); err != nil {
		return nil, err
	}
	return g, nil
}

func (g *GDICapturer) Mode() string { return "GDI" }

func (g *GDICapturer) NativeSize() (int, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.width, g.height
}

func (g *GDICapturer) ensureSurface(w, h int) error {
	if w <= 0 || h <= 0 {
		return fmt.Errorf("invalid GDI capture size %dx%d", w, h)
	}
	if g.memDC != 0 && g.bitmap != 0 && g.width == w && g.height == h {
		return nil
	}
	g.releaseSurface()

	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return errors.New("GetDC(0) failed")
	}
	defer procReleaseDC.Call(0, screenDC)

	memDC, _, _ := procCreateCompatibleDC.Call(screenDC)
	if memDC == 0 {
		return errors.New("CreateCompatibleDC failed")
	}

	bi := winBitmapInfo{
		bmiHeader: winBitmapInfoHeader{
			biSize:        uint32(unsafe.Sizeof(winBitmapInfoHeader{})),
			biWidth:       int32(w),
			biHeight:      -int32(h), // top-down DIB
			biPlanes:      1,
			biBitCount:    32,
			biCompression: 0, // BI_RGB
		},
	}
	var bits uintptr
	bmp, _, _ := procCreateDIBSection.Call(memDC, uintptr(unsafe.Pointer(&bi)), dibRGBColors, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if bmp == 0 || bits == 0 {
		procDeleteDC.Call(memDC)
		return errors.New("CreateDIBSection failed")
	}
	oldObj, _, _ := procSelectObject.Call(memDC, bmp)
	g.memDC = memDC
	g.bitmap = bmp
	g.oldObj = oldObj
	g.bitsPtr = bits
	g.width = w
	g.height = h
	return nil
}

func (g *GDICapturer) releaseSurface() {
	if g.memDC != 0 && g.oldObj != 0 {
		procSelectObject.Call(g.memDC, g.oldObj)
		g.oldObj = 0
	}
	if g.bitmap != 0 {
		procDeleteObject.Call(g.bitmap)
		g.bitmap = 0
	}
	if g.memDC != 0 {
		procDeleteDC.Call(g.memDC)
		g.memDC = 0
	}
	g.bitsPtr = 0
}

func (g *GDICapturer) Capture(_ uint32) (*CapturedFrame, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil, errors.New("gdi capturer closed")
	}
	disp := QueryPrimaryDisplayInfo()
	if disp.Width != g.width || disp.Height != g.height {
		if err := g.ensureSurface(disp.Width, disp.Height); err != nil {
			return nil, err
		}
	}
	screenDC, _, _ := procGetDC.Call(0)
	if screenDC == 0 {
		return &CapturedFrame{SecureDesktop: true, CaptureMode: "GDI"}, nil
	}
	defer procReleaseDC.Call(0, screenDC)

	ok, _, _ := procBitBlt.Call(g.memDC, 0, 0, uintptr(g.width), uintptr(g.height), screenDC, 0, 0, srccopy|captureBlt)
	if ok == 0 {
		return &CapturedFrame{SecureDesktop: true, CaptureMode: "GDI"}, nil
	}

	// Do not composite the host's cursor icon onto the GDI bitmap; BitBlt
	// already captures clean desktop pixels without the hardware pointer.
	size := g.width * g.height * 4
	slot := g.bufIdx
	g.bufIdx ^= 1
	if len(g.bufs[slot]) != size {
		g.bufs[slot] = make([]byte, size)
	}
	out := g.bufs[slot]
	copy(out, unsafe.Slice((*byte)(nativePtr(g.bitsPtr)), size))
	return &CapturedFrame{
		Width:       g.width,
		Height:      g.height,
		Stride:      g.width * 4,
		BGRA:        out,
		CaptureMode: "GDI",
	}, nil
}

func (g *GDICapturer) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	g.closed = true
	g.releaseSurface()
	return nil
}
