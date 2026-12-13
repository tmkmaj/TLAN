package remotedesktop

import (
	"bytes"
	"image"
	"image/jpeg"
	"runtime"
	"sync"
	"time"
)

// CapturedFrame holds either a BGRA CPU image or metadata describing a desktop frame.
type CapturedFrame struct {
	Width         int
	Height        int
	Stride        int
	BGRA          []byte
	Unchanged     bool
	SecureDesktop bool
	CaptureMode   string
}

// ScreenCapturer captures the local desktop screen on the host side.
type ScreenCapturer interface {
	Mode() string
	NativeSize() (width, height int)
	Capture(timeoutMs uint32) (*CapturedFrame, error)
	Close() error
}

// EncodedFrame is one compressed video frame ready for UDP fragmentation.
type EncodedFrame struct {
	Data      []byte
	KeyFrame  bool
	CodecWire byte
	CodecName string
	Width     int
	Height    int
	EncodeUs  uint32
}

// VideoEncoder compresses captured desktop frames at target resolution/FPS/bitrate.
type VideoEncoder interface {
	Name() string
	CodecWire() byte
	Configure(width, height, fps, bitrateBPS int) error
	SetBitrate(bitrateBPS int) error
	ForceKeyFrame()
	Encode(frame *CapturedFrame, forceKeyFrame bool) (*EncodedFrame, error)
	Close() error
}

// VideoDecoder decompresses received video frames into top-down BGRA pixel buffers.
type VideoDecoder interface {
	Name() string
	Decode(codecWire byte, width, height int, data []byte) (*DecodedFrame, error)
	Reset()
	Close() error
}

// InputInjector injects received remote mouse & keyboard events on the host.
type InputInjector interface {
	Inject(ev InputEvent) error
	ReleaseAll()
}

// ClipboardIO reads and writes system clipboard text on host or controller.
type ClipboardIO interface {
	Sequence() uint32
	ReadText() (string, error)
	WriteText(text string) error
}

// PlatformFactory supplies OS-specific (or mock) capture/codec/input backends.
type PlatformFactory interface {
	DisplayInfo() DisplayInfo
	NewCapturer() (ScreenCapturer, error)
	NewEncoder(width, height, fps, bitrateBPS int) (VideoEncoder, error)
	NewDecoder() (VideoDecoder, error)
	NewInputInjector() InputInjector
	NewClipboard() ClipboardIO
}

// --- Pure-Go Fallback JPEG Codec (Tier 3 fallback + cross-platform tests) ---

// JPEGEncoder implements VideoEncoder using Go's stdlib image/jpeg with fast
// bilinear scaling. Used as a guaranteed fallback when Windows Media Foundation
// is unavailable and for deterministic cross-platform loopback tests.
type JPEGEncoder struct {
	width      int
	height     int
	fps        int
	bitrateBPS int
	quality    int
	rgbaScratch *image.RGBA
	buf        bytes.Buffer
}

// NewJPEGEncoder creates a pure-Go JPEG video encoder.
func NewJPEGEncoder(width, height, fps, bitrateBPS int) *JPEGEncoder {
	e := &JPEGEncoder{}
	_ = e.Configure(width, height, fps, bitrateBPS)
	return e
}

func (e *JPEGEncoder) Name() string    { return "JPEG (Fallback)" }
func (e *JPEGEncoder) CodecWire() byte { return CodecWireJPEG }
func (e *JPEGEncoder) ForceKeyFrame()  {}
func (e *JPEGEncoder) Close() error    { return nil }

func (e *JPEGEncoder) Configure(width, height, fps, bitrateBPS int) error {
	if width <= 0 {
		width = 1280
	}
	if height <= 0 {
		height = 720
	}
	if fps <= 0 {
		fps = 30
	}
	e.width = width
	e.height = height
	e.fps = fps
	e.applyBitrate(bitrateBPS)
	e.rgbaScratch = image.NewRGBA(image.Rect(0, 0, width, height))
	return nil
}

func (e *JPEGEncoder) SetBitrate(bitrateBPS int) error {
	e.applyBitrate(bitrateBPS)
	return nil
}

func (e *JPEGEncoder) applyBitrate(bitrateBPS int) {
	e.bitrateBPS = bitrateBPS
	// Map target bitrate per frame to crisp JPEG quality [62..90].
	q := 80
	if bitrateBPS > 0 {
		kbPerFrame := (bitrateBPS / 8) / max(e.fps, 1) / 1024
		switch {
		case kbPerFrame < 25:
			q = 62
		case kbPerFrame < 55:
			q = 74
		case kbPerFrame < 110:
			q = 82
		default:
			q = 90
		}
	}
	e.quality = q
}

func (e *JPEGEncoder) Encode(frame *CapturedFrame, _ bool) (*EncodedFrame, error) {
	if frame == nil || len(frame.BGRA) == 0 || frame.Width <= 0 || frame.Height <= 0 {
		return nil, nil
	}
	start := time.Now()
	dstW, dstH := e.width, e.height
	if dstW <= 0 || dstH <= 0 {
		dstW, dstH = frame.Width, frame.Height
	}
	if e.rgbaScratch == nil || e.rgbaScratch.Bounds().Dx() != dstW || e.rgbaScratch.Bounds().Dy() != dstH {
		e.rgbaScratch = image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	}
	ScaleBGRAToRGBA(frame.BGRA, frame.Width, frame.Height, frame.Stride, e.rgbaScratch.Pix, dstW, dstH)

	e.buf.Reset()
	if err := jpeg.Encode(&e.buf, e.rgbaScratch, &jpeg.Options{Quality: e.quality}); err != nil {
		return nil, err
	}
	out := make([]byte, e.buf.Len())
	copy(out, e.buf.Bytes())
	return &EncodedFrame{
		Data:      out,
		KeyFrame:  true,
		CodecWire: CodecWireJPEG,
		CodecName: e.Name(),
		Width:     dstW,
		Height:    dstH,
		EncodeUs:  uint32(time.Since(start).Microseconds()),
	}, nil
}

// JPEGDecoder decodes CodecWireJPEG frames to BGRA.
type JPEGDecoder struct{}

func NewJPEGDecoder() *JPEGDecoder { return &JPEGDecoder{} }
func (d *JPEGDecoder) Name() string { return "JPEG (Fallback)" }
func (d *JPEGDecoder) Reset()       {}
func (d *JPEGDecoder) Close() error { return nil }

func (d *JPEGDecoder) Decode(_ byte, _, _ int, data []byte) (*DecodedFrame, error) {
	start := time.Now()
	img, err := jpeg.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	bgra := make([]byte, w*h*4)
	switch src := img.(type) {
	case *image.YCbCr:
		ycbcrToBGRA(src, bgra, w, h)
	case *image.RGBA:
		for i := 0; i < w*h*4; i += 4 {
			bgra[i+0] = src.Pix[i+2]
			bgra[i+1] = src.Pix[i+1]
			bgra[i+2] = src.Pix[i+0]
			bgra[i+3] = 255
		}
	default:
		off := 0
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				r, g, bl, _ := img.At(x, y).RGBA()
				bgra[off+0] = byte(bl >> 8)
				bgra[off+1] = byte(g >> 8)
				bgra[off+2] = byte(r >> 8)
				bgra[off+3] = 255
				off += 4
			}
		}
	}
	return &DecodedFrame{
		Width:     w,
		Height:    h,
		Stride:    w * 4,
		BGRA:      bgra,
		Codec:     d.Name(),
		DecodeMs:  float64(time.Since(start).Microseconds()) / 1000.0,
		Timestamp: time.Now(),
	}, nil
}

// ScaleBGRAToRGBA converts and scales BGRA (with arbitrary stride) into tightly
// packed RGBA using fast fixed-point 2D bilinear filtering.
func ScaleBGRAToRGBA(src []byte, srcW, srcH, srcStride int, dst []byte, dstW, dstH int) {
	if srcStride <= 0 {
		srcStride = srcW * 4
	}
	if srcW <= 0 || srcH <= 0 || dstW <= 0 || dstH <= 0 || len(dst) < dstW*dstH*4 {
		return
	}
	if srcW == dstW && srcH == dstH {
		for y := 0; y < dstH; y++ {
			sRow := src[y*srcStride : y*srcStride+srcW*4]
			dRow := dst[y*dstW*4 : (y+1)*dstW*4]
			for x := 0; x < dstW*4; x += 4 {
				dRow[x+0] = sRow[x+2]
				dRow[x+1] = sRow[x+1]
				dRow[x+2] = sRow[x+0]
				dRow[x+3] = 255
			}
		}
		return
	}
	x0Tab, x1Tab, wxTab := buildBilinearAxisTable(srcW, dstW)
	y0Tab, y1Tab, wyTab := buildBilinearAxisTable(srcH, dstH)
	for y := 0; y < dstH; y++ {
		r0 := src[y0Tab[y]*srcStride:]
		r1 := src[y1Tab[y]*srcStride:]
		wy := wyTab[y]
		iwy := 256 - wy
		dOff := y * dstW * 4
		for x := 0; x < dstW; x++ {
			o0 := x0Tab[x] * 4
			o1 := x1Tab[x] * 4
			wx := wxTab[x]
			iwx := 256 - wx
			w00 := iwx * iwy
			w10 := wx * iwy
			w01 := iwx * wy
			w11 := wx * wy
			b := (int(r0[o0+0])*w00 + int(r0[o1+0])*w10 + int(r1[o0+0])*w01 + int(r1[o1+0])*w11 + 32768) >> 16
			g := (int(r0[o0+1])*w00 + int(r0[o1+1])*w10 + int(r1[o0+1])*w01 + int(r1[o1+1])*w11 + 32768) >> 16
			r := (int(r0[o0+2])*w00 + int(r0[o1+2])*w10 + int(r1[o0+2])*w01 + int(r1[o1+2])*w11 + 32768) >> 16
			dst[dOff+0] = byte(r)
			dst[dOff+1] = byte(g)
			dst[dOff+2] = byte(b)
			dst[dOff+3] = 255
			dOff += 4
		}
	}
}

// buildBilinearAxisTable precomputes 8-bit fixed-point (0..256) bilinear lookup
// coordinates centered on pixel midpoints so scaling preserves fine text alignment.
func buildBilinearAxisTable(srcN, dstN int) (idx0, idx1, weight []int) {
	idx0 = make([]int, dstN)
	idx1 = make([]int, dstN)
	weight = make([]int, dstN)
	if dstN <= 0 || srcN <= 0 {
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

func clampByte(v int) byte {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return byte(v)
}

// ScaleBGRAToNV12 scales BGRA (with arbitrary stride) into tightly packed NV12
// (Y plane of dstW*dstH followed by interleaved UV plane of dstW*(dstH/2))
// using BT.709 limited-range math, 2x2 box-averaged UV chroma (preventing text
// color fringing), and parallel fixed-point bilinear downscaling.
func ScaleBGRAToNV12(src []byte, srcW, srcH, srcStride int, dst []byte, dstW, dstH int) {
	if srcStride <= 0 {
		srcStride = srcW * 4
	}
	yPlaneSize := dstW * dstH
	if len(dst) < yPlaneSize+yPlaneSize/2 || dstW <= 0 || dstH <= 0 || srcW <= 0 || srcH <= 0 {
		return
	}
	yPlane := dst[:yPlaneSize]
	uvPlane := dst[yPlaneSize : yPlaneSize+yPlaneSize/2]

	sameSize := srcW == dstW && srcH == dstH
	var x0Tab, x1Tab, wxTab []int
	var y0Tab, y1Tab, wyTab []int
	if !sameSize {
		x0Tab, x1Tab, wxTab = buildBilinearAxisTable(srcW, dstW)
		y0Tab, y1Tab, wyTab = buildBilinearAxisTable(srcH, dstH)
	}

	runBand := func(yStart, yEnd int) {
		if sameSize {
			for y := yStart; y < yEnd; y += 2 {
				yNext := y + 1
				if yNext >= dstH {
					yNext = y
				}
				row0 := src[y*srcStride:]
				row1 := src[yNext*srcStride:]
				yOff0 := y * dstW
				yOff1 := yNext * dstW
				uvOff := (y >> 1) * dstW
				for x := 0; x < dstW; x += 2 {
					x1 := x + 1
					if x1 >= dstW {
						x1 = x
					}
					o0 := x * 4
					o1 := x1 * 4

					b00, g00, r00 := int(row0[o0+0]), int(row0[o0+1]), int(row0[o0+2])
					b10, g10, r10 := int(row0[o1+0]), int(row0[o1+1]), int(row0[o1+2])
					b01, g01, r01 := int(row1[o0+0]), int(row1[o0+1]), int(row1[o0+2])
					b11, g11, r11 := int(row1[o1+0]), int(row1[o1+1]), int(row1[o1+2])

					yPlane[yOff0+x] = clampByte(((47*r00 + 157*g00 + 16*b00 + 128) >> 8) + 16)
					yPlane[yOff0+x1] = clampByte(((47*r10 + 157*g10 + 16*b10 + 128) >> 8) + 16)
					yPlane[yOff1+x] = clampByte(((47*r01 + 157*g01 + 16*b01 + 128) >> 8) + 16)
					yPlane[yOff1+x1] = clampByte(((47*r11 + 157*g11 + 16*b11 + 128) >> 8) + 16)

					// 2x2 box-averaged chroma removes jagged text color bleed.
					rAvg := (r00 + r10 + r01 + r11 + 2) >> 2
					gAvg := (g00 + g10 + g01 + g11 + 2) >> 2
					bAvg := (b00 + b10 + b01 + b11 + 2) >> 2
					uvPlane[uvOff+x] = clampByte(((-26*rAvg - 86*gAvg + 112*bAvg + 128) >> 8) + 128)
					uvPlane[uvOff+x+1] = clampByte(((112*rAvg - 102*gAvg - 10*bAvg + 128) >> 8) + 128)
				}
			}
			return
		}

		sampleRGB := func(rowA, rowB []byte, wy, x int) (r, g, b int) {
			o0 := x0Tab[x] * 4
			o1 := x1Tab[x] * 4
			wx := wxTab[x]
			iwx := 256 - wx
			iwy := 256 - wy
			w00 := iwx * iwy
			w10 := wx * iwy
			w01 := iwx * wy
			w11 := wx * wy
			b = (int(rowA[o0+0])*w00 + int(rowA[o1+0])*w10 + int(rowB[o0+0])*w01 + int(rowB[o1+0])*w11 + 32768) >> 16
			g = (int(rowA[o0+1])*w00 + int(rowA[o1+1])*w10 + int(rowB[o0+1])*w01 + int(rowB[o1+1])*w11 + 32768) >> 16
			r = (int(rowA[o0+2])*w00 + int(rowA[o1+2])*w10 + int(rowB[o0+2])*w01 + int(rowB[o1+2])*w11 + 32768) >> 16
			return r, g, b
		}

		for y := yStart; y < yEnd; y += 2 {
			yNext := y + 1
			if yNext >= dstH {
				yNext = y
			}
			r0A := src[y0Tab[y]*srcStride:]
			r0B := src[y1Tab[y]*srcStride:]
			wy0 := wyTab[y]

			r1A := src[y0Tab[yNext]*srcStride:]
			r1B := src[y1Tab[yNext]*srcStride:]
			wy1 := wyTab[yNext]

			yOff0 := y * dstW
			yOff1 := yNext * dstW
			uvOff := (y >> 1) * dstW
			for x := 0; x < dstW; x += 2 {
				x1 := x + 1
				if x1 >= dstW {
					x1 = x
				}
				r00, g00, b00 := sampleRGB(r0A, r0B, wy0, x)
				r10, g10, b10 := sampleRGB(r0A, r0B, wy0, x1)
				r01, g01, b01 := sampleRGB(r1A, r1B, wy1, x)
				r11, g11, b11 := sampleRGB(r1A, r1B, wy1, x1)

				yPlane[yOff0+x] = clampByte(((47*r00 + 157*g00 + 16*b00 + 128) >> 8) + 16)
				yPlane[yOff0+x1] = clampByte(((47*r10 + 157*g10 + 16*b10 + 128) >> 8) + 16)
				yPlane[yOff1+x] = clampByte(((47*r01 + 157*g01 + 16*b01 + 128) >> 8) + 16)
				yPlane[yOff1+x1] = clampByte(((47*r11 + 157*g11 + 16*b11 + 128) >> 8) + 16)

				rAvg := (r00 + r10 + r01 + r11 + 2) >> 2
				gAvg := (g00 + g10 + g01 + g11 + 2) >> 2
				bAvg := (b00 + b10 + b01 + b11 + 2) >> 2
				uvPlane[uvOff+x] = clampByte(((-26*rAvg - 86*gAvg + 112*bAvg + 128) >> 8) + 128)
				uvPlane[uvOff+x+1] = clampByte(((112*rAvg - 102*gAvg - 10*bAvg + 128) >> 8) + 128)
			}
		}
	}

	workers := min(runtime.GOMAXPROCS(0), 8)
	if workers <= 1 || dstW*dstH < 640*360 {
		runBand(0, dstH)
		return
	}
	bandRows := ((dstH / workers) + 1) &^ 1
	if bandRows < 2 {
		bandRows = 2
	}
	var wg sync.WaitGroup
	for y := 0; y < dstH; y += bandRows {
		end := min(y+bandRows, dstH)
		wg.Add(1)
		go func(s, e int) {
			defer wg.Done()
			runBand(s, e)
		}(y, end)
	}
	wg.Wait()
}

// NV12ToBGRA converts an NV12 frame (with optional row stride) to tightly
// packed top-down BGRA (width*height*4) using BT.709 limited-range math,
// parallelized across CPU cores for 120fps+ throughput.
func NV12ToBGRA(nv12 []byte, width, height, stride int, dst []byte) {
	NV12ToBGRACropped(nv12, width, height, stride, width, height, dst)
}

// NV12ToBGRACropped converts an NV12 frame (coded size srcW x srcH, row pitch stride)
// directly into a tightly packed top-down BGRA buffer cropped to dstW x dstH,
// avoiding an intermediate full-size allocation when H.264 pads height (e.g. 1080->1088).
func NV12ToBGRACropped(nv12 []byte, srcW, srcH, stride, dstW, dstH int, dst []byte) {
	if stride <= 0 {
		stride = srcW
	}
	if dstW <= 0 || dstW > srcW {
		dstW = srcW
	}
	if dstH <= 0 || dstH > srcH {
		dstH = srcH
	}
	uvBase := stride * srcH
	if srcW <= 0 || srcH <= 0 || dstW <= 0 || dstH <= 0 || len(nv12) < uvBase+stride*(srcH/2) || len(dst) < dstW*dstH*4 {
		return
	}
	runBand := func(yStart, yEnd int) {
		for y := yStart; y < yEnd; y++ {
			yRow := nv12[y*stride:]
			uvRow := nv12[uvBase+(y>>1)*stride:]
			dOff := y * dstW * 4
			for x := 0; x < dstW; x++ {
				c := int(yRow[x]) - 16
				if c < 0 {
					c = 0
				}
				uvIdx := x &^ 1
				d := int(uvRow[uvIdx]) - 128
				e := int(uvRow[uvIdx+1]) - 128

				// BT.709 limited-range inverse (matching ScaleBGRAToNV12).
				r := (298*c + 459*e + 128) >> 8
				g := (298*c - 55*d - 136*e + 128) >> 8
				b := (298*c + 541*d + 128) >> 8
				dst[dOff+0] = clampByte(b)
				dst[dOff+1] = clampByte(g)
				dst[dOff+2] = clampByte(r)
				dst[dOff+3] = 255
				dOff += 4
			}
		}
	}

	workers := min(runtime.GOMAXPROCS(0), 8)
	if workers <= 1 || dstW*dstH < 640*360 {
		runBand(0, dstH)
		return
	}
	bandRows := ((dstH / workers) + 1) &^ 1
	if bandRows < 2 {
		bandRows = 2
	}
	var wg sync.WaitGroup
	for y := 0; y < dstH; y += bandRows {
		end := min(y+bandRows, dstH)
		wg.Add(1)
		go func(s, e int) {
			defer wg.Done()
			runBand(s, e)
		}(y, end)
	}
	wg.Wait()
}

func ycbcrToBGRA(src *image.YCbCr, dst []byte, w, h int) {
	b := src.Bounds()
	dOff := 0
	for y := 0; y < h; y++ {
		sy := b.Min.Y + y
		for x := 0; x < w; x++ {
			sx := b.Min.X + x
			yi := src.YOffset(sx, sy)
			ci := src.COffset(sx, sy)
			yy := int(src.Y[yi])
			cb := int(src.Cb[ci]) - 128
			cr := int(src.Cr[ci]) - 128
			r := yy + ((359 * cr) >> 8)
			g := yy - ((88*cb + 183*cr) >> 8)
			bl := yy + ((454 * cb) >> 8)
			if r < 0 {
				r = 0
			} else if r > 255 {
				r = 255
			}
			if g < 0 {
				g = 0
			} else if g > 255 {
				g = 255
			}
			if bl < 0 {
				bl = 0
			} else if bl > 255 {
				bl = 255
			}
			dst[dOff+0] = byte(bl)
			dst[dOff+1] = byte(g)
			dst[dOff+2] = byte(r)
			dst[dOff+3] = 255
			dOff += 4
		}
	}
}
