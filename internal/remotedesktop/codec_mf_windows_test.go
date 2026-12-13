//go:build windows

package remotedesktop

import (
	"testing"
)

func TestWindowsDisplayInfoAndMFH264Roundtrip(t *testing.T) {
	disp := QueryPrimaryDisplayInfo()
	t.Logf("Primary display: %dx%d @ %dHz (%d monitor(s))", disp.Width, disp.Height, disp.MaxFPS, disp.MonitorNum)
	if disp.Width < 160 || disp.Height < 120 || disp.MaxFPS < 24 {
		t.Fatalf("unexpected display info: %+v", disp)
	}

	enc, err := NewMFH264Encoder(640, 360, 60, 2_000_000)
	if err != nil {
		t.Fatalf("NewMFH264Encoder(640x360) failed: %v", err)
	}
	defer enc.Close()
	t.Logf("Active Windows H.264 encoder: %s", enc.Name())

	dec, err := NewMFH264Decoder()
	if err != nil {
		t.Fatalf("NewMFH264Decoder failed: %v", err)
	}
	defer dec.Close()

	// Build a deterministic 640x360 BGRA test frame (colorful gradient + bright block).
	makeFrame := func(w, h int, seed byte) *CapturedFrame {
		buf := make([]byte, w*h*4)
		for y := 0; y < h; y++ {
			for x := 0; x < w; x++ {
				off := (y*w + x) * 4
				buf[off+0] = byte((x*255)/w + int(seed))
				buf[off+1] = byte((y*255)/h)
				buf[off+2] = 200
				buf[off+3] = 255
			}
		}
		return &CapturedFrame{Width: w, Height: h, Stride: w * 4, BGRA: buf}
	}

	var decoded *DecodedFrame
	for i := 0; i < 6; i++ {
		ef, eErr := enc.Encode(makeFrame(640, 360, byte(i*17)), i == 0)
		if eErr != nil {
			t.Fatalf("Encode frame %d failed: %v", i, eErr)
		}
		if ef == nil || len(ef.Data) == 0 {
			continue
		}
		t.Logf("Encoded frame %d: %d bytes keyframe=%v codec=%s encodeUs=%d", i, len(ef.Data), ef.KeyFrame, ef.CodecName, ef.EncodeUs)
		df, dErr := dec.Decode(ef.CodecWire, ef.Width, ef.Height, ef.Data)
		if dErr != nil {
			t.Fatalf("Decode frame %d failed: %v", i, dErr)
		}
		if df != nil {
			decoded = df
		}
	}
	if decoded == nil {
		t.Fatal("expected at least one H.264 decoded frame")
	}
	if decoded.Width != 640 || decoded.Height != 360 || len(decoded.BGRA) != 640*360*4 {
		t.Fatalf("unexpected decoded frame dimensions: %dx%d len=%d", decoded.Width, decoded.Height, len(decoded.BGRA))
	}
	t.Logf("Decoded 640x360 H.264 frame in %.2fms", decoded.DecodeMs)

	// Hot-switch resolution to 1280x720 and verify decoder adapts via STREAM_CHANGE!
	if err := enc.Configure(1280, 720, 60, 5_000_000); err != nil {
		t.Fatalf("Configure(1280x720) failed: %v", err)
	}
	var decoded720 *DecodedFrame
	for i := 0; i < 6; i++ {
		ef, eErr := enc.Encode(makeFrame(1280, 720, byte(i*23)), i == 0)
		if eErr != nil {
			t.Fatalf("Encode 720p frame %d failed: %v", i, eErr)
		}
		if ef == nil || len(ef.Data) == 0 {
			continue
		}
		df, dErr := dec.Decode(ef.CodecWire, ef.Width, ef.Height, ef.Data)
		if dErr != nil {
			t.Fatalf("Decode 720p frame %d failed: %v", i, dErr)
		}
		if df != nil && df.Width == 1280 && df.Height == 720 {
			decoded720 = df
			break
		}
	}
	if decoded720 == nil {
		t.Fatal("expected decoded 1280x720 frame after hot resolution switch")
	}
	t.Logf("Hot-switched & decoded 1280x720 H.264 frame in %.2fms", decoded720.DecodeMs)

	// Verify live SetBitrate via ICodecAPI does not break subsequent frame encoding/decoding.
	if err := enc.SetBitrate(3_000_000); err != nil {
		t.Fatalf("SetBitrate(3Mbps) failed: %v", err)
	}
	efLive, err := enc.Encode(makeFrame(1280, 720, 99), false)
	if err != nil {
		t.Fatalf("Encode after live SetBitrate failed: %v", err)
	}
	if efLive != nil && len(efLive.Data) > 0 {
		if _, dErr := dec.Decode(efLive.CodecWire, efLive.Width, efLive.Height, efLive.Data); dErr != nil {
			t.Fatalf("Decode after live SetBitrate failed: %v", dErr)
		}
	}
}

func TestWindowsHybridDesktopCapture(t *testing.T) {
	if d, dErr := NewDXGICapturer(); dErr != nil {
		t.Logf("DXGI init error (falling back to GDI): %v", dErr)
	} else {
		t.Logf("DXGI init succeeded!")
		_ = d.Close()
	}
	cap, err := NewHybridCapturer()
	if err != nil {
		t.Fatalf("NewHybridCapturer failed: %v", err)
	}
	defer cap.Close()
	w, h := cap.NativeSize()
	t.Logf("Active desktop capturer: mode=%s native=%dx%d", cap.Mode(), w, h)
	var got *CapturedFrame
	for i := 0; i < 5; i++ {
		f, cErr := cap.Capture(100)
		if cErr != nil {
			t.Fatalf("Capture attempt %d failed: %v", i, cErr)
		}
		if f != nil && len(f.BGRA) > 0 {
			got = f
			break
		}
	}
	if got == nil {
		t.Skip("desktop was completely unchanged or on secure desktop during test capture")
	}
	t.Logf("Captured real desktop frame: %dx%d (%d bytes, mode=%s)", got.Width, got.Height, len(got.BGRA), got.CaptureMode)
}
