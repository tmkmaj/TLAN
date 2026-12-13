//go:build windows

package remotedesktop

import "golang.org/x/sys/windows"

var (
	modWinmmRD          = windows.NewLazySystemDLL("winmm.dll")
	procTimeBeginPeriod = modWinmmRD.NewProc("timeBeginPeriod")
	procTimeEndPeriod   = modWinmmRD.NewProc("timeEndPeriod")
)

func beginHighResTimer() {
	_, _, _ = procTimeBeginPeriod.Call(1)
}

func endHighResTimer() {
	_, _, _ = procTimeEndPeriod.Call(1)
}

type windowsPlatformFactory struct{}

// NewDefaultPlatformFactory returns the native Windows platform backend:
//   - DisplayInfo: EnumDisplaySettingsExW real monitor native size & max Hz
//   - Capturer:    DXGI Desktop Duplication (automatic GDI BitBlt fallback)
//   - Encoder:     Windows Media Foundation H.264 HW MFT (NVENC/AMF/QSV) ->
//                  Built-in OS SW H.264 MFT -> Pure-Go JPEG fallback
//   - Decoder:     Windows Media Foundation H.264 MFT (low-latency) -> JPEG fallback
//   - Input:       Win32 SendInput with modifier tracking
//   - Clipboard:   Win32 CF_UNICODETEXT
func NewDefaultPlatformFactory() PlatformFactory {
	return &windowsPlatformFactory{}
}

func (f *windowsPlatformFactory) DisplayInfo() DisplayInfo {
	return QueryPrimaryDisplayInfo()
}

func (f *windowsPlatformFactory) NewCapturer() (ScreenCapturer, error) {
	return NewHybridCapturer()
}

func (f *windowsPlatformFactory) NewEncoder(width, height, fps, bitrateBPS int) (VideoEncoder, error) {
	enc, err := NewMFH264Encoder(width, height, fps, bitrateBPS)
	if err == nil {
		return enc, nil
	}
	return NewJPEGEncoder(width, height, fps, bitrateBPS), nil
}

func (f *windowsPlatformFactory) NewDecoder() (VideoDecoder, error) {
	dec, err := NewMFH264Decoder()
	if err == nil {
		return dec, nil
	}
	return NewJPEGDecoder(), nil
}

func (f *windowsPlatformFactory) NewInputInjector() InputInjector {
	return NewWinInputInjector()
}

func (f *windowsPlatformFactory) NewClipboard() ClipboardIO {
	return NewWinClipboardIO()
}
