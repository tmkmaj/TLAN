//go:build !windows

package remotedesktop

import "errors"

func beginHighResTimer() {}
func endHighResTimer()   {}

type stubPlatformFactory struct{}

// NewDefaultPlatformFactory returns a fallback non-Windows factory (the remote
// desktop plugin targets Windows-to-Windows hosts/controllers).
func NewDefaultPlatformFactory() PlatformFactory {
	return &stubPlatformFactory{}
}

func (s *stubPlatformFactory) DisplayInfo() DisplayInfo {
	return DisplayInfo{Width: 1920, Height: 1080, MaxFPS: 60, MonitorNum: 1}
}

func (s *stubPlatformFactory) NewCapturer() (ScreenCapturer, error) {
	return nil, errors.New("desktop capture is only supported on Windows")
}

func (s *stubPlatformFactory) NewEncoder(width, height, fps, bitrateBPS int) (VideoEncoder, error) {
	return NewJPEGEncoder(width, height, fps, bitrateBPS), nil
}

func (s *stubPlatformFactory) NewDecoder() (VideoDecoder, error) {
	return NewJPEGDecoder(), nil
}

func (s *stubPlatformFactory) NewInputInjector() InputInjector { return nil }
func (s *stubPlatformFactory) NewClipboard() ClipboardIO       { return nil }
