//go:build windows

package remotedesktop

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32RD                = windows.NewLazySystemDLL("user32.dll")
	procEnumDisplaySettingsExW = modUser32RD.NewProc("EnumDisplaySettingsExW")
	procGetSystemMetricsRD     = modUser32RD.NewProc("GetSystemMetrics")
)

const (
	enumCurrentSettings = 0xFFFFFFFF
	smCXScreen          = 0
	smCYScreen          = 1
	smCMonitors         = 80
)

// winDevModeW matches DEVMODEW on Windows (220 bytes).
type winDevModeW struct {
	dmDeviceName       [32]uint16
	dmSpecVersion      uint16
	dmDriverVersion    uint16
	dmSize             uint16
	dmDriverExtra      uint16
	dmFields           uint32
	dmPositionX        int32
	dmPositionY        int32
	dmDisplayOrientation uint32
	dmDisplayFixedOutput uint32
	dmColor            int16
	dmDuplex           int16
	dmYResolution      int16
	dmTTOption         int16
	dmCollate          int16
	dmFormName         [32]uint16
	dmLogPixels        uint16
	dmBitsPerPel       uint32
	dmPelsWidth        uint32
	dmPelsHeight       uint32
	dmDisplayFlags     uint32
	dmDisplayFrequency uint32
	dmICMMethod        uint32
	dmICMIntent        uint32
	dmMediaType        uint32
	dmDitherType       uint32
	dmReserved1        uint32
	dmReserved2        uint32
	dmPanningWidth     uint32
	dmPanningHeight    uint32
}

// QueryPrimaryDisplayInfo queries the primary Windows monitor's actual
// resolution and maximum active refresh rate (e.g., 60, 75, 120, 144, 165, 240Hz)
// so FPS="最高" automatically adapts to the host's hardware ceiling.
func QueryPrimaryDisplayInfo() DisplayInfo {
	var dm winDevModeW
	dm.dmSize = uint16(unsafe.Sizeof(dm))

	w, h, hz := 1920, 1080, 60
	if ok, _, _ := procEnumDisplaySettingsExW.Call(0, enumCurrentSettings, uintptr(unsafe.Pointer(&dm)), 0); ok != 0 {
		if dm.dmPelsWidth >= 160 && dm.dmPelsHeight >= 120 {
			w = int(dm.dmPelsWidth)
			h = int(dm.dmPelsHeight)
		}
		if dm.dmDisplayFrequency >= 24 && dm.dmDisplayFrequency <= 360 {
			hz = int(dm.dmDisplayFrequency)
		}
	} else {
		if sw, _, _ := procGetSystemMetricsRD.Call(smCXScreen); sw >= 160 {
			w = int(sw)
		}
		if sh, _, _ := procGetSystemMetricsRD.Call(smCYScreen); sh >= 120 {
			h = int(sh)
		}
	}
	if hz > 240 {
		hz = 240
	}
	monitors := 1
	if cm, _, _ := procGetSystemMetricsRD.Call(smCMonitors); cm > 0 {
		monitors = int(cm)
	}
	return DisplayInfo{
		Width:      w,
		Height:     h,
		MaxFPS:     hz,
		MonitorNum: monitors,
	}
}
