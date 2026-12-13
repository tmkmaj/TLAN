//go:build windows

package remotedesktop

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modOle32  = windows.NewLazySystemDLL("ole32.dll")
	modD3D11  = windows.NewLazySystemDLL("d3d11.dll")
	modDXGI   = windows.NewLazySystemDLL("dxgi.dll")
	modMFPlat = windows.NewLazySystemDLL("mfplat.dll")

	procCoInitializeEx    = modOle32.NewProc("CoInitializeEx")
	procCoUninitialize    = modOle32.NewProc("CoUninitialize")
	procCoCreateInstance  = modOle32.NewProc("CoCreateInstance")
	procCoTaskMemFree     = modOle32.NewProc("CoTaskMemFree")

	procD3D11CreateDevice = modD3D11.NewProc("D3D11CreateDevice")
	procCreateDXGIFactory1 = modDXGI.NewProc("CreateDXGIFactory1")

	procMFStartup              = modMFPlat.NewProc("MFStartup")
	procMFShutdown             = modMFPlat.NewProc("MFShutdown")
	procMFCreateMediaType      = modMFPlat.NewProc("MFCreateMediaType")
	procMFCreateSample         = modMFPlat.NewProc("MFCreateSample")
	procMFCreateMemoryBuffer   = modMFPlat.NewProc("MFCreateMemoryBuffer")
	procMFTEnumEx              = modMFPlat.NewProc("MFTEnumEx")
)

const (
	coinitMultithreaded = 0x0
	clsctxInprocServer  = 0x1

	mfVersion     = 0x00020070 // MF_VERSION for Windows 7+ / 10 / 11
	mfStartupFull = 0x0

	// Common HRESULTs
	hresultOK                       = 0x00000000
	hresultFalse                    = 0x00000001
	rpcEChangedMode                 = 0x80010106
	dxgiErrorWaitTimeout            = 0x887A0027
	dxgiErrorAccessLost             = 0x887A0026
	dxgiErrorDeviceRemoved          = 0x887A0005
	dxgiErrorDeviceReset            = 0x887A0007
	mfENotAccepting                 = 0xC00D36B5
	mfENoEventsAvailable            = 0xC00D3E80
	mfETransformStreamChange        = 0xC00D6D61
	mfETransformNeedMoreInput       = 0xC00D6D72

	// MFT_ENUM_FLAG
	mftEnumFlagSyncMFT       = 0x00000001
	mftEnumFlagAsyncMFT      = 0x00000002
	mftEnumFlagHardware      = 0x00000004
	mftEnumFlagLocalMFT      = 0x00000010
	mftEnumFlagSortAndFilter = 0x00000040

	// MFT_MESSAGE_TYPE
	mftMessageCommandFlush        = 0x00000000
	mftMessageCommandDrain        = 0x00000001
	mftMessageSetD3DManager       = 0x00000002
	mftMessageNotifyBeginStream   = 0x10000000
	mftMessageNotifyEndStream     = 0x10000001
	mftMessageNotifyEndOfStream   = 0x10000002
	mftMessageNotifyStartOfStream = 0x10000003

	// IMFMediaEventGenerator event types
	meTransformNeedInput  = 601
	meTransformHaveOutput = 602

	// MFT_OUTPUT_STREAM_INFO flags
	mftOutputStreamProvidesSamples    = 0x00000100
	mftOutputStreamCanProvideSamples  = 0x00000200
	mftOutputStreamLazyRead           = 0x00000008

	// MFT_OUTPUT_DATA_BUFFER_INCOMPLETE / FORMAT_CHANGE
	mftOutputDataBufferFormatChange = 0x00000100

	// MFVideoInterlaceMode
	mfVideoInterlaceProgressive = 2

	// eAVEncH264VProfile
	eAVEncH264VProfileBase = 66
	eAVEncH264VProfileMain = 77
	eAVEncH264VProfileHigh = 100

	// MFVideoTransferMatrix & MFNominalRange (verified from mfobjects.h)
	mfVideoTransferMatrixBT709 = 1
	mfNominalRange16_235       = 2

	// eAVEncCommonRateControlMode
	eAVEncRateControlCBR     = 0
	eAVEncRateControlQuality = 3

	// D3D11 / DXGI constants
	d3dDriverTypeHardware          = 1
	d3d11SDKVersion                = 7
	d3d11CreateDeviceBGRASupport   = 0x20
	d3d11UsageDefault              = 0
	d3d11UsageStaging              = 3
	d3d11BindRenderTarget          = 0x20
	d3d11CPUAccessRead             = 0x20000
	d3d11MapRead                   = 1
	dxgiFormatB8G8R8A8Unorm        = 87
	dxgiFormatNV12                 = 103
	dxgiUsageRenderTargetOutput    = 0x20
	dxgiScalingStretch             = 0
	dxgiSwapEffectFlipDiscard      = 4
	dxgiSwapEffectDiscard          = 0
	dxgiAlphaModeIgnore            = 3
)

// Exact COM IIDs, CLSIDs, and Media Foundation / CodecAPI GUIDs verified from
// Windows 11 SDK 10.0.26100.0 headers.
var (
	iidIDXGIDevice = windows.GUID{Data1: 0x54ec77fa, Data2: 0x1377, Data3: 0x44e6, Data4: [8]byte{0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c}}
	iidIDXGIAdapter = windows.GUID{Data1: 0x2411e7e1, Data2: 0x12ac, Data3: 0x4ccf, Data4: [8]byte{0xbd, 0x14, 0x97, 0x98, 0xe8, 0x53, 0x4d, 0xc0}}
	iidIDXGIOutput1 = windows.GUID{Data1: 0x00cddea8, Data2: 0x939b, Data3: 0x4b83, Data4: [8]byte{0xa3, 0x40, 0xa6, 0x85, 0x22, 0x66, 0x66, 0xcc}}
	iidIDXGIFactory2 = windows.GUID{Data1: 0x50c83a1c, Data2: 0xe072, Data3: 0x4c48, Data4: [8]byte{0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0}}
	iidID3D11Texture2D = windows.GUID{Data1: 0x6f15aaf2, Data2: 0xd208, Data3: 0x4e89, Data4: [8]byte{0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c}}
	iidID3D11VideoDevice = windows.GUID{Data1: 0x10ec4d5b, Data2: 0x975a, Data3: 0x4689, Data4: [8]byte{0xb9, 0xe4, 0xd0, 0xaa, 0xc3, 0x0f, 0xe3, 0x33}}
	iidID3D11VideoContext = windows.GUID{Data1: 0x61f21c45, Data2: 0x3c0e, Data3: 0x4a74, Data4: [8]byte{0x9c, 0xea, 0x67, 0x10, 0x0d, 0x9a, 0xd5, 0xe4}}
	iidID3D11Multithread = windows.GUID{Data1: 0x9b7e4e00, Data2: 0x342c, Data3: 0x4106, Data4: [8]byte{0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0}}

	iidIMFTransform           = windows.GUID{Data1: 0xbf94c121, Data2: 0x5b05, Data3: 0x4e6f, Data4: [8]byte{0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d}}
	iidIMFMediaEventGenerator = windows.GUID{Data1: 0x2cd0bd52, Data2: 0xbcd5, Data3: 0x4b89, Data4: [8]byte{0xb6, 0x2c, 0xea, 0xdc, 0x0c, 0x03, 0x1e, 0x7d}}
	iidIMF2DBuffer            = windows.GUID{Data1: 0x7dc9d5f9, Data2: 0x9ed9, Data3: 0x44ec, Data4: [8]byte{0x9b, 0xbf, 0x06, 0x00, 0xbb, 0x58, 0x9f, 0xbb}}
	iidICodecAPI              = windows.GUID{Data1: 0x901db4c7, Data2: 0x31ce, Data3: 0x41a2, Data4: [8]byte{0x85, 0xdc, 0x8f, 0xa0, 0xbf, 0x41, 0xb8, 0xda}}

	clsidCMSH264EncoderMFT = windows.GUID{Data1: 0x6ca50344, Data2: 0x051a, Data3: 0x4ded, Data4: [8]byte{0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35}}
	clsidCMSH264DecoderMFT = windows.GUID{Data1: 0x62ce7e72, Data2: 0x4c71, Data3: 0x4d20, Data4: [8]byte{0xb1, 0x5d, 0x45, 0x28, 0x31, 0xa8, 0x7d, 0x9d}}

	mftCategoryVideoEncoder = windows.GUID{Data1: 0xf79eac7d, Data2: 0xe545, Data3: 0x4387, Data4: [8]byte{0xbd, 0xee, 0xd6, 0x47, 0xd7, 0xbd, 0xe4, 0x2a}}

	mfMediaTypeVideo = windows.GUID{Data1: 0x73646976, Data2: 0x0000, Data3: 0x0010, Data4: [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}}
	mfVideoFormatH264 = windows.GUID{Data1: 0x34363248, Data2: 0x0000, Data3: 0x0010, Data4: [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}} // FCC('H264')
	mfVideoFormatNV12 = windows.GUID{Data1: 0x3231564e, Data2: 0x0000, Data3: 0x0010, Data4: [8]byte{0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71}} // FCC('NV12')

	mfMTMajorType          = windows.GUID{Data1: 0x48eba18e, Data2: 0xf8c9, Data3: 0x4687, Data4: [8]byte{0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f}}
	mfMTSubtype            = windows.GUID{Data1: 0xf7e34c9a, Data2: 0x42e8, Data3: 0x4714, Data4: [8]byte{0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5}}
	mfMTFrameSize          = windows.GUID{Data1: 0x1652c33d, Data2: 0xd6b2, Data3: 0x4012, Data4: [8]byte{0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d}}
	mfMTFrameRate          = windows.GUID{Data1: 0xc459a2e8, Data2: 0x3d2c, Data3: 0x4e44, Data4: [8]byte{0xb1, 0x32, 0xfe, 0xe5, 0x15, 0x6c, 0x7b, 0xb0}}
	mfMTPixelAspectRatio   = windows.GUID{Data1: 0xc6376a1e, Data2: 0x8d0a, Data3: 0x4027, Data4: [8]byte{0xbe, 0x45, 0x6d, 0x9a, 0x0a, 0xd3, 0x9b, 0xb6}}
	mfMTInterlaceMode      = windows.GUID{Data1: 0xe2724bb8, Data2: 0xe676, Data3: 0x4806, Data4: [8]byte{0xb4, 0xb2, 0xa8, 0xd6, 0xef, 0xb4, 0x4c, 0xcd}}
	mfMTAvgBitrate         = windows.GUID{Data1: 0x20332624, Data2: 0xfb0d, Data3: 0x4d9e, Data4: [8]byte{0xbd, 0x0d, 0xcb, 0xf6, 0x78, 0x6c, 0x10, 0x2e}}
	mfMTMPEG2Profile       = windows.GUID{Data1: 0xad76a80b, Data2: 0x2d5c, Data3: 0x4e0b, Data4: [8]byte{0xb3, 0x75, 0x64, 0xe5, 0x20, 0x13, 0x70, 0x36}}
	mfMTYUVMatrix          = windows.GUID{Data1: 0x3e23d450, Data2: 0x2c75, Data3: 0x4d25, Data4: [8]byte{0xa0, 0x0e, 0xb9, 0x16, 0x70, 0xd1, 0x23, 0x27}}
	mfMTVideoNominalRange  = windows.GUID{Data1: 0xc21b8ee5, Data2: 0xb956, Data3: 0x4071, Data4: [8]byte{0x8d, 0xaf, 0x32, 0x5e, 0xdf, 0x5c, 0xab, 0x11}}
	mfTransformAsync       = windows.GUID{Data1: 0xf81a699a, Data2: 0x649a, Data3: 0x497d, Data4: [8]byte{0x8c, 0x73, 0x29, 0xf8, 0xfe, 0xd6, 0xad, 0x7a}}
	mfTransformAsyncUnlock = windows.GUID{Data1: 0xe5666d6b, Data2: 0x3422, Data3: 0x4eb6, Data4: [8]byte{0xa4, 0x21, 0xda, 0x7d, 0xb1, 0xf8, 0xe2, 0x07}}
	mfLowLatency           = windows.GUID{Data1: 0x9c27891a, Data2: 0xed7a, Data3: 0x40e1, Data4: [8]byte{0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee}}

	codecAPIAVLowLatencyMode             = windows.GUID{Data1: 0x9c27891a, Data2: 0xed7a, Data3: 0x40e1, Data4: [8]byte{0x88, 0xe8, 0xb2, 0x27, 0x27, 0xa0, 0x24, 0xee}}
	codecAPIAVEncCommonLowLatency        = windows.GUID{Data1: 0x9d3ecd55, Data2: 0x89e8, Data3: 0x490a, Data4: [8]byte{0x97, 0x0a, 0x0c, 0x95, 0x48, 0xd5, 0xa5, 0x6e}}
	codecAPIAVEncCommonRateControlMode   = windows.GUID{Data1: 0x1c0608e9, Data2: 0x370c, Data3: 0x4710, Data4: [8]byte{0x8a, 0x58, 0xcb, 0x61, 0x81, 0xc4, 0x24, 0x23}}
	codecAPIAVEncCommonMeanBitRate       = windows.GUID{Data1: 0xf7222374, Data2: 0x2144, Data3: 0x4815, Data4: [8]byte{0xb5, 0x50, 0xa3, 0x7f, 0x8e, 0x12, 0xee, 0x52}}
	codecAPIAVEncCommonMaxBitRate        = windows.GUID{Data1: 0x9651eae4, Data2: 0x39b9, Data3: 0x4ebf, Data4: [8]byte{0x85, 0xef, 0xd7, 0xf4, 0x44, 0xec, 0x74, 0x65}}
	codecAPIAVEncCommonBufferSize        = windows.GUID{Data1: 0x0db96574, Data2: 0xb6a4, Data3: 0x4c8b, Data4: [8]byte{0x81, 0x06, 0x37, 0x73, 0xde, 0x03, 0x10, 0xcd}}
	codecAPIAVEncCommonQuality           = windows.GUID{Data1: 0xfcbf57a3, Data2: 0x7ea5, Data3: 0x4b0c, Data4: [8]byte{0x96, 0x44, 0x69, 0xb4, 0x0c, 0x39, 0xc3, 0x91}}
	codecAPIAVEncCommonQualityVsSpeed    = windows.GUID{Data1: 0x98332df8, Data2: 0x03cd, Data3: 0x476b, Data4: [8]byte{0x89, 0xfa, 0x3f, 0x9e, 0x44, 0x2d, 0xec, 0x9f}}
	codecAPIAVEncH264CABACEnable         = windows.GUID{Data1: 0xee6cad62, Data2: 0xd305, Data3: 0x4248, Data4: [8]byte{0xa5, 0x0e, 0xe1, 0xb2, 0x55, 0xf7, 0xca, 0xf8}}
	codecAPIAVEncMPVGOPSize              = windows.GUID{Data1: 0x95f31b26, Data2: 0x95a4, Data3: 0x41aa, Data4: [8]byte{0x93, 0x03, 0x24, 0x6a, 0x7f, 0xc6, 0xee, 0xf1}}
	codecAPIAVEncMPVDefaultBPictureCount = windows.GUID{Data1: 0x8d390aac, Data2: 0xdc5c, Data3: 0x4200, Data4: [8]byte{0xb5, 0x7f, 0x81, 0x4d, 0x04, 0xba, 0xba, 0xb2}}
	codecAPIAVEncVideoForceKeyFrame      = windows.GUID{Data1: 0x398c1b98, Data2: 0x8353, Data3: 0x475a, Data4: [8]byte{0x9e, 0xf2, 0x8f, 0x26, 0x5d, 0x26, 0x03, 0x45}}
	codecAPIAVDecVideoAccelerationH264   = windows.GUID{Data1: 0xf7db8a2f, Data2: 0x4f48, Data3: 0x4ee8, Data4: [8]byte{0xae, 0x31, 0x8b, 0x6e, 0xbe, 0x55, 0x8a, 0xe2}}
)

// comVariant matches Win32 VARIANT on amd64 (24 bytes).
type comVariant struct {
	vt   uint16
	res1 uint16
	res2 uint16
	res3 uint16
	val  uint64
	pad  uint64
}

const (
	vtBool = 11
	vtUI4  = 19
)

func variantBool(v bool) comVariant {
	var b uint64
	if v {
		b = 0xFFFF // VARIANT_TRUE
	}
	return comVariant{vt: vtBool, val: b}
}

func variantUI4(v uint32) comVariant {
	return comVariant{vt: vtUI4, val: uint64(v)}
}

func packUint64HiLo(hi, lo uint32) uint64 {
	return (uint64(hi) << 32) | uint64(lo)
}

func unpackUint64HiLo(v uint64) (hi, lo uint32) {
	return uint32(v >> 32), uint32(v & 0xFFFFFFFF)
}

// nativePtr converts an OS/COM-allocated native pointer (never a Go heap
// address) returned via syscall into unsafe.Pointer cleanly for go vet.
func nativePtr(addr uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&addr))
}

// comCall invokes a COM interface method by its exact 0-based vtable index.
func comCall(obj uintptr, slot uintptr, args ...uintptr) uintptr {
	vtbl := *(*uintptr)(nativePtr(obj))
	fn := *(*uintptr)(nativePtr(vtbl + slot*unsafe.Sizeof(uintptr(0))))
	callArgs := make([]uintptr, 0, 1+len(args))
	callArgs = append(callArgs, obj)
	callArgs = append(callArgs, args...)
	hr, _, _ := syscall.SyscallN(fn, callArgs...)
	return hr
}

func hrSucceeded(hr uintptr) bool {
	return int32(uint32(hr)) >= 0
}

func hrErr(op string, hr uintptr) error {
	return fmt.Errorf("%s failed: HRESULT 0x%08X", op, uint32(hr))
}

func comQueryInterface(obj uintptr, iid *windows.GUID) (uintptr, error) {
	if obj == 0 {
		return 0, fmt.Errorf("QueryInterface on nil object")
	}
	var out uintptr
	hr := comCall(obj, 0, uintptr(unsafe.Pointer(iid)), uintptr(unsafe.Pointer(&out)))
	if !hrSucceeded(hr) || out == 0 {
		return 0, hrErr("QueryInterface", hr)
	}
	return out, nil
}

func comRelease(obj uintptr) {
	if obj != 0 {
		comCall(obj, 2)
	}
}

func coInitMTA() (needUninit bool, err error) {
	hr, _, _ := procCoInitializeEx.Call(0, coinitMultithreaded)
	code := uint32(hr)
	if code == hresultOK || code == hresultFalse {
		return true, nil
	}
	if code == rpcEChangedMode {
		return false, nil
	}
	return false, hrErr("CoInitializeEx", hr)
}

func coUninit(need bool) {
	if need {
		procCoUninitialize.Call()
	}
}

// IMFAttributes helper calls (vtable slots verified from mfobjects.h).
func mfAttrSetGUID(attr uintptr, key *windows.GUID, val *windows.GUID) error {
	hr := comCall(attr, 24, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(val)))
	if !hrSucceeded(hr) {
		return hrErr("IMFAttributes.SetGUID", hr)
	}
	return nil
}

func mfAttrSetUINT32(attr uintptr, key *windows.GUID, val uint32) error {
	hr := comCall(attr, 21, uintptr(unsafe.Pointer(key)), uintptr(val))
	if !hrSucceeded(hr) {
		return hrErr("IMFAttributes.SetUINT32", hr)
	}
	return nil
}

func mfAttrSetUINT64(attr uintptr, key *windows.GUID, val uint64) error {
	hr := comCall(attr, 22, uintptr(unsafe.Pointer(key)), uintptr(val))
	if !hrSucceeded(hr) {
		return hrErr("IMFAttributes.SetUINT64", hr)
	}
	return nil
}

func mfAttrGetUINT32(attr uintptr, key *windows.GUID) (uint32, error) {
	var val uint32
	hr := comCall(attr, 7, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&val)))
	if !hrSucceeded(hr) {
		return 0, hrErr("IMFAttributes.GetUINT32", hr)
	}
	return val, nil
}

func mfAttrGetUINT64(attr uintptr, key *windows.GUID) (uint64, error) {
	var val uint64
	hr := comCall(attr, 8, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&val)))
	if !hrSucceeded(hr) {
		return 0, hrErr("IMFAttributes.GetUINT64", hr)
	}
	return val, nil
}

func mfAttrGetGUID(attr uintptr, key *windows.GUID) (windows.GUID, error) {
	var val windows.GUID
	hr := comCall(attr, 10, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&val)))
	if !hrSucceeded(hr) {
		return windows.GUID{}, hrErr("IMFAttributes.GetGUID", hr)
	}
	return val, nil
}
