//go:build windows

package remotedesktop

import (
	"errors"
	"fmt"
	"runtime"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type mftRegisterTypeInfo struct {
	guidMajorType windows.GUID
	guidSubtype   windows.GUID
}

type mftOutputStreamInfo struct {
	dwFlags     uint32
	cbSize      uint32
	cbAlignment uint32
}

type mftOutputDataBuffer struct {
	dwStreamID uint32
	_pad0      uint32
	pSample    uintptr
	dwStatus   uint32
	_pad1      uint32
	pEvents    uintptr
}

// --- Windows Media Foundation H.264 Hardware / Software Encoder ---

type mfEncReq struct {
	op         int // 0=encode, 1=configure, 2=close, 3=setBitrate
	frame      *CapturedFrame
	forceKF    bool
	w, h       int
	fps, bps   int
	respEncode chan mfEncResp
	respErr    chan error
}

type mfEncResp struct {
	out *EncodedFrame
	err error
}

// MFH264Encoder implements VideoEncoder using Windows Media Foundation H.264 MFT:
//   - Tier 1: Hardware GPU encoder via MFTEnumEx (NVENC / AMD AMF / Intel QSV)
//   - Tier 2: Built-in OS software encoder (CLSID_CMSH264EncoderMFT)
// All COM calls stay pinned to one MTA OS thread.
type MFH264Encoder struct {
	reqCh    chan mfEncReq
	doneCh   chan struct{}
	name     atomic.Value // string
	forceKF  atomic.Bool
}

// NewMFH264Encoder creates a low-latency Media Foundation H.264 encoder.
func NewMFH264Encoder(width, height, fps, bitrateBPS int) (*MFH264Encoder, error) {
	if width <= 0 {
		width = 1280
	}
	if height <= 0 {
		height = 720
	}
	width &^= 1
	height &^= 1
	if fps <= 0 {
		fps = 60
	}
	if bitrateBPS <= 0 {
		bitrateBPS = 6_000_000
	}

	initCh := make(chan struct {
		name string
		err  error
	}, 1)
	e := &MFH264Encoder{
		reqCh:  make(chan mfEncReq, 1),
		doneCh: make(chan struct{}),
	}
	go e.runThread(width, height, fps, bitrateBPS, initCh)
	res := <-initCh
	if res.err != nil {
		return nil, res.err
	}
	e.name.Store(res.name)
	return e, nil
}

func (e *MFH264Encoder) Name() string {
	if v, ok := e.name.Load().(string); ok && v != "" {
		return v
	}
	return "H.264 (MF)"
}

func (e *MFH264Encoder) CodecWire() byte { return CodecWireH264 }
func (e *MFH264Encoder) ForceKeyFrame()  { e.forceKF.Store(true) }

func (e *MFH264Encoder) Configure(width, height, fps, bitrateBPS int) error {
	width &^= 1
	height &^= 1
	resp := make(chan error, 1)
	select {
	case e.reqCh <- mfEncReq{op: 1, w: width, h: height, fps: fps, bps: bitrateBPS, respErr: resp}:
	case <-e.doneCh:
		return errors.New("mf encoder closed")
	}
	select {
	case err := <-resp:
		return err
	case <-e.doneCh:
		return errors.New("mf encoder closed")
	}
}

// SetBitrate updates the live H.264 target bitrate via ICodecAPI without
// recreating the MFT (zero keyframe flash or stall).
func (e *MFH264Encoder) SetBitrate(bitrateBPS int) error {
	if bitrateBPS <= 0 {
		return nil
	}
	resp := make(chan error, 1)
	select {
	case e.reqCh <- mfEncReq{op: 3, bps: bitrateBPS, respErr: resp}:
	case <-e.doneCh:
		return errors.New("mf encoder closed")
	}
	select {
	case err := <-resp:
		return err
	case <-e.doneCh:
		return errors.New("mf encoder closed")
	}
}

func (e *MFH264Encoder) Encode(frame *CapturedFrame, forceKeyFrame bool) (*EncodedFrame, error) {
	if frame == nil || len(frame.BGRA) == 0 {
		return nil, nil
	}
	if e.forceKF.Swap(false) {
		forceKeyFrame = true
	}
	resp := make(chan mfEncResp, 1)
	select {
	case e.reqCh <- mfEncReq{op: 0, frame: frame, forceKF: forceKeyFrame, respEncode: resp}:
	case <-e.doneCh:
		return nil, errors.New("mf encoder closed")
	}
	select {
	case r := <-resp:
		return r.out, r.err
	case <-e.doneCh:
		return nil, errors.New("mf encoder closed")
	}
}

func (e *MFH264Encoder) Close() error {
	resp := make(chan error, 1)
	select {
	case e.reqCh <- mfEncReq{op: 2, respErr: resp}:
		<-resp
	case <-e.doneCh:
	}
	return nil
}

type mfEncState struct {
	mft        uintptr
	evGen      uintptr
	codecAPI   uintptr
	async      bool
	hardware   bool
	outProvides bool
	outBufSize uint32
	width      int
	height     int
	fps        int
	bitrateBPS int
	frameIdx   int64
	nv12Buf    []byte
	needInput  int
	outQueue   [][]byte
	spsPPS     []byte
}

func (s *mfEncState) release() {
	if s.mft != 0 {
		comCall(s.mft, 23, mftMessageNotifyEndOfStream, 0)
		comCall(s.mft, 23, mftMessageNotifyEndStream, 0)
	}
	comRelease(s.codecAPI)
	comRelease(s.evGen)
	comRelease(s.mft)
	s.codecAPI, s.evGen, s.mft = 0, 0, 0
}

func createMFEncoderState(w, h, fps, bps int) (*mfEncState, error) {
	// Tier 1: try hardware GPU H.264 MFT (NVENC / AMD AMF / Intel QuickSync).
	if st, err := tryCreateHardwareH264MFT(w, h, fps, bps); err == nil {
		return st, nil
	}
	// Tier 2: built-in OS Software H.264 MFT (CLSID_CMSH264EncoderMFT).
	return createSoftwareH264MFT(w, h, fps, bps)
}

func tryCreateHardwareH264MFT(w, h, fps, bps int) (*mfEncState, error) {
	outType := mftRegisterTypeInfo{
		guidMajorType: mfMediaTypeVideo,
		guidSubtype:   mfVideoFormatH264,
	}
	var activatesPtr uintptr
	var count uint32
	hr, _, _ := procMFTEnumEx.Call(
		uintptr(unsafe.Pointer(&mftCategoryVideoEncoder)),
		mftEnumFlagHardware|mftEnumFlagSortAndFilter,
		0,
		uintptr(unsafe.Pointer(&outType)),
		uintptr(unsafe.Pointer(&activatesPtr)),
		uintptr(unsafe.Pointer(&count)),
	)
	if !hrSucceeded(hr) || count == 0 || activatesPtr == 0 {
		return nil, fmt.Errorf("no hardware H.264 MFT found (hr=0x%08X count=%d)", uint32(hr), count)
	}
	activates := unsafe.Slice((*uintptr)(nativePtr(activatesPtr)), count)
	defer func() {
		for _, act := range activates {
			comRelease(act)
		}
		procCoTaskMemFree.Call(activatesPtr)
	}()

	var lastErr error
	for _, act := range activates {
		if act == 0 {
			continue
		}
		var mft uintptr
		// IMFActivate::ActivateObject is slot 33.
		hr = comCall(act, 33, uintptr(unsafe.Pointer(&iidIMFTransform)), uintptr(unsafe.Pointer(&mft)))
		if !hrSucceeded(hr) || mft == 0 {
			lastErr = hrErr("IMFActivate.ActivateObject", hr)
			continue
		}
		st, err := configureMFEncoderMFT(mft, true, w, h, fps, bps)
		if err != nil {
			comRelease(mft)
			comCall(act, 34) // ShutdownObject
			lastErr = err
			continue
		}
		return st, nil
	}
	if lastErr == nil {
		lastErr = errors.New("hardware H.264 MFT activation failed")
	}
	return nil, lastErr
}

func createSoftwareH264MFT(w, h, fps, bps int) (*mfEncState, error) {
	var mft uintptr
	hr, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidCMSH264EncoderMFT)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIMFTransform)),
		uintptr(unsafe.Pointer(&mft)),
	)
	if !hrSucceeded(hr) || mft == 0 {
		return nil, hrErr("CoCreateInstance(CMSH264EncoderMFT)", hr)
	}
	st, err := configureMFEncoderMFT(mft, false, w, h, fps, bps)
	if err != nil {
		comRelease(mft)
		return nil, err
	}
	return st, nil
}

func configureMFEncoderMFT(mft uintptr, hardware bool, w, h, fps, bps int) (*mfEncState, error) {
	st := &mfEncState{
		mft:        mft,
		hardware:   hardware,
		width:      w,
		height:     h,
		fps:        fps,
		bitrateBPS: bps,
		nv12Buf:    make([]byte, w*h*3/2),
	}

	// Check & unlock Async MFT if required.
	var attrs uintptr
	if hr := comCall(mft, 8, uintptr(unsafe.Pointer(&attrs))); hrSucceeded(hr) && attrs != 0 {
		if isAsync, err := mfAttrGetUINT32(attrs, &mfTransformAsync); err == nil && isAsync != 0 {
			_ = mfAttrSetUINT32(attrs, &mfTransformAsyncUnlock, 1)
			st.async = true
		}
		_ = mfAttrSetUINT32(attrs, &mfLowLatency, 1)
		comRelease(attrs)
	}
	if st.async {
		evGen, err := comQueryInterface(mft, &iidIMFMediaEventGenerator)
		if err != nil {
			return nil, fmt.Errorf("async MFT missing IMFMediaEventGenerator: %w", err)
		}
		st.evGen = evGen
	}

	// Configure low-latency, high-clarity ICodecAPI hints before setting media types.
	if capi, err := comQueryInterface(mft, &iidICodecAPI); err == nil && capi != 0 {
		st.codecAPI = capi
		applyEncoderCodecAPI(capi, fps, bps)
	}

	// 1. Set H.264 Output Media Type first (MF encoder requirement).
	// Prefer High Profile (8x8 DCT + CABAC -> significantly sharper desktop text & edges),
	// falling back to Main and Baseline only when a driver rejects High Profile.
	var hr uintptr
	var setOutOK bool
	for _, profile := range []uint32{eAVEncH264VProfileHigh, eAVEncH264VProfileMain, eAVEncH264VProfileBase} {
		outMT, err := buildMFVideoType(&mfVideoFormatH264, w, h, fps, bps, profile)
		if err != nil {
			st.release()
			return nil, err
		}
		hr = comCall(mft, 16, 0, outMT, 0) // SetOutputType
		comRelease(outMT)
		if hrSucceeded(hr) {
			setOutOK = true
			break
		}
	}
	if !setOutOK {
		st.release()
		return nil, hrErr("IMFTransform.SetOutputType(H264)", hr)
	}

	// 2. Set NV12 Input Media Type.
	inMT, err := buildMFVideoType(&mfVideoFormatNV12, w, h, fps, 0, 0)
	if err != nil {
		st.release()
		return nil, err
	}
	hr = comCall(mft, 15, 0, inMT, 0) // SetInputType
	comRelease(inMT)
	if !hrSucceeded(hr) {
		st.release()
		return nil, hrErr("IMFTransform.SetInputType(NV12)", hr)
	}

	// Query output stream sample ownership flags.
	var outInfo mftOutputStreamInfo
	if hr = comCall(mft, 7, 0, uintptr(unsafe.Pointer(&outInfo))); hrSucceeded(hr) {
		st.outProvides = (outInfo.dwFlags & (mftOutputStreamProvidesSamples | mftOutputStreamCanProvideSamples)) != 0
		st.outBufSize = outInfo.cbSize
		if st.outBufSize == 0 {
			st.outBufSize = uint32(max(w*h, 512*1024))
		}
	}

	// Re-apply key low-latency CodecAPI settings post-negotiation (some drivers
	// reset properties during SetInputType/SetOutputType).
	if st.codecAPI != 0 {
		applyEncoderCodecAPI(st.codecAPI, fps, bps)
	}

	comCall(mft, 23, mftMessageNotifyBeginStream, 0)
	comCall(mft, 23, mftMessageNotifyStartOfStream, 0)
	return st, nil
}

func applyEncoderCodecAPI(capi uintptr, fps, bps int) {
	if capi == 0 {
		return
	}
	setCodecAPIBool(capi, &codecAPIAVLowLatencyMode, true)
	setCodecAPIBool(capi, &codecAPIAVEncCommonLowLatency, true)
	setCodecAPIUI4(capi, &codecAPIAVEncCommonRateControlMode, eAVEncRateControlCBR)
	applyEncoderBitrate(capi, bps)
	setCodecAPIUI4(capi, &codecAPIAVEncCommonQuality, 85)
	setCodecAPIUI4(capi, &codecAPIAVEncCommonQualityVsSpeed, 35)
	setCodecAPIBool(capi, &codecAPIAVEncH264CABACEnable, true)
	setCodecAPIUI4(capi, &codecAPIAVEncMPVDefaultBPictureCount, 0)
	// Long GOP (10 seconds): prevents periodic giant IDR bursts every 2s that spike
	// latency at 1080p/Native; packet-loss recovery still triggers immediate PLI IDR.
	setCodecAPIUI4(capi, &codecAPIAVEncMPVGOPSize, uint32(max(fps*10, 120)))
}

func applyEncoderBitrate(capi uintptr, bps int) {
	if capi == 0 || bps <= 0 {
		return
	}
	if bps < 400_000 {
		bps = 400_000
	}
	maxBPS := bps + bps/4
	// VBV buffer ~0.5s in bytes clamped to [64 KiB, 768 KiB]: keeps IDR frames sharp
	// without allowing massive multi-megabit bursts that overflow UDP queues.
	vbvBytes := bps / 16
	if vbvBytes < 64*1024 {
		vbvBytes = 64 * 1024
	} else if vbvBytes > 768*1024 {
		vbvBytes = 768 * 1024
	}
	setCodecAPIUI4(capi, &codecAPIAVEncCommonMeanBitRate, uint32(bps))
	setCodecAPIUI4(capi, &codecAPIAVEncCommonMaxBitRate, uint32(maxBPS))
	setCodecAPIUI4(capi, &codecAPIAVEncCommonBufferSize, uint32(vbvBytes))
}

func buildMFVideoType(subtype *windows.GUID, w, h, fps, bps int, profile uint32) (uintptr, error) {
	var mt uintptr
	hr, _, _ := procMFCreateMediaType.Call(uintptr(unsafe.Pointer(&mt)))
	if !hrSucceeded(hr) || mt == 0 {
		return 0, hrErr("MFCreateMediaType", hr)
	}
	if err := mfAttrSetGUID(mt, &mfMTMajorType, &mfMediaTypeVideo); err != nil {
		comRelease(mt)
		return 0, err
	}
	if err := mfAttrSetGUID(mt, &mfMTSubtype, subtype); err != nil {
		comRelease(mt)
		return 0, err
	}
	if w > 0 && h > 0 {
		if err := mfAttrSetUINT64(mt, &mfMTFrameSize, packUint64HiLo(uint32(w), uint32(h))); err != nil {
			comRelease(mt)
			return 0, err
		}
	}
	if fps > 0 {
		_ = mfAttrSetUINT64(mt, &mfMTFrameRate, packUint64HiLo(uint32(fps), 1))
	}
	_ = mfAttrSetUINT64(mt, &mfMTPixelAspectRatio, packUint64HiLo(1, 1))
	_ = mfAttrSetUINT32(mt, &mfMTInterlaceMode, mfVideoInterlaceProgressive)
	_ = mfAttrSetUINT32(mt, &mfMTYUVMatrix, mfVideoTransferMatrixBT709)
	_ = mfAttrSetUINT32(mt, &mfMTVideoNominalRange, mfNominalRange16_235)
	if bps > 0 {
		_ = mfAttrSetUINT32(mt, &mfMTAvgBitrate, uint32(bps))
	}
	if profile > 0 {
		_ = mfAttrSetUINT32(mt, &mfMTMPEG2Profile, profile)
	}
	return mt, nil
}

func setCodecAPIBool(capi uintptr, key *windows.GUID, v bool) {
	if capi == 0 {
		return
	}
	va := variantBool(v)
	// ICodecAPI::SetValue is slot 9.
	comCall(capi, 9, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&va)))
}

func setCodecAPIUI4(capi uintptr, key *windows.GUID, v uint32) {
	if capi == 0 {
		return
	}
	va := variantUI4(v)
	comCall(capi, 9, uintptr(unsafe.Pointer(key)), uintptr(unsafe.Pointer(&va)))
}

func createMFSampleFromBytes(data []byte, sampleTime, sampleDuration int64) (uintptr, error) {
	var sample uintptr
	hr, _, _ := procMFCreateSample.Call(uintptr(unsafe.Pointer(&sample)))
	if !hrSucceeded(hr) || sample == 0 {
		return 0, hrErr("MFCreateSample", hr)
	}
	var buf uintptr
	hr, _, _ = procMFCreateMemoryBuffer.Call(uintptr(len(data)), uintptr(unsafe.Pointer(&buf)))
	if !hrSucceeded(hr) || buf == 0 {
		comRelease(sample)
		return 0, hrErr("MFCreateMemoryBuffer", hr)
	}
	var ptr uintptr
	hr = comCall(buf, 3, uintptr(unsafe.Pointer(&ptr)), 0, 0) // IMFMediaBuffer::Lock
	if !hrSucceeded(hr) || ptr == 0 {
		comRelease(buf)
		comRelease(sample)
		return 0, hrErr("IMFMediaBuffer.Lock", hr)
	}
	copy(unsafe.Slice((*byte)(nativePtr(ptr)), len(data)), data)
	comCall(buf, 4)                          // Unlock
	comCall(buf, 6, uintptr(len(data)))      // SetCurrentLength
	comCall(sample, 42, buf)                 // IMFSample::AddBuffer
	comRelease(buf)
	comCall(sample, 36, uintptr(sampleTime))     // SetSampleTime
	comCall(sample, 38, uintptr(sampleDuration)) // SetSampleDuration
	return sample, nil
}

func readMFSampleBytes(sample uintptr) ([]byte, error) {
	var buf uintptr
	// IMFSample::ConvertToContiguousBuffer is slot 41.
	hr := comCall(sample, 41, uintptr(unsafe.Pointer(&buf)))
	if !hrSucceeded(hr) || buf == 0 {
		return nil, hrErr("IMFSample.ConvertToContiguousBuffer", hr)
	}
	defer comRelease(buf)

	var ptr uintptr
	var maxLen, curLen uint32
	hr = comCall(buf, 3, uintptr(unsafe.Pointer(&ptr)), uintptr(unsafe.Pointer(&maxLen)), uintptr(unsafe.Pointer(&curLen)))
	if !hrSucceeded(hr) || ptr == 0 {
		return nil, hrErr("IMFMediaBuffer.Lock", hr)
	}
	defer comCall(buf, 4)
	if curLen == 0 {
		return nil, nil
	}
	out := make([]byte, curLen)
	copy(out, unsafe.Slice((*byte)(nativePtr(ptr)), curLen))
	return out, nil
}

func (s *mfEncState) drainOneOutput() ([]byte, error) {
	var outBuf mftOutputDataBuffer
	var allocSample uintptr
	if !s.outProvides {
		var err error
		allocSample, err = createEmptyMFSample(int(max(s.outBufSize, 512*1024)))
		if err != nil {
			return nil, err
		}
		outBuf.pSample = allocSample
	}
	var status uint32
	// IMFTransform::ProcessOutput is slot 25.
	hr := comCall(s.mft, 25, 0, 1, uintptr(unsafe.Pointer(&outBuf)), uintptr(unsafe.Pointer(&status)))
	if outBuf.pEvents != 0 {
		comRelease(outBuf.pEvents)
	}
	if !hrSucceeded(hr) {
		if allocSample != 0 {
			comRelease(allocSample)
		}
		if uint32(hr) == mfETransformNeedMoreInput {
			return nil, nil
		}
		return nil, hrErr("IMFTransform.ProcessOutput(enc)", hr)
	}
	sample := outBuf.pSample
	if sample == 0 {
		return nil, nil
	}
	data, err := readMFSampleBytes(sample)
	comRelease(sample)
	return data, err
}

func createEmptyMFSample(capacity int) (uintptr, error) {
	var sample uintptr
	hr, _, _ := procMFCreateSample.Call(uintptr(unsafe.Pointer(&sample)))
	if !hrSucceeded(hr) || sample == 0 {
		return 0, hrErr("MFCreateSample", hr)
	}
	var buf uintptr
	hr, _, _ = procMFCreateMemoryBuffer.Call(uintptr(capacity), uintptr(unsafe.Pointer(&buf)))
	if !hrSucceeded(hr) || buf == 0 {
		comRelease(sample)
		return 0, hrErr("MFCreateMemoryBuffer", hr)
	}
	comCall(sample, 42, buf)
	comRelease(buf)
	return sample, nil
}

func (s *mfEncState) encodeOne(frame *CapturedFrame, forceKF bool) (*EncodedFrame, error) {
	start := time.Now()
	if len(s.nv12Buf) != s.width*s.height*3/2 {
		s.nv12Buf = make([]byte, s.width*s.height*3/2)
	}
	ScaleBGRAToNV12(frame.BGRA, frame.Width, frame.Height, frame.Stride, s.nv12Buf, s.width, s.height)

	dur := int64(10_000_000 / max(s.fps, 15))
	ts := s.frameIdx * dur
	s.frameIdx++

	sample, err := createMFSampleFromBytes(s.nv12Buf, ts, dur)
	if err != nil {
		return nil, err
	}
	defer comRelease(sample)

	if forceKF && s.codecAPI != 0 {
		setCodecAPIUI4(s.codecAPI, &codecAPIAVEncVideoForceKeyFrame, 1)
	}

	var encoded []byte
	if s.async {
		encoded, err = s.encodeAsync(sample)
	} else {
		encoded, err = s.encodeSync(sample)
	}
	if err != nil {
		return nil, err
	}
	if len(encoded) == 0 {
		return nil, nil
	}

	isKF, spspps := inspectH264AnnexB(encoded)
	if len(spspps) > 0 {
		s.spsPPS = append([]byte(nil), spspps...)
	} else if isKF && len(s.spsPPS) > 0 {
		// Ensure every IDR frame carries SPS/PPS ahead of it for instant UDP recovery.
		prefixed := make([]byte, 0, len(s.spsPPS)+len(encoded))
		prefixed = append(prefixed, s.spsPPS...)
		prefixed = append(prefixed, encoded...)
		encoded = prefixed
	}

	codecName := "H.264 (SW)"
	if s.hardware {
		codecName = "H.264 (HW)"
	}
	return &EncodedFrame{
		Data:      encoded,
		KeyFrame:  isKF,
		CodecWire: CodecWireH264,
		CodecName: codecName,
		Width:     s.width,
		Height:    s.height,
		EncodeUs:  uint32(time.Since(start).Microseconds()),
	}, nil
}

func (s *mfEncState) encodeSync(sample uintptr) ([]byte, error) {
	// IMFTransform::ProcessInput is slot 24.
	hr := comCall(s.mft, 24, 0, sample, 0)
	if !hrSucceeded(hr) && uint32(hr) != mfENotAccepting {
		return nil, hrErr("IMFTransform.ProcessInput(enc)", hr)
	}
	data, err := s.drainOneOutput()
	if err != nil {
		return nil, err
	}
	if uint32(hr) == mfENotAccepting {
		hr2 := comCall(s.mft, 24, 0, sample, 0)
		if !hrSucceeded(hr2) {
			return data, hrErr("IMFTransform.ProcessInput(retry)", hr2)
		}
		if len(data) == 0 {
			return s.drainOneOutput()
		}
	}
	return data, nil
}

func (s *mfEncState) encodeAsync(sample uintptr) ([]byte, error) {
	// Wait until MFT signals METransformNeedInput, preserving EVERY produced output
	// frame in a FIFO queue so no H.264 P-frame is ever overwritten and dropped.
	for s.needInput == 0 {
		var ev uintptr
		// IMFMediaEventGenerator::GetEvent(0, &ev) is slot 3.
		hr := comCall(s.evGen, 3, 0, uintptr(unsafe.Pointer(&ev)))
		if !hrSucceeded(hr) || ev == 0 {
			return nil, hrErr("IMFMediaEventGenerator.GetEvent", hr)
		}
		var evType uint32
		comCall(ev, 33, uintptr(unsafe.Pointer(&evType))) // IMFMediaEvent::GetType
		comRelease(ev)
		switch evType {
		case meTransformNeedInput:
			s.needInput++
		case meTransformHaveOutput:
			out, err := s.drainOneOutput()
			if err != nil {
				return nil, err
			}
			if len(out) > 0 {
				s.outQueue = append(s.outQueue, out)
			}
		}
	}

	s.needInput--
	hr := comCall(s.mft, 24, 0, sample, 0)
	if !hrSucceeded(hr) {
		return nil, hrErr("IMFTransform.ProcessInput(async)", hr)
	}
	if len(s.outQueue) > 0 {
		out := s.outQueue[0]
		s.outQueue = s.outQueue[1:]
		return out, nil
	}

	// Wait for the output of the frame just submitted (low-latency B=0 emits promptly).
	for i := 0; i < 6; i++ {
		var ev uintptr
		hr = comCall(s.evGen, 3, 0, uintptr(unsafe.Pointer(&ev)))
		if !hrSucceeded(hr) || ev == 0 {
			return nil, hrErr("IMFMediaEventGenerator.GetEvent(out)", hr)
		}
		var evType uint32
		comCall(ev, 33, uintptr(unsafe.Pointer(&evType)))
		comRelease(ev)
		switch evType {
		case meTransformNeedInput:
			s.needInput++
			// Some async encoders request 1 initial frame before first output.
			if i >= 1 {
				return nil, nil
			}
		case meTransformHaveOutput:
			out, err := s.drainOneOutput()
			if err != nil {
				return nil, err
			}
			if len(out) > 0 {
				return out, nil
			}
		}
	}
	return nil, nil
}

func (e *MFH264Encoder) runThread(w, h, fps, bps int, initCh chan struct {
	name string
	err  error
}) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(e.doneCh)

	needUninit, _ := coInitMTA()
	defer coUninit(needUninit)

	if hr, _, _ := procMFStartup.Call(mfVersion, mfStartupFull); !hrSucceeded(hr) {
		initCh <- struct {
			name string
			err  error
		}{err: hrErr("MFStartup", hr)}
		return
	}
	defer procMFShutdown.Call()

	st, err := createMFEncoderState(w, h, fps, bps)
	if err != nil {
		initCh <- struct {
			name string
			err  error
		}{err: err}
		return
	}
	defer func() {
		if st != nil {
			st.release()
		}
	}()

	name := "H.264 (SW)"
	if st.hardware {
		name = "H.264 (HW)"
	}
	initCh <- struct {
		name string
		err  error
	}{name: name}

	for req := range e.reqCh {
		switch req.op {
		case 2: // close
			req.respErr <- nil
			return
		case 3: // live bitrate update via ICodecAPI (no MFT teardown)
			if st != nil && st.codecAPI != 0 && req.bps > 0 {
				st.bitrateBPS = req.bps
				applyEncoderBitrate(st.codecAPI, req.bps)
			}
			req.respErr <- nil
		case 1: // configure (hot resolution/FPS/bitrate switch)
			if st != nil {
				st.release()
				st = nil
			}
			newSt, cfgErr := createMFEncoderState(req.w, req.h, req.fps, req.bps)
			if cfgErr != nil {
				req.respErr <- cfgErr
				continue
			}
			st = newSt
			newName := "H.264 (SW)"
			if st.hardware {
				newName = "H.264 (HW)"
			}
			e.name.Store(newName)
			req.respErr <- nil
		case 0: // encode
			if st == nil {
				req.respEncode <- mfEncResp{err: errors.New("mf encoder uninitialized")}
				continue
			}
			out, encErr := st.encodeOne(req.frame, req.forceKF)
			if encErr != nil && st.hardware {
				// Auto-demote from hardware MFT to OS software H.264 MFT on driver hiccup.
				cw, ch, cfps, cbps := st.width, st.height, st.fps, st.bitrateBPS
				st.release()
				sw, swErr := createSoftwareH264MFT(cw, ch, cfps, cbps)
				if swErr == nil {
					st = sw
					e.name.Store("H.264 (SW)")
					out, encErr = st.encodeOne(req.frame, true)
				}
			}
			req.respEncode <- mfEncResp{out: out, err: encErr}
		}
	}
}

// inspectH264AnnexB scans Annex-B start codes to detect IDR slices (NAL type 5)
// and capture SPS/PPS (NAL types 7 & 8).
func inspectH264AnnexB(data []byte) (isKeyFrame bool, spsPPS []byte) {
	type nalSpan struct {
		start int
		end   int
		ntype byte
	}
	var spans []nalSpan
	i := 0
	n := len(data)
	for i < n-3 {
		scLen := 0
		if data[i] == 0 && data[i+1] == 0 && data[i+2] == 1 {
			scLen = 3
		} else if i < n-4 && data[i] == 0 && data[i+1] == 0 && data[i+2] == 0 && data[i+3] == 1 {
			scLen = 4
		}
		if scLen > 0 {
			if len(spans) > 0 {
				spans[len(spans)-1].end = i
			}
			hdrIdx := i + scLen
			if hdrIdx < n {
				spans = append(spans, nalSpan{start: i, end: n, ntype: data[hdrIdx] & 0x1F})
			}
			i += scLen
			continue
		}
		i++
	}
	for _, sp := range spans {
		switch sp.ntype {
		case 5:
			isKeyFrame = true
		case 7, 8:
			spsPPS = append(spsPPS, data[sp.start:sp.end]...)
		}
	}
	return isKeyFrame, spsPPS
}

// --- Windows Media Foundation Low-Latency H.264 Decoder ---

type mfDecReq struct {
	op       int // 0=decode, 1=reset, 2=close
	w, h     int
	data     []byte
	respDec  chan mfDecResp
	respErr  chan error
}

type mfDecResp struct {
	frame *DecodedFrame
	err   error
}

// MFH264Decoder decodes Annex-B H.264 frames using Windows' built-in
// CLSID_CMSH264DecoderMFT configured with MF_LOW_LATENCY=1 for zero-frame
// reorder buffering.
type MFH264Decoder struct {
	reqCh  chan mfDecReq
	doneCh chan struct{}
}

func NewMFH264Decoder() (*MFH264Decoder, error) {
	initCh := make(chan error, 1)
	d := &MFH264Decoder{
		reqCh:  make(chan mfDecReq, 1),
		doneCh: make(chan struct{}),
	}
	go d.runThread(initCh)
	if err := <-initCh; err != nil {
		return nil, err
	}
	return d, nil
}

func (d *MFH264Decoder) Name() string { return "H.264 (MF)" }

func (d *MFH264Decoder) Decode(_ byte, width, height int, data []byte) (*DecodedFrame, error) {
	if len(data) == 0 {
		return nil, nil
	}
	resp := make(chan mfDecResp, 1)
	select {
	case d.reqCh <- mfDecReq{op: 0, w: width, h: height, data: data, respDec: resp}:
	case <-d.doneCh:
		return nil, errors.New("mf decoder closed")
	}
	select {
	case r := <-resp:
		return r.frame, r.err
	case <-d.doneCh:
		return nil, errors.New("mf decoder closed")
	}
}

func (d *MFH264Decoder) Reset() {
	resp := make(chan error, 1)
	select {
	case d.reqCh <- mfDecReq{op: 1, respErr: resp}:
		<-resp
	case <-d.doneCh:
	}
}

func (d *MFH264Decoder) Close() error {
	resp := make(chan error, 1)
	select {
	case d.reqCh <- mfDecReq{op: 2, respErr: resp}:
		<-resp
	case <-d.doneCh:
	}
	return nil
}

type mfDecState struct {
	mft         uintptr
	outProvides bool
	outBufSize  uint32
	width       int
	height      int
	frameIdx    int64
}

func (s *mfDecState) release() {
	if s.mft != 0 {
		comCall(s.mft, 23, mftMessageCommandFlush, 0)
		comCall(s.mft, 23, mftMessageNotifyEndStream, 0)
	}
	comRelease(s.mft)
	s.mft = 0
}

func createMFDecoderState() (*mfDecState, error) {
	var mft uintptr
	hr, _, _ := procCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&clsidCMSH264DecoderMFT)),
		0,
		clsctxInprocServer,
		uintptr(unsafe.Pointer(&iidIMFTransform)),
		uintptr(unsafe.Pointer(&mft)),
	)
	if !hrSucceeded(hr) || mft == 0 {
		return nil, hrErr("CoCreateInstance(CMSH264DecoderMFT)", hr)
	}

	// Enable MF_LOW_LATENCY = 1 so decoder outputs every frame immediately without
	// multi-frame reorder buffering!
	var attrs uintptr
	if hr = comCall(mft, 8, uintptr(unsafe.Pointer(&attrs))); hrSucceeded(hr) && attrs != 0 {
		_ = mfAttrSetUINT32(attrs, &mfLowLatency, 1)
		comRelease(attrs)
	}
	if capi, err := comQueryInterface(mft, &iidICodecAPI); err == nil && capi != 0 {
		setCodecAPIBool(capi, &codecAPIAVLowLatencyMode, true)
		setCodecAPIUI4(capi, &codecAPIAVDecVideoAccelerationH264, 1)
		comRelease(capi)
	}

	// Set H.264 Input Media Type.
	inMT, err := buildMFVideoType(&mfVideoFormatH264, 1280, 720, 60, 0, 0)
	if err != nil {
		comRelease(mft)
		return nil, err
	}
	hr = comCall(mft, 15, 0, inMT, 0)
	comRelease(inMT)
	if !hrSucceeded(hr) {
		comRelease(mft)
		return nil, hrErr("Decoder.SetInputType(H264)", hr)
	}

	st := &mfDecState{mft: mft, width: 1280, height: 720}
	if err := st.negotiateNV12Output(); err != nil {
		st.release()
		return nil, err
	}
	comCall(mft, 23, mftMessageNotifyBeginStream, 0)
	comCall(mft, 23, mftMessageNotifyStartOfStream, 0)
	return st, nil
}

func (s *mfDecState) negotiateNV12Output() error {
	for idx := uint32(0); idx < 32; idx++ {
		var mt uintptr
		// IMFTransform::GetOutputAvailableType is slot 14.
		hr := comCall(s.mft, 14, 0, uintptr(idx), uintptr(unsafe.Pointer(&mt)))
		if !hrSucceeded(hr) || mt == 0 {
			break
		}
		sub, err := mfAttrGetGUID(mt, &mfMTSubtype)
		if err == nil && sub == mfVideoFormatNV12 {
			hr = comCall(s.mft, 16, 0, mt, 0) // SetOutputType
			if hrSucceeded(hr) {
				if fs, fErr := mfAttrGetUINT64(mt, &mfMTFrameSize); fErr == nil {
					w, h := unpackUint64HiLo(fs)
					if w > 0 && h > 0 {
						s.width = int(w)
						s.height = int(h)
					}
				}
				comRelease(mt)
				var outInfo mftOutputStreamInfo
				if hr2 := comCall(s.mft, 7, 0, uintptr(unsafe.Pointer(&outInfo))); hrSucceeded(hr2) {
					s.outProvides = (outInfo.dwFlags & (mftOutputStreamProvidesSamples | mftOutputStreamCanProvideSamples)) != 0
					s.outBufSize = outInfo.cbSize
				}
				return nil
			}
		}
		comRelease(mt)
	}
	return errors.New("H.264 decoder did not offer NV12 output type")
}

func (s *mfDecState) decodeOne(hintW, hintH int, data []byte) (*DecodedFrame, error) {
	start := time.Now()
	dur := int64(166_667)
	ts := s.frameIdx * dur
	s.frameIdx++

	sample, err := createMFSampleFromBytes(data, ts, dur)
	if err != nil {
		return nil, err
	}
	defer comRelease(sample)

	hr := comCall(s.mft, 24, 0, sample, 0) // ProcessInput
	if !hrSucceeded(hr) && uint32(hr) != mfENotAccepting {
		return nil, hrErr("Decoder.ProcessInput", hr)
	}

	var lastFrame *DecodedFrame
	for attempts := 0; attempts < 4; attempts++ {
		var outBuf mftOutputDataBuffer
		var allocSample uintptr
		if !s.outProvides {
			capBytes := int(s.outBufSize)
			minBytes := max(s.width, hintW) * max(s.height, hintH) * 2
			if capBytes < minBytes {
				capBytes = minBytes
			}
			if capBytes < 256*1024 {
				capBytes = 256 * 1024
			}
			allocSample, err = createEmptyMFSample(capBytes)
			if err != nil {
				return nil, err
			}
			outBuf.pSample = allocSample
		}

		var status uint32
		hrOut := comCall(s.mft, 25, 0, 1, uintptr(unsafe.Pointer(&outBuf)), uintptr(unsafe.Pointer(&status)))
		if outBuf.pEvents != 0 {
			comRelease(outBuf.pEvents)
		}
		code := uint32(hrOut)
		if code == mfETransformStreamChange || (status&mftOutputDataBufferFormatChange) != 0 {
			if allocSample != 0 {
				comRelease(allocSample)
			} else if outBuf.pSample != 0 {
				comRelease(outBuf.pSample)
			}
			if negErr := s.negotiateNV12Output(); negErr != nil {
				return nil, negErr
			}
			continue
		}
		if code == mfETransformNeedMoreInput {
			if allocSample != 0 {
				comRelease(allocSample)
			}
			break
		}
		if !hrSucceeded(hrOut) {
			if allocSample != 0 {
				comRelease(allocSample)
			}
			return nil, hrErr("Decoder.ProcessOutput", hrOut)
		}

		outSample := outBuf.pSample
		if outSample == 0 {
			break
		}
		w, h := s.width, s.height
		if hintW > 0 && hintH > 0 && (w <= 0 || h <= 0) {
			w, h = hintW, hintH
		}
		// Crop directly during NV12->BGRA conversion when H.264 macroblock height is
		// padded to 16px (e.g., 1080 -> 1088), eliminating a second 8-15MB allocation.
		dispW, dispH := w, h
		if hintW > 0 && hintW <= w {
			dispW = hintW
		}
		if hintH > 0 && hintH <= h {
			dispH = hintH
		}
		bgra, exErr := extractNV12SampleToBGRA(outSample, w, h, dispW, dispH)
		comRelease(outSample)
		if exErr != nil {
			return nil, exErr
		}
		lastFrame = &DecodedFrame{
			Width:     dispW,
			Height:    dispH,
			Stride:    dispW * 4,
			BGRA:      bgra,
			Codec:     "H.264 (MF)",
			DecodeMs:  float64(time.Since(start).Microseconds()) / 1000.0,
			Timestamp: time.Now(),
		}
	}
	return lastFrame, nil
}

func extractNV12SampleToBGRA(sample uintptr, srcW, srcH, dstW, dstH int) ([]byte, error) {
	if srcW <= 0 || srcH <= 0 || dstW <= 0 || dstH <= 0 {
		return nil, errors.New("invalid decoded frame dimensions")
	}
	var buf uintptr
	hr := comCall(sample, 41, uintptr(unsafe.Pointer(&buf))) // ConvertToContiguousBuffer
	if !hrSucceeded(hr) || buf == 0 {
		return nil, hrErr("Decoder.ConvertToContiguousBuffer", hr)
	}
	defer comRelease(buf)

	bgra := make([]byte, dstW*dstH*4)

	// Prefer IMF2DBuffer::Lock2D when available so non-contiguous row pitches are exact.
	if buf2d, qErr := comQueryInterface(buf, &iidIMF2DBuffer); qErr == nil && buf2d != 0 {
		defer comRelease(buf2d)
		var scan0 uintptr
		var pitch int32
		// IMF2DBuffer::Lock2D is slot 3, Unlock2D is slot 4.
		if hr2 := comCall(buf2d, 3, uintptr(unsafe.Pointer(&scan0)), uintptr(unsafe.Pointer(&pitch))); hrSucceeded(hr2) && scan0 != 0 && pitch >= int32(srcW) {
			stride := int(pitch)
			total := stride * srcH * 3 / 2
			nv12 := unsafe.Slice((*byte)(nativePtr(scan0)), total)
			NV12ToBGRACropped(nv12, srcW, srcH, stride, dstW, dstH, bgra)
			comCall(buf2d, 4)
			return bgra, nil
		}
	}

	var ptr uintptr
	var maxLen, curLen uint32
	hr = comCall(buf, 3, uintptr(unsafe.Pointer(&ptr)), uintptr(unsafe.Pointer(&maxLen)), uintptr(unsafe.Pointer(&curLen)))
	if !hrSucceeded(hr) || ptr == 0 {
		return nil, hrErr("Decoder.IMFMediaBuffer.Lock", hr)
	}
	defer comCall(buf, 4)

	minNeed := srcW * srcH * 3 / 2
	if int(curLen) < minNeed {
		return nil, fmt.Errorf("decoded NV12 buffer too small (%d < %d)", curLen, minNeed)
	}
	nv12 := unsafe.Slice((*byte)(nativePtr(ptr)), curLen)
	stride := srcW
	if int(curLen) >= srcW*srcH*3/2 {
		NV12ToBGRACropped(nv12, srcW, srcH, stride, dstW, dstH, bgra)
	}
	return bgra, nil
}

func (d *MFH264Decoder) runThread(initCh chan error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(d.doneCh)

	needUninit, _ := coInitMTA()
	defer coUninit(needUninit)

	if hr, _, _ := procMFStartup.Call(mfVersion, mfStartupFull); !hrSucceeded(hr) {
		initCh <- hrErr("MFStartup(dec)", hr)
		return
	}
	defer procMFShutdown.Call()

	st, err := createMFDecoderState()
	if err != nil {
		initCh <- err
		return
	}
	defer func() {
		if st != nil {
			st.release()
		}
	}()
	initCh <- nil

	for req := range d.reqCh {
		switch req.op {
		case 2: // close
			req.respErr <- nil
			return
		case 1: // reset
			if st != nil {
				comCall(st.mft, 23, mftMessageCommandFlush, 0)
			}
			req.respErr <- nil
		case 0: // decode
			if st == nil {
				req.respDec <- mfDecResp{err: errors.New("mf decoder uninitialized")}
				continue
			}
			f, decErr := st.decodeOne(req.w, req.h, req.data)
			req.respDec <- mfDecResp{frame: f, err: decErr}
		}
	}
}
