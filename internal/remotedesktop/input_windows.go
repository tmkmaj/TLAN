//go:build windows

package remotedesktop

import (
	"sync"
	"unsafe"
)

var (
	procSendInput = modUser32RD.NewProc("SendInput")
)

const (
	inputMouse    = 0
	inputKeyboard = 1

	mouseEventMove        = 0x0001
	mouseEventLeftDown    = 0x0002
	mouseEventLeftUp      = 0x0004
	mouseEventRightDown   = 0x0008
	mouseEventRightUp     = 0x0010
	mouseEventMiddleDown  = 0x0020
	mouseEventMiddleUp    = 0x0040
	mouseEventXDown       = 0x0080
	mouseEventXUp         = 0x0100
	mouseEventWheel       = 0x0800
	mouseEventHWheel      = 0x1000
	mouseEventAbsolute    = 0x8000

	xButton1 = 0x0001
	xButton2 = 0x0002

	keyEventExtendedKey = 0x0001
	keyEventKeyUp       = 0x0002
)

// winMouseInput matches INPUT with MOUSEINPUT union on amd64 (40 bytes).
type winMouseInput struct {
	inputType uint32
	_pad      uint32
	dx        int32
	dy        int32
	mouseData uint32
	dwFlags   uint32
	time      uint32
	_pad2     uint32
	extraInfo uintptr
}

// winKeybdInput matches INPUT with KEYBDINPUT union on amd64 (40 bytes).
type winKeybdInput struct {
	inputType uint32
	_pad      uint32
	wVk       uint16
	wScan     uint16
	dwFlags   uint32
	time      uint32
	_pad2     uint32
	extraInfo uintptr
	_unionPad [8]byte
}

// WinInputInjector injects remote mouse & keyboard events on Windows using
// SendInput and tracks depressed keys so disconnect/focus-loss never leaves
// Ctrl/Alt/Shift/Win stuck down.
type WinInputInjector struct {
	mu       sync.Mutex
	downKeys map[uint16]uint8 // vkey -> flags
}

func NewWinInputInjector() *WinInputInjector {
	return &WinInputInjector{
		downKeys: make(map[uint16]uint8, 16),
	}
}

func (w *WinInputInjector) Inject(ev InputEvent) error {
	switch ev.Kind {
	case InputMouseMove:
		in := winMouseInput{
			inputType: inputMouse,
			dx:        int32(ev.X),
			dy:        int32(ev.Y),
			dwFlags:   mouseEventMove | mouseEventAbsolute,
		}
		procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))

	case InputMouseDown, InputMouseUp:
		var flags uint32 = mouseEventMove | mouseEventAbsolute
		var data uint32
		down := ev.Kind == InputMouseDown
		switch ev.Button {
		case MouseBtnLeft:
			if down {
				flags |= mouseEventLeftDown
			} else {
				flags |= mouseEventLeftUp
			}
		case MouseBtnRight:
			if down {
				flags |= mouseEventRightDown
			} else {
				flags |= mouseEventRightUp
			}
		case MouseBtnMiddle:
			if down {
				flags |= mouseEventMiddleDown
			} else {
				flags |= mouseEventMiddleUp
			}
		case MouseBtnX1:
			data = xButton1
			if down {
				flags |= mouseEventXDown
			} else {
				flags |= mouseEventXUp
			}
		case MouseBtnX2:
			data = xButton2
			if down {
				flags |= mouseEventXDown
			} else {
				flags |= mouseEventXUp
			}
		default:
			return nil
		}
		in := winMouseInput{
			inputType: inputMouse,
			dx:        int32(ev.X),
			dy:        int32(ev.Y),
			mouseData: data,
			dwFlags:   flags,
		}
		procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))

	case InputMouseWheel, InputMouseHWheel:
		var flags uint32 = mouseEventWheel
		if ev.Kind == InputMouseHWheel {
			flags = mouseEventHWheel
		}
		in := winMouseInput{
			inputType: inputMouse,
			mouseData: uint32(int32(ev.Delta)),
			dwFlags:   flags,
		}
		procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))

	case InputKeyDown, InputKeyUp:
		var flags uint32
		if ev.Flags&1 != 0 {
			flags |= keyEventExtendedKey
		}
		if ev.Kind == InputKeyUp {
			flags |= keyEventKeyUp
			w.mu.Lock()
			delete(w.downKeys, ev.VKey)
			w.mu.Unlock()
		} else {
			w.mu.Lock()
			w.downKeys[ev.VKey] = ev.Flags
			w.mu.Unlock()
		}
		in := winKeybdInput{
			inputType: inputKeyboard,
			wVk:       ev.VKey,
			wScan:     uint16(ev.Delta),
			dwFlags:   flags,
		}
		procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))

	case InputReleaseAll:
		w.ReleaseAll()
	}
	return nil
}

func (w *WinInputInjector) ReleaseAll() {
	w.mu.Lock()
	if len(w.downKeys) == 0 {
		w.mu.Unlock()
		return
	}
	keys := make([]struct {
		vk    uint16
		flags uint8
	}, 0, len(w.downKeys))
	for vk, fl := range w.downKeys {
		keys = append(keys, struct {
			vk    uint16
			flags uint8
		}{vk: vk, flags: fl})
	}
	clear(w.downKeys)
	w.mu.Unlock()

	for _, item := range keys {
		var flags uint32 = keyEventKeyUp
		if item.flags&1 != 0 {
			flags |= keyEventExtendedKey
		}
		in := winKeybdInput{
			inputType: inputKeyboard,
			wVk:       item.vk,
			dwFlags:   flags,
		}
		procSendInput.Call(1, uintptr(unsafe.Pointer(&in)), unsafe.Sizeof(in))
	}
}
