//go:build windows

package main

import (
	"fmt"
	"strings"
	"sync/atomic"

	"github.com/lxn/walk"
	"golang.org/x/sys/windows"
)

const (
	langAuto = "auto"
	langZH   = "zh"
	langEN   = "en"
	langRU   = "ru"
)

var activeLangCode atomic.Int32 // 0 = zh, 1 = en, 2 = ru

var (
	kernel32DLL              = windows.NewLazySystemDLL("kernel32.dll")
	procGetUserDefaultUILang = kernel32DLL.NewProc("GetUserDefaultUILanguage")
)

func init() {
	setActiveLanguage(resolveLanguage(langAuto))
}

func normalizeLanguage(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case langZH, "zh-cn", "zh_cn", "chinese":
		return langZH
	case langEN, "en-us", "en_us", "english":
		return langEN
	case langRU, "ru-ru", "ru_ru", "russian", "русский":
		return langRU
	default:
		return langAuto
	}
}

func languageIndex(value string) int {
	switch normalizeLanguage(value) {
	case langZH:
		return 1
	case langEN:
		return 2
	case langRU:
		return 3
	default:
		return 0
	}
}

func languageFromIndex(index int) string {
	switch index {
	case 1:
		return langZH
	case 2:
		return langEN
	case 3:
		return langRU
	default:
		return langAuto
	}
}

func detectSystemLanguage() string {
	if procGetUserDefaultUILang.Find() != nil {
		return langZH
	}
	langID, _, _ := procGetUserDefaultUILang.Call()
	primary := uint16(langID) & 0x03ff
	switch primary {
	case 0x04: // LANG_CHINESE
		return langZH
	case 0x19: // LANG_RUSSIAN
		return langRU
	default:
		return langEN
	}
}

func resolveLanguage(value string) string {
	switch normalizeLanguage(value) {
	case langZH:
		return langZH
	case langEN:
		return langEN
	case langRU:
		return langRU
	default:
		return detectSystemLanguage()
	}
}

func setActiveLanguage(lang string) {
	switch resolveLanguage(lang) {
	case langEN:
		activeLangCode.Store(1)
	case langRU:
		activeLangCode.Store(2)
	default:
		activeLangCode.Store(0)
	}
}

func currentLang() string {
	switch activeLangCode.Load() {
	case 1:
		return langEN
	case 2:
		return langRU
	default:
		return langZH
	}
}

func isEnglish() bool {
	return activeLangCode.Load() == 1
}

func isRussian() bool {
	return activeLangCode.Load() == 2
}

func nextLanguageButtonLabel() string {
	switch currentLang() {
	case langZH:
		return "English"
	case langEN:
		return "Русский"
	default:
		return "中文"
	}
}

func lookupRussian(zh, en string) string {
	if ru, ok := ruByEN[en]; ok {
		return ru
	}
	if ru, ok := ruByZH[zh]; ok {
		return ru
	}
	return en
}

func tr(zh, en string) string {
	switch activeLangCode.Load() {
	case 1:
		return en
	case 2:
		return lookupRussian(zh, en)
	default:
		return zh
	}
}

func trf(zhFmt, enFmt string, args ...any) string {
	switch activeLangCode.Load() {
	case 1:
		return fmt.Sprintf(enFmt, args...)
	case 2:
		return fmt.Sprintf(lookupRussian(zhFmt, enFmt), args...)
	default:
		return fmt.Sprintf(zhFmt, args...)
	}
}

func setLabelText(lbl *walk.Label, text string) {
	if lbl != nil {
		_ = lbl.SetText(text)
	}
}

func setButtonText(btn *walk.PushButton, text string) {
	if btn != nil {
		_ = btn.SetText(text)
	}
}
