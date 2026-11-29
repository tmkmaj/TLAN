//go:build windows

package main

import (
	"strings"
	"sync/atomic"

	"golang.org/x/sys/windows"
)

const (
	instLangZH = "zh"
	instLangEN = "en"
	instLangRU = "ru"
)

var activeInstLang atomic.Int32 // 0 = zh, 1 = en, 2 = ru

func init() {
	dll := windows.NewLazySystemDLL("kernel32.dll")
	proc := dll.NewProc("GetUserDefaultUILanguage")
	if proc.Find() == nil {
		langID, _, _ := proc.Call()
		primary := uint16(langID) & 0x3ff
		switch primary {
		case 0x04: // LANG_CHINESE
			setInstLang(instLangZH)
		case 0x19: // LANG_RUSSIAN
			setInstLang(instLangRU)
		default:
			setInstLang(instLangEN)
		}
	}
}

func setInstLang(lang string) {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case instLangEN, "en-us", "en_us", "english":
		activeInstLang.Store(1)
	case instLangRU, "ru-ru", "ru_ru", "russian", "русский":
		activeInstLang.Store(2)
	default:
		activeInstLang.Store(0)
	}
}

func currentInstLang() string {
	switch activeInstLang.Load() {
	case 1:
		return instLangEN
	case 2:
		return instLangRU
	default:
		return instLangZH
	}
}

func cycleInstLang() string {
	switch currentInstLang() {
	case instLangZH:
		setInstLang(instLangEN)
	case instLangEN:
		setInstLang(instLangRU)
	default:
		setInstLang(instLangZH)
	}
	return currentInstLang()
}

func instLangSwitchLabel() string {
	switch currentInstLang() {
	case instLangZH:
		return "English"
	case instLangEN:
		return "Русский"
	default:
		return "简体中文"
	}
}

func tr3(zh, en, ru string) string {
	switch activeInstLang.Load() {
	case 1:
		return en
	case 2:
		return ru
	default:
		return zh
	}
}

func tr(zh, en string) string {
	switch activeInstLang.Load() {
	case 1:
		return en
	case 2:
		if ru, ok := instRuFallback[en]; ok {
			return ru
		}
		return en
	default:
		return zh
	}
}

var instRuFallback = map[string]string{
	"Stopping running TLAN instances…":          "Остановка запущенных экземпляров TLAN…",
	"Extracting client files…":                  "Копирование файлов клиента…",
	"Registering Start Menu & Apps list…":       "Создание ярлыка в меню «Пуск»…",
	"Creating Desktop shortcut…":                "Создание ярлыка на рабочем столе…",
	"Registering Windows Apps & Features entry…": "Регистрация в списке программ Windows…",
	"Configuring launch-at-login preference…":   "Настройка автозапуска Windows…",
	"Launching TLAN…":                           "Запуск TLAN…",
}
