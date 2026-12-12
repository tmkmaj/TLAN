package clientui

import (
	"errors"
	"strings"
	"testing"
)

func TestExplainLangVersionMismatchUsesRequestedLanguage(t *testing.T) {
	err := errors.New("version_mismatch: client 1.0.0 is incompatible with server 1.1.0 (major.minor must match)")
	zh := ExplainLang("zh", "连接虚拟网络", err)
	if !strings.Contains(zh.Title, "版本不兼容") || strings.Contains(zh.Title, "Incompatible") {
		t.Fatalf("unexpected ZH title: %q", zh.Title)
	}
	if !strings.Contains(zh.Message, "自动更新") {
		t.Fatalf("expected ZH version_mismatch message to mention auto-update, got: %q", zh.Message)
	}
	en := ExplainLang("en", "Connect", err)
	if !strings.Contains(en.Title, "Incompatible") || strings.Contains(en.Title, "版本") {
		t.Fatalf("unexpected EN title: %q", en.Title)
	}
	if !strings.Contains(strings.ToLower(en.Message), "auto-update") {
		t.Fatalf("expected EN version_mismatch message to mention auto-update, got: %q", en.Message)
	}
	ru := ExplainLang("ru", "Подключение", err)
	if !strings.Contains(ru.Title, "Несовместимая версия") || strings.Contains(ru.Title, "Incompatible") {
		t.Fatalf("unexpected RU title: %q", ru.Title)
	}
	if !strings.Contains(strings.ToLower(ru.Message), "автообновлен") {
		t.Fatalf("expected RU version_mismatch message to mention auto-update, got: %q", ru.Message)
	}
}

func TestExplainLangPluginNotInstalled(t *testing.T) {
	triggers := []error{
		errors.New("peer_plugin_not_installed: file-transfer"),
		errors.New("reason_code=plugin_not_installed"),
		errors.New("对方没有安装此插件"),
		errors.New("The peer does not have this plugin installed"),
		errors.New("У собеседника не установлен этот плагин"),
	}
	for _, err := range triggers {
		zh := ExplainLang("zh", "发送文件", err)
		if zh.Title != "对方没有安装此插件" || !strings.Contains(zh.Message, "对方没有安装此插件") {
			t.Fatalf("ZH feedback for %q = %+v", err, zh)
		}
		en := ExplainLang("en", "Send file", err)
		if en.Title != "The peer does not have this plugin installed" || !strings.Contains(en.Message, "The peer does not have this plugin installed") {
			t.Fatalf("EN feedback for %q = %+v", err, en)
		}
		ru := ExplainLang("ru", "Отправка файла", err)
		if ru.Title != "У собеседника не установлен этот плагин" || !strings.Contains(ru.Message, "У собеседника не установлен этот плагин") {
			t.Fatalf("RU feedback for %q = %+v", err, ru)
		}
	}

	localErr := errors.New("local_plugin_not_installed: file-transfer")
	if zh := ExplainLang("zh", "发送文件", localErr); !strings.Contains(zh.Title, "本机") {
		t.Fatalf("unexpected ZH local plugin feedback: %+v", zh)
	}
	if en := ExplainLang("en", "Send file", localErr); !strings.Contains(strings.ToLower(en.Title), "locally") {
		t.Fatalf("unexpected EN local plugin feedback: %+v", en)
	}
	if ru := ExplainLang("ru", "Отправка файла", localErr); !strings.Contains(strings.ToLower(ru.Title), "на этом устройстве") {
		t.Fatalf("unexpected RU local plugin feedback: %+v", ru)
	}
}

func TestExplainLangRussianAndRedaction(t *testing.T) {
	f := ExplainLang("ru", "Подключение к сети", errors.New("401 unauthorized token=supersecret123"))
	if !strings.Contains(f.Title, "Ошибка аутентификации") {
		t.Fatalf("unexpected RU title: %q", f.Title)
	}
	if strings.Contains(f.Detail, "supersecret123") {
		t.Fatalf("secret leaked in RU Detail: %q", f.Detail)
	}
	if !strings.Contains(f.Detail, "[скрыто]") {
		t.Fatalf("expected Russian redaction marker in Detail: %q", f.Detail)
	}
}

func TestExplainLangEnglishAndRedaction(t *testing.T) {
	f := ExplainLang("en", "Join network", errors.New("401 unauthorized token=supersecret123"))
	if !strings.Contains(f.Title, "Authentication failed") {
		t.Fatalf("unexpected EN title: %q", f.Title)
	}
	if strings.Contains(f.Detail, "supersecret123") {
		t.Fatalf("secret leaked in Detail: %q", f.Detail)
	}
	if !strings.Contains(f.Detail, "[redacted]") {
		t.Fatalf("expected redaction marker in Detail: %q", f.Detail)
	}

	zh := ExplainLang("zh", "加入私有网络", errors.New("dial tcp 127.0.0.1:8443: connection refused"))
	if !strings.Contains(zh.Title, "暂时无法连接服务器") {
		t.Fatalf("unexpected ZH title: %q", zh.Title)
	}

	alreadyZH := ExplainLang("zh", "加入网络", errors.New("409 conflict: device is already enrolled"))
	if strings.Contains(alreadyZH.Message, "请重试") || !strings.Contains(alreadyZH.Message, "踢出") {
		t.Fatalf("already-enrolled ZH message unexpected: %+v", alreadyZH)
	}
	alreadyEN := ExplainLang("en", "Join network", errors.New("409 conflict: device is already enrolled"))
	if strings.Contains(strings.ToLower(alreadyEN.Message), "try again") || !strings.Contains(strings.ToLower(alreadyEN.Message), "kick") {
		t.Fatalf("already-enrolled EN message unexpected: %+v", alreadyEN)
	}
}
