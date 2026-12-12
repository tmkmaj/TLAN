//go:build windows

package main

import (
	"context"
	"errors"
	"testing"
	"unsafe"

	"github.com/private-radminlan/lanmesh/internal/clientui"
)

func TestInferAlertLevelUnifiedExclamationAcrossLanguages(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want alertLevel
	}{
		{"canceled", context.Canceled, alertWarning},
		{"frp_revision_conflict", errors.New("frp profile revision conflict"), alertWarning},
		{"route_conflict", errors.New("route_conflict"), alertError},
		{"route_observation_unavailable", errors.New("route_observation_unavailable"), alertError},
		{"mesh_dependency_down", errors.New("mesh_dependency_down"), alertError},
		{"frp_server_unreachable", errors.New("frp_server_unreachable"), alertError},
		{"frp_tls_untrusted", errors.New("frp_tls_untrusted"), alertError},
		{"frp_lease_revoked", errors.New("frp_lease_revoked"), alertError},
		{"frp_auth_rejected", errors.New("frp_auth_rejected"), alertError},
		{"frp_remote_port_denied", errors.New("frp_remote_port_denied"), alertError},
		{"frp_remote_port_busy", errors.New("frp_remote_port_busy"), alertError},
		{"frp_local_listen_busy", errors.New("frp_local_listen_busy"), alertError},
		{"frp_backend_unreachable", errors.New("frp_backend_unreachable"), alertError},
		{"frp_core_invalid", errors.New("frp_core_invalid"), alertError},
		{"frp_admin_unauthorized", errors.New("frp_admin_unauthorized"), alertError},
		{"frp_process_failed", errors.New("frp_process_failed"), alertError},
		{"frp_configuration_invalid", errors.New("frp_configuration_invalid"), alertError},
		{"unsupported_frp_feature", errors.New("unsupported_frp_feature"), alertError},
		{"cleanup_incomplete", errors.New("cleanup_incomplete"), alertError},
		{"local_plugin_not_installed", errors.New("local_plugin_not_installed"), alertError},
		{"peer_plugin_not_installed", errors.New("peer_plugin_not_installed"), alertError},
		{"version_mismatch", errors.New("version_mismatch: client version incompatible"), alertError},
		{"already_enrolled", errors.New("already enrolled"), alertError},
		{"invalid_network_password", errors.New("invalid network password"), alertError},
		{"private_enrollment_disabled", errors.New("private enrollment is disabled"), alertError},
		{"too_many_join_attempts", errors.New("too many join attempts"), alertError},
		{"unauthorized", errors.New("unauthorized"), alertError},
		{"overlaps_existing_interface", errors.New("overlaps existing interface"), alertError},
		{"interface_already_exists", errors.New("interface TLAN already exists"), alertError},
		{"wintun", errors.New("wintun create adapter"), alertError},
		{"access_denied", errors.New("access is denied"), alertError},
		{"x509", errors.New("x509: certificate signed by unknown authority"), alertError},
		{"no_such_host", errors.New("no such host"), alertError},
		{"timeout", context.DeadlineExceeded, alertError},
		{"connection_refused", errors.New("connection refused"), alertError},
		{"no_longer_a_member", errors.New("no longer a member"), alertError},
		{"pool_is_full", errors.New("pool is full"), alertError},
		{"password_too_short", errors.New("password must be at least 8 bytes"), alertError},
		{"missing_fields", errors.New("name and password are required"), alertWarning},
		{"invalid_cidr", errors.New("invalid cidr"), alertError},
		{"http_404", errors.New("404 endpoint not found"), alertError},
		{"control_unavailable", errors.New("control service unavailable"), alertError},
		{"dpapi", errors.New("cryptunprotect failed"), alertError},
		{"ttm_addtool", errors.New("ttm_addtool"), alertError},
		{"generic_unknown", errors.New("something unexpected happened"), alertError},
	}

	actions := map[string]string{
		"zh": "连接服务器",
		"en": "Connect to server",
		"ru": "Подключение к серверу",
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := make(map[string]alertLevel, 3)
			for _, lang := range []string{"zh", "en", "ru"} {
				f := clientui.ExplainLang(lang, actions[lang], tc.err)
				// Test with empty detail too so title/message alone determine the badge consistently!
				lvl := inferAlertLevel(f.Title, f.Message, "")
				if lvl == alertInfo {
					t.Fatalf("lang=%s title=%q msg=%q returned alertInfo (blue i) instead of exclamation badge (!)", lang, f.Title, f.Message)
				}
				if lvl != tc.want {
					t.Fatalf("lang=%s title=%q msg=%q level=%d, want %d", lang, f.Title, f.Message, lvl, tc.want)
				}
				got[lang] = lvl
			}
			if got["zh"] != got["en"] || got["en"] != got["ru"] {
				t.Fatalf("inconsistent alert levels across languages: %+v", got)
			}
		})
	}

	// Pure informational titles must remain alertInfo.
	for _, infoTitle := range []string{"版本信息", "Version", "Версия", "原始日志", "Raw Diagnostic Log", "Raw Log"} {
		if lvl := inferAlertLevel(infoTitle, "TLAN v1.5.0-beta-2", ""); lvl != alertInfo {
			t.Fatalf("pure info title %q got level=%d, want alertInfo (%d)", infoTitle, lvl, alertInfo)
		}
	}
}

func TestViewerBlitBilinearAndAreaBoxSmoothness(t *testing.T) {
	// Source: 120x60 vertical 1px alternating black/white stripes.
	srcW, srcH := 120, 60
	src := make([]byte, srcW*srcH*4)
	for y := 0; y < srcH; y++ {
		for x := 0; x < srcW; x++ {
			v := byte(240)
			if (x & 1) == 1 {
				v = 20
			}
			off := (y*srcW + x) * 4
			src[off+0], src[off+1], src[off+2], src[off+3] = v, v, v, 255
		}
	}

	// 1. Moderate downscale (1.5x -> bilinear path: 120x60 -> 80x40).
	dstBilin := make([]byte, 80*40*4)
	blitBGRAToBackbuffer(uintptr(unsafe.Pointer(&dstBilin[0])), 80, 40, 0, 0, 80, 40, src, srcW, srcH, srcW*4)
	// Verify intermediate anti-aliased pixels exist (not purely 20 and 240 like nearest-neighbor).
	hasMidBilin := false
	for x := 4; x < 76; x++ {
		v := dstBilin[(20*80+x)*4]
		if v > 40 && v < 220 {
			hasMidBilin = true
			break
		}
	}
	if !hasMidBilin {
		t.Fatal("bilinear viewer downscale produced hard nearest-neighbor aliasing without intermediate blends")
	}

	// 2. Large downscale (2.5x -> area-box path: 120x60 -> 48x24).
	dstBox := make([]byte, 48*24*4)
	blitBGRAToBackbuffer(uintptr(unsafe.Pointer(&dstBox[0])), 48, 24, 0, 0, 48, 24, src, srcW, srcH, srcW*4)
	vBox := int(dstBox[(12*48+24)*4])
	if vBox < 90 || vBox > 170 {
		t.Fatalf("area-box 2.5x downscale center pixel = %d, want smooth mid-gray in [90..170]", vBox)
	}
}
