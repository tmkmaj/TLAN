//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/clientui"
	"github.com/private-radminlan/lanmesh/internal/plugins"
	"github.com/private-radminlan/lanmesh/internal/remotedesktop"
)

func (p *pluginsPanel) buildRemoteDesktopView() Composite {
	promptCard := roundView{
		Composite: Composite{
			AssignTo:      &p.rdPromptCard,
			Visible:       false,
			StretchFactor: 1,
			Background:    SolidColorBrush{Color: uiWhite},
			Layout:        VBox{Margins: Margins{Left: 28, Top: 28, Right: 28, Bottom: 24}, Spacing: 12, Alignment: AlignHCenterVCenter},
			Children: []Widget{
				VSpacer{StretchFactor: 1},
				newAlertBadgeView(&p.rdPromptBadge, 44, alertInfo, func() walk.Color { return uiWhite }),
				Label{AssignTo: &p.rdPromptTitle, Text: tr("尚未启用远程桌面插件", "Remote Desktop Plugin Not Enabled"), TextColor: uiInk, Font: uiFont(13, true), Alignment: AlignHCenterVCenter, NoPrefix: true},
				newWrappedTextView(&p.rdPromptDesc, tr("安装并启用内置“远程桌面”插件后，可在 TLAN 虚拟局域网内进行低延迟硬件加密远程控制，支持 360p–原画、最高帧率自动适配、多标签可拆出独立窗口与实时网络监控 HUD。", "Install and enable the built-in Remote Desktop plugin for low-latency encrypted Windows remote control over TLAN with 360p–Native scaling, auto max-Hz adaptation, detachable browser-style tabs, and live network HUD."), uiFont(9, false), func() walk.Color { return uiMuted }, func() walk.Color { return uiWhite }, 460, 4),
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true}, Children: []Widget{
					HSpacer{},
					actionButton(&p.rdPromptActionBtn, tr("安装并启用远程桌面", "Install & Enable Remote Desktop"), true, 200, p.enableOrInstallRemoteDesktop),
					HSpacer{},
				}},
				VSpacer{StretchFactor: 1},
			},
		},
		fill:   uiWhite,
		radius: 12,
		border: borderColor(uiBorder),
		hud:    false,
	}

	strip := func(children []Widget) roundView {
		return roundView{
			Composite: Composite{
				MinSize:    Size{Height: 36},
				MaxSize:    Size{Height: 36},
				Background: SolidColorBrush{Color: uiTableAlt},
				Layout:     HBox{Margins: Margins{Left: 10, Top: 4, Right: 8, Bottom: 4}, Spacing: 8},
				Children:   children,
			},
			fill:   uiTableAlt,
			radius: 8,
			border: borderColor(uiBorder),
			hud:    false,
		}
	}

	connectCard := roundView{
		Composite: Composite{
			StretchFactor: 1,
			MinSize:       Size{Width: 420, Height: 196},
			MaxSize:       Size{Height: 196},
			Background:    SolidColorBrush{Color: uiWhite},
			Layout:        VBox{Margins: Margins{Left: 16, Top: 14, Right: 16, Bottom: 12}, Spacing: 8},
			Children: []Widget{
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.rdConnectTitle, Text: tr("发起远程连接（支持批量请求）", "Remote Connect (Batch Supported)"), TextColor: uiInk, Font: uiFont(11, true), NoPrefix: true},
					HSpacer{StretchFactor: 1},
					Label{AssignTo: &p.rdConnectHint, Text: tr("仅可选择在线成员", "Online peers only"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true},
				}},
				strip([]Widget{
					Label{AssignTo: &p.rdTargetsLabel, Text: tr("未选择在线被控成员", "No online targets selected"), TextColor: uiMuted, Font: uiFont(9, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
					HSpacer{StretchFactor: 1},
					headerCompactButton(&p.rdPickTargetsBtn, tr("选择成员…", "Select Peers…"), btnSecondary, 102, p.showRDTargetsPickerDialog),
				}),
				strip([]Widget{
					Label{AssignTo: &p.rdQualityCap, Text: tr("画质", "Quality"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true},
					ComboBox{
						AssignTo:     &p.rdQualityCombo,
						Model:        rdQualityComboItems(),
						CurrentIndex: 3, // 1080p
						MinSize:      Size{Width: 92, Height: 24},
						MaxSize:      Size{Width: 104, Height: 24},
						Font:         uiFont(8, false),
						OnCurrentIndexChanged: p.onRDDefaultsChanged,
					},
					Label{AssignTo: &p.rdFPSCap, Text: tr("帧率", "FPS"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true},
					ComboBox{
						AssignTo:     &p.rdFPSCombo,
						Model:        rdFPSComboItems(),
						CurrentIndex: 1, // 60fps
						MinSize:      Size{Width: 112, Height: 24},
						MaxSize:      Size{Width: 124, Height: 24},
						Font:         uiFont(8, false),
						OnCurrentIndexChanged: p.onRDDefaultsChanged,
					},
					HSpacer{StretchFactor: 1},
					CheckBox{
						AssignTo: &p.rdViewOnlyCheck,
						Text:     tr("仅观看", "View"),
						Font:     uiFont(8, false),
						OnCheckedChanged: p.onRDDefaultsChanged,
					},
				}),
				VSpacer{GreedyLocallyOnly: true},
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.rdConnectNote, Text: tr("连接虚拟局域网后可发起远程控制", "Connect Virtual LAN to request control"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
					HSpacer{StretchFactor: 1},
					compactButton(&p.rdConnectBtn, tr("发起远程连接", "Connect"), btnPrimary, 118, p.requestSelectedRDTargets),
				}},
			},
		},
		fill:   uiWhite,
		radius: 12,
		border: borderColor(uiBorder),
		hud:    false,
	}

	autoAcceptRow := Composite{
		MinSize:    Size{Height: 36},
		MaxSize:    Size{Height: 36},
		Background: SolidColorBrush{Color: uiWhite},
		Layout:     HBox{MarginsZero: true, Spacing: 8},
		Children: []Widget{
			CheckBox{
				AssignTo:      &p.rdAutoAcceptCheck,
				Checked:       false,
				MinSize:       Size{Width: 20, Height: 20},
				MaxSize:       Size{Width: 20, Height: 20},
				Accessibility: Accessibility{Name: tr("自动同意以下人员的远程控制", "Auto-accept remote control from selected peers")},
				OnCheckedChanged: func() {
					p.onRDAutoAcceptToggled()
				},
			},
			TextLabel{
				AssignTo:  &p.rdAutoAcceptLabel,
				Text:      tr("自动同意以下人员的远程控制（独立白名单）", "Auto-accept remote control from selected peers"),
				TextColor: uiInk,
				Font:      uiFont(9, false),
				NoPrefix:  true,
				OnMouseDown: func(_, _ int, button walk.MouseButton) {
					if button == walk.LeftButton && p.rdAutoAcceptCheck != nil && p.rdAutoAcceptCheck.Enabled() {
						p.rdAutoAcceptCheck.SetChecked(!p.rdAutoAcceptCheck.Checked())
					}
				},
			},
			HSpacer{},
		},
	}

	hostCard := roundView{
		Composite: Composite{
			StretchFactor: 1,
			MinSize:       Size{Width: 420, Height: 196},
			MaxSize:       Size{Height: 196},
			Background:    SolidColorBrush{Color: uiWhite},
			Layout:        VBox{Margins: Margins{Left: 16, Top: 14, Right: 16, Bottom: 12}, Spacing: 8},
			Children: []Widget{
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.rdHostTitle, Text: tr("被控设置与自动同意", "Host Settings & Auto-Accept"), TextColor: uiInk, Font: uiFont(11, true), NoPrefix: true},
					HSpacer{StretchFactor: 1},
					Label{AssignTo: &p.rdListenStatus, Text: "○ " + tr("未连接", "Offline"), TextColor: uiMuted, Font: uiFont(8, true), NoPrefix: true},
				}},
				strip([]Widget{
					Label{AssignTo: &p.rdDisplayCap, Text: tr("本机屏幕", "Display"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true},
					Label{AssignTo: &p.rdDisplayLabel, Text: formatLocalDisplaySummary(), TextColor: uiInk, Font: uiMonoFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
					HSpacer{StretchFactor: 1},
					headerCompactButton(&p.rdStopIncomingBtn, tr("断开被控", "Stop Host"), btnDanger, 80, p.stopAllIncomingRD),
				}),
				autoAcceptRow,
				VSpacer{GreedyLocallyOnly: true},
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.rdAutoAcceptCount, Text: trf("已选 %d 人", "%d selected", 0), TextColor: uiBlue, Font: uiFont(9, true), NoPrefix: true},
					Label{AssignTo: &p.rdAutoAcceptNames, Text: tr("尚未选择自动同意成员", "No auto-accept peers selected"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
					HSpacer{StretchFactor: 1},
					compactButton(&p.rdSelectAutoAcceptBtn, tr("选择成员…", "Select Peers…"), btnSecondary, 102, p.showRDAutoAcceptPickerDialog),
				}},
			},
		},
		fill:   uiWhite,
		radius: 12,
		border: borderColor(uiBorder),
		hud:    false,
	}

	sessionsCard := roundView{
		Composite: Composite{
			StretchFactor: 1,
			Background:    SolidColorBrush{Color: uiWhite},
			Layout:        VBox{Margins: Margins{Left: 16, Top: 12, Right: 16, Bottom: 12}, Spacing: 8},
			Children: []Widget{
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.rdSessionsTitle, Text: tr("远程会话与连接记录", "Remote Sessions & History"), TextColor: uiInk, Font: uiFont(11, true), NoPrefix: true},
					Label{AssignTo: &p.rdSessionsCount, Text: tr("0 条记录", "0 sessions"), TextColor: uiMuted, Font: uiFont(9, false), NoPrefix: true},
					HSpacer{StretchFactor: 1},
					compactButton(&p.rdOpenTabBtn, tr("打开标签页", "Open Tab"), btnSecondary, 92, p.openSelectedRDSession),
					compactButton(&p.rdPopOutBtn, tr("↗ 独立窗口", "↗ Pop Out"), btnSecondary, 96, p.popOutSelectedRDSession),
					compactButton(&p.rdDisconnectBtn, tr("断开", "Disconnect"), btnDanger, 68, p.disconnectSelectedRDSession),
					compactButton(&p.rdClearDoneBtn, tr("清除已完成", "Clear Done"), btnSecondary, 88, p.clearFinishedRDSessions),
				}},
				TableView{
					AssignTo:                    &p.rdTable,
					Model:                       p.rdModel,
					Background:                  SolidColorBrush{Color: uiWhite},
					Font:                        uiFont(9, false),
					StretchFactor:               1,
					MinSize:                     Size{Height: 150},
					CustomRowHeight:             34,
					CustomHeaderHeight:          28,
					LastColumnStretched:         true,
					SelectionHiddenWithoutFocus: true,
					AlternatingRowBG:            true,
					OnItemActivated:             p.openSelectedRDSession,
					OnCurrentIndexChanged:       p.updateRDQueueButtons,
					Columns: []TableViewColumn{
						{Title: tr("方向", "Dir"), Width: 66},
						{Title: tr("对方成员", "Peer"), Width: 210},
						{Title: tr("画质 / 帧率", "Quality / FPS"), Width: 142},
						{Title: tr("延迟 / 速率", "Ping / Rate"), Width: 132},
						{Title: tr("丢包 / 编码", "Loss / Codec"), Width: 122},
						{Title: tr("状态", "Status"), Width: 124},
					},
					StyleCell: p.styleRDTableCell,
				},
			},
		},
		fill:   uiWhite,
		radius: 12,
		border: borderColor(uiBorder),
		hud:    false,
	}

	workspace := Composite{
		AssignTo:      &p.rdWorkspace,
		Visible:       true,
		StretchFactor: 1,
		Background:    SolidColorBrush{Color: uiBackground},
		Layout:        VBox{MarginsZero: true, Spacing: 12},
		Children: []Widget{
			Composite{
				MinSize:    Size{Height: 196},
				MaxSize:    Size{Height: 196},
				Background: SolidColorBrush{Color: uiBackground},
				Layout:     HBox{MarginsZero: true, Spacing: 12, Alignment: AlignHNearVNear},
				Children: []Widget{
					connectCard,
					hostCard,
				},
			},
			sessionsCard,
		},
	}

	return Composite{
		AssignTo:      &p.remotePane,
		Visible:       false,
		StretchFactor: 1,
		Background:    SolidColorBrush{Color: uiBackground},
		Layout:        VBox{MarginsZero: true, SpacingZero: true},
		Children: []Widget{
			promptCard,
			workspace,
		},
	}
}

func rdQualityComboItems() []string {
	return []string{"360p", "480p", "720p", "1080p", tr("原画", "Native")}
}

func rdFPSComboItems() []string {
	return []string{"30 fps", "60 fps", "90 fps", "120 fps", tr("最高 (自动适配)", "Max (Auto)")}
}

func rdQualityFromIndex(idx int) remotedesktop.QualityPreset {
	switch idx {
	case 0:
		return remotedesktop.Quality360p
	case 1:
		return remotedesktop.Quality480p
	case 2:
		return remotedesktop.Quality720p
	case 3:
		return remotedesktop.Quality1080p
	case 4:
		return remotedesktop.QualityNative
	default:
		return remotedesktop.Quality1080p
	}
}

func rdIndexFromQuality(q remotedesktop.QualityPreset) int {
	switch remotedesktop.NormalizeQualityPreset(string(q)) {
	case remotedesktop.Quality360p:
		return 0
	case remotedesktop.Quality480p:
		return 1
	case remotedesktop.Quality720p:
		return 2
	case remotedesktop.Quality1080p:
		return 3
	case remotedesktop.QualityNative:
		return 4
	default:
		return 3
	}
}

func rdFPSFromIndex(idx int) int {
	switch idx {
	case 0:
		return remotedesktop.FPS30
	case 1:
		return remotedesktop.FPS60
	case 2:
		return remotedesktop.FPS90
	case 3:
		return remotedesktop.FPS120
	case 4:
		return remotedesktop.FPSMax
	default:
		return remotedesktop.FPS60
	}
}

func rdIndexFromFPS(fps int) int {
	switch fps {
	case remotedesktop.FPS30:
		return 0
	case remotedesktop.FPS60:
		return 1
	case remotedesktop.FPS90:
		return 2
	case remotedesktop.FPS120:
		return 3
	case remotedesktop.FPSMax:
		return 4
	default:
		return 1
	}
}

func formatLocalDisplaySummary() string {
	d := remotedesktop.QueryPrimaryDisplayInfo()
	return fmt.Sprintf("%dx%d · %s %dHz", d.Width, d.Height, tr("最高", "Max"), d.MaxFPS)
}

func (p *pluginsPanel) isRemoteDesktopInstalled() bool {
	if p == nil {
		return false
	}
	if p.desktop != nil && p.desktop.pluginMgr != nil {
		return p.desktop.pluginMgr.IsInstalled(core.PluginIDRemoteDesktop)
	}
	return p.previewRDInstalled
}

func (p *pluginsPanel) isRemoteDesktopEnabled() bool {
	if p == nil {
		return false
	}
	if p.desktop != nil && p.desktop.pluginMgr != nil {
		return p.desktop.pluginMgr.IsEnabled(core.PluginIDRemoteDesktop)
	}
	return p.previewRDInstalled
}

func (p *pluginsPanel) activeRDListenAddr() string {
	if p == nil {
		return ""
	}
	if p.desktop != nil && p.desktop.rdEngine != nil {
		return p.desktop.rdEngine.ListenControlAddr()
	}
	return p.previewRDListenAddr
}

func (p *pluginsPanel) currentRDConfig() remotedesktop.Config {
	if p != nil && p.desktop != nil && p.desktop.rdEngine != nil {
		return p.desktop.rdEngine.Config()
	}
	cfg := remotedesktop.DefaultConfig()
	cfg.AutoAcceptEnabled = p.previewRDAutoAccept
	cfg.AutoAcceptDeviceIDs = slices.Clone(p.previewRDAutoIDs)
	return cfg
}

func (p *pluginsPanel) retranslateRemoteDesktop() {
	if p == nil {
		return
	}
	setLabelIfChanged(p.rdPromptTitle, tr("尚未启用远程桌面插件", "Remote Desktop Plugin Not Enabled"))
	if p.rdPromptDesc != nil {
		p.rdPromptDesc.SetText(tr("安装并启用内置“远程桌面”插件后，可在 TLAN 虚拟局域网内进行低延迟硬件加密远程控制，支持 360p–原画、最高帧率自动适配、多标签可拆出独立窗口与实时网络监控 HUD。", "Install and enable the built-in Remote Desktop plugin for low-latency encrypted Windows remote control over TLAN with 360p–Native scaling, auto max-Hz adaptation, detachable browser-style tabs, and live network HUD."))
	}
	setLabelIfChanged(p.rdConnectTitle, tr("发起远程连接（支持批量请求）", "Remote Connect (Batch Supported)"))
	setLabelIfChanged(p.rdConnectHint, tr("仅可选择在线成员", "Online peers only"))
	setButtonTextIfChanged(p.rdPickTargetsBtn, tr("选择成员…", "Select Peers…"))
	setLabelIfChanged(p.rdQualityCap, tr("画质", "Quality"))
	setLabelIfChanged(p.rdFPSCap, tr("帧率", "FPS"))
	if p.rdViewOnlyCheck != nil && !p.rdViewOnlyCheck.IsDisposed() {
		_ = p.rdViewOnlyCheck.SetText(tr("仅观看", "View"))
	}
	setButtonTextIfChanged(p.rdConnectBtn, tr("发起远程连接", "Connect"))
	setLabelIfChanged(p.rdHostTitle, tr("被控设置与自动同意", "Host Settings & Auto-Accept"))
	setLabelIfChanged(p.rdDisplayCap, tr("本机屏幕", "Display"))
	setButtonTextIfChanged(p.rdStopIncomingBtn, tr("断开被控", "Stop Host"))
	if p.rdAutoAcceptLabel != nil && !p.rdAutoAcceptLabel.IsDisposed() {
		_ = p.rdAutoAcceptLabel.SetText(tr("自动同意以下人员的远程控制（独立白名单）", "Auto-accept remote control from selected peers"))
	}
	setButtonTextIfChanged(p.rdSelectAutoAcceptBtn, tr("选择成员…", "Select Peers…"))
	setLabelIfChanged(p.rdSessionsTitle, tr("远程会话与连接记录", "Remote Sessions & History"))
	setButtonTextIfChanged(p.rdOpenTabBtn, tr("打开标签页", "Open Tab"))
	setButtonTextIfChanged(p.rdPopOutBtn, tr("↗ 独立窗口", "↗ Pop Out"))
	setButtonTextIfChanged(p.rdDisconnectBtn, tr("断开", "Disconnect"))
	setButtonTextIfChanged(p.rdClearDoneBtn, tr("清除已完成", "Clear Done"))
	if p.rdTable != nil && !p.rdTable.IsDisposed() {
		_ = p.rdTable.Invalidate()
	}
}

func (p *pluginsPanel) styleRDTableCell(s *walk.CellStyle) {
	if s.Row() < 0 {
		titles := []string{tr("方向", "Dir"), tr("对方成员", "Peer"), tr("画质 / 帧率", "Quality / FPS"), tr("延迟 / 速率", "Ping / Rate"), tr("丢包 / 编码", "Loss / Codec"), tr("状态", "Status")}
		if s.Col() >= 0 && s.Col() < len(titles) {
			styleTableHeader(s, titles[s.Col()], false)
		}
		return
	}
	s.TextColor = uiInk
	if s.Row()%2 == 1 {
		s.BackgroundColor = uiTableAlt
	} else {
		s.BackgroundColor = uiWhite
	}
	if s.Row() >= len(p.rdSnapshots) {
		return
	}
	snap := p.rdSnapshots[s.Row()]
	switch s.Col() {
	case 0:
		if snap.Direction == remotedesktop.DirectionOutgoing {
			s.TextColor = uiBlue
		} else {
			s.TextColor = uiSuccess
		}
	case 3, 4:
		s.TextColor = uiMuted
	case 5:
		switch snap.State {
		case remotedesktop.StateConnected:
			s.TextColor = uiSuccess
		case remotedesktop.StateConnecting, remotedesktop.StateWaitingConsent:
			s.TextColor = uiBlue
		case remotedesktop.StateFailed, remotedesktop.StateRejected:
			s.TextColor = uiDanger
		default:
			s.TextColor = uiMuted
		}
	}
}

func (p *pluginsPanel) enableOrInstallRemoteDesktop() {
	if p == nil || p.desktop == nil {
		return
	}
	if p.desktop.smokeMode {
		p.previewRDInstalled = true
		p.rebuildCatalogRows()
		p.refreshRemoteDesktopView()
		return
	}
	if p.isRemoteDesktopInstalled() {
		p.setPluginEnabled(core.PluginIDRemoteDesktop, true)
		return
	}
	p.installManifest(core.BuiltinRemoteDesktopManifest(), func(ok bool) {
		if ok {
			p.refreshRemoteDesktopView()
		}
	})
}

func (p *pluginsPanel) refreshRemoteDesktopHeader() {
	if p == nil {
		return
	}
	addr := p.activeRDListenAddr()
	if p.rdListenStatus != nil && !p.rdListenStatus.IsDisposed() {
		if addr != "" {
			setLabelIfChanged(p.rdListenStatus, "● "+trf("监听 %s", "Listening %s", addr))
			p.rdListenStatus.SetTextColor(uiSuccess)
		} else {
			setLabelIfChanged(p.rdListenStatus, "○ "+tr("未连接虚拟局域网", "Virtual LAN Offline"))
			p.rdListenStatus.SetTextColor(uiMuted)
		}
	}
	if p.rdDisplayLabel != nil && !p.rdDisplayLabel.IsDisposed() {
		setLabelIfChanged(p.rdDisplayLabel, formatLocalDisplaySummary())
	}
	p.updateTabSummary()
}

func (p *pluginsPanel) refreshRemoteDesktopView() {
	if p == nil {
		return
	}
	enabled := p.isRemoteDesktopEnabled()
	installed := p.isRemoteDesktopInstalled()
	visChanged := false
	if p.rdPromptCard != nil && !p.rdPromptCard.IsDisposed() {
		if widgetOwnVisible(p.rdPromptCard) != !enabled {
			p.rdPromptCard.SetVisible(!enabled)
			visChanged = true
		}
	}
	if p.rdWorkspace != nil && !p.rdWorkspace.IsDisposed() {
		if widgetOwnVisible(p.rdWorkspace) != enabled {
			p.rdWorkspace.SetVisible(enabled)
			visChanged = true
		}
	}
	if !enabled {
		if installed {
			setLabelIfChanged(p.rdPromptTitle, tr("远程桌面插件已停用", "Remote Desktop Plugin Disabled"))
			setButtonTextIfChanged(p.rdPromptActionBtn, tr("立即启用远程桌面", "Enable Remote Desktop"))
		} else {
			setLabelIfChanged(p.rdPromptTitle, tr("尚未启用远程桌面插件", "Remote Desktop Plugin Not Enabled"))
			setButtonTextIfChanged(p.rdPromptActionBtn, tr("安装并启用远程桌面", "Install & Enable Remote Desktop"))
		}
		if visChanged && p.desktop != nil {
			p.desktop.requestCleanRelayout()
		}
		p.updateTabSummary()
		return
	}

	p.refreshRemoteDesktopHeader()

	// Prune targets no longer online.
	onlineMap := make(map[string]clientapi.Device)
	for _, m := range p.onlinePeersExcludingSelf() {
		onlineMap[m.ID] = m
	}
	filteredTargets := make([]string, 0, len(p.selectedRDTargetIDs))
	targetNames := make([]string, 0, len(p.selectedRDTargetIDs))
	for _, id := range p.selectedRDTargetIDs {
		if dev, ok := onlineMap[id]; ok {
			filteredTargets = append(filteredTargets, id)
			targetNames = append(targetNames, peerDisplayName(dev))
		}
	}
	p.selectedRDTargetIDs = filteredTargets
	if len(targetNames) == 0 {
		setLabelIfChanged(p.rdTargetsLabel, tr("未选择在线被控成员", "No online targets selected"))
	} else if len(targetNames) <= 2 {
		setLabelIfChanged(p.rdTargetsLabel, trf("已选 %d 人：%s", "%d selected: %s", len(targetNames), strings.Join(targetNames, "、")))
	} else {
		setLabelIfChanged(p.rdTargetsLabel, trf("已选 %d 人：%s 等", "%d selected: %s…", len(targetNames), strings.Join(targetNames[:2], "、")))
	}

	cfg := p.currentRDConfig()
	p.suppressRDDefaults = true
	if p.rdQualityCombo != nil && !p.rdQualityCombo.IsDisposed() {
		wantQ := rdIndexFromQuality(cfg.DefaultQuality)
		if p.rdQualityCombo.CurrentIndex() != wantQ {
			_ = p.rdQualityCombo.SetCurrentIndex(wantQ)
		}
	}
	if p.rdFPSCombo != nil && !p.rdFPSCombo.IsDisposed() {
		wantF := rdIndexFromFPS(cfg.DefaultFPS)
		if p.rdFPSCombo.CurrentIndex() != wantF {
			_ = p.rdFPSCombo.SetCurrentIndex(wantF)
		}
	}
	if p.rdViewOnlyCheck != nil && !p.rdViewOnlyCheck.IsDisposed() {
		if p.rdViewOnlyCheck.Checked() != cfg.DefaultViewOnly {
			p.rdViewOnlyCheck.SetChecked(cfg.DefaultViewOnly)
		}
	}
	p.suppressRDDefaults = false

	p.suppressRDAutoToggle = true
	if p.rdAutoAcceptCheck != nil && !p.rdAutoAcceptCheck.IsDisposed() {
		if p.rdAutoAcceptCheck.Checked() != cfg.AutoAcceptEnabled {
			p.rdAutoAcceptCheck.SetChecked(cfg.AutoAcceptEnabled)
		}
	}
	p.suppressRDAutoToggle = false

	setLabelIfChanged(p.rdAutoAcceptCount, trf("已选 %d 人", "%d selected", len(cfg.AutoAcceptDeviceIDs)))
	if len(cfg.AutoAcceptDeviceIDs) == 0 {
		setLabelIfChanged(p.rdAutoAcceptNames, tr("尚未选择自动同意成员", "No auto-accept peers selected"))
	} else {
		names := p.resolveMemberNames(cfg.AutoAcceptDeviceIDs)
		if len(names) <= 3 {
			setLabelIfChanged(p.rdAutoAcceptNames, strings.Join(names, "、"))
		} else {
			setLabelIfChanged(p.rdAutoAcceptNames, trf("%s 等 %d 人", "%s +%d more", strings.Join(names[:2], "、"), len(names)-2))
		}
	}

	connected := p.desktop != nil && (p.desktop.engine != nil || p.previewRDListenAddr != "")
	canConnect := connected && len(p.selectedRDTargetIDs) > 0 && !p.busy
	setButtonEnabledIfChanged(p.rdConnectBtn, canConnect)
	if !connected {
		setLabelIfChanged(p.rdConnectNote, tr("请先启动虚拟局域网后再发起远程连接", "Start Virtual LAN before requesting control"))
	} else if len(p.selectedRDTargetIDs) == 0 {
		setLabelIfChanged(p.rdConnectNote, tr("请选择 1 位或多位在线成员（支持批量请求与独立拆窗）", "Select 1+ online peers (batch & detachable tabs)"))
	} else {
		setLabelIfChanged(p.rdConnectNote, trf("将向 %d 位在线成员并发发起远程连接请求", "Ready to request control on %d online peer(s)", len(p.selectedRDTargetIDs)))
	}

	hasIncoming := false
	if p.desktop != nil && p.desktop.rdEngine != nil {
		hasIncoming = len(p.desktop.rdEngine.ActiveIncomingSessions()) > 0
	}
	setButtonEnabledIfChanged(p.rdStopIncomingBtn, hasIncoming)

	p.refreshRDSessionsTable()
	if visChanged && p.desktop != nil {
		p.desktop.requestCleanRelayout()
	}
	p.updateTabSummary()
}

func (p *pluginsPanel) resolveMemberNames(ids []string) []string {
	byID := make(map[string]string)
	for _, m := range p.channelMembersExcludingSelf() {
		byID[m.ID] = peerDisplayName(m)
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if name, ok := byID[id]; ok && name != "" {
			out = append(out, name)
		} else {
			out = append(out, shortAdminID(id))
		}
	}
	return out
}

func (p *pluginsPanel) refreshRDSessionsTable() {
	if p == nil || p.rdModel == nil {
		return
	}
	if p.desktop != nil && p.desktop.rdEngine != nil {
		p.rdSnapshots = p.desktop.rdEngine.Sessions()
	}
	rows := make([][]string, 0, len(p.rdSnapshots))
	for _, s := range p.rdSnapshots {
		dir := "→ " + tr("主控", "Ctrl")
		if s.Direction == remotedesktop.DirectionIncoming {
			dir = "← " + tr("被控", "Host")
		}
		peerCol := s.PeerName
		if s.PeerIP != "" {
			peerCol += " (" + s.PeerIP + ")"
		}
		qualFPS := "—"
		if s.Stats.Width > 0 && s.Stats.Height > 0 {
			qualFPS = fmt.Sprintf("%dx%d @ %dfps", s.Stats.Width, s.Stats.Height, max(s.Stats.TargetFPS, 1))
		} else if s.Stats.Quality != "" {
			qualFPS = fmt.Sprintf("%s · %s", qualityLabel(s.Stats.Quality), fpsLabel(s.Stats.RequestedFPS, s.Stats.TargetFPS, s.Stats.HostMaxFPS, s.Stats.FPSClamped))
		}
		pingRate := "—"
		if s.State == remotedesktop.StateConnected && s.Direction == remotedesktop.DirectionOutgoing {
			pingRate = fmt.Sprintf("%.0fms · %s", s.Stats.RTTMs, formatStreamBitrate(s.Stats.BitrateBPS))
		}
		lossCodec := "—"
		if s.Stats.Codec != "" {
			if s.Direction == remotedesktop.DirectionOutgoing && s.State == remotedesktop.StateConnected {
				lossCodec = fmt.Sprintf("%.1f%% · %s", s.Stats.PacketLossPct, s.Stats.Codec)
			} else {
				lossCodec = s.Stats.Codec
			}
		}
		rows = append(rows, []string{dir, peerCol, qualFPS, pingRate, lossCodec, formatRDSessionState(s)})
	}
	p.rdModel.setRows(rows)
	setLabelIfChanged(p.rdSessionsCount, trf("%d 条记录", "%d sessions", len(rows)))
	p.updateRDQueueButtons()
}

func formatRDSessionState(s remotedesktop.SessionSnapshot) string {
	switch s.State {
	case remotedesktop.StateConnecting:
		return tr("连接中…", "Connecting…")
	case remotedesktop.StateWaitingConsent:
		return tr("等待对方同意…", "Waiting Consent…")
	case remotedesktop.StateConnected:
		mode := tr("控制中", "Active")
		if s.ViewOnly {
			mode = tr("观看中", "Viewing")
		}
		if s.AutoAccepted {
			return mode + " (" + tr("自动同意", "Auto") + ")"
		}
		return mode
	case remotedesktop.StateRejected:
		if s.ReasonCode == remotedesktop.ReasonTimeout {
			return tr("超时未同意", "Timed Out")
		}
		return tr("对方已拒绝", "Rejected")
	case remotedesktop.StateDisconnected:
		return tr("已断开", "Disconnected")
	case remotedesktop.StateFailed:
		if s.ReasonCode == remotedesktop.ReasonPluginNotInstalled {
			return plugins.PeerPluginNotInstalledMessage(currentLang())
		}
		if s.Error != "" {
			return tr("失败：", "Failed: ") + s.Error
		}
		return tr("连接失败", "Failed")
	default:
		return string(s.State)
	}
}

func (p *pluginsPanel) updateRDQueueButtons() {
	if p == nil {
		return
	}
	canOpen := false
	canPop := false
	canDisc := false
	hasDone := false
	for _, s := range p.rdSnapshots {
		if s.State.IsTerminal() {
			hasDone = true
			break
		}
	}
	if p.rdTable != nil && !p.rdTable.IsDisposed() {
		idx := p.rdTable.CurrentIndex()
		if idx >= 0 && idx < len(p.rdSnapshots) {
			snap := p.rdSnapshots[idx]
			if !snap.State.IsTerminal() {
				canDisc = true
				if snap.Direction == remotedesktop.DirectionOutgoing && snap.State == remotedesktop.StateConnected {
					canOpen = true
					canPop = true
				}
			}
		}
	}
	setButtonEnabledIfChanged(p.rdOpenTabBtn, canOpen)
	setButtonEnabledIfChanged(p.rdPopOutBtn, canPop)
	setButtonEnabledIfChanged(p.rdDisconnectBtn, canDisc)
	setButtonEnabledIfChanged(p.rdClearDoneBtn, hasDone)
}

func (p *pluginsPanel) onRDDefaultsChanged() {
	if p == nil || p.suppressRDDefaults || p.desktop == nil || p.desktop.rdEngine == nil {
		return
	}
	cfg := p.desktop.rdEngine.Config()
	if p.rdQualityCombo != nil && !p.rdQualityCombo.IsDisposed() {
		cfg.DefaultQuality = rdQualityFromIndex(p.rdQualityCombo.CurrentIndex())
	}
	if p.rdFPSCombo != nil && !p.rdFPSCombo.IsDisposed() {
		cfg.DefaultFPS = rdFPSFromIndex(p.rdFPSCombo.CurrentIndex())
	}
	if p.rdViewOnlyCheck != nil && !p.rdViewOnlyCheck.IsDisposed() {
		cfg.DefaultViewOnly = p.rdViewOnlyCheck.Checked()
	}
	_ = p.desktop.rdEngine.UpdateConfig(cfg)
}

func (p *pluginsPanel) onRDAutoAcceptToggled() {
	if p == nil || p.suppressRDAutoToggle || p.rdAutoAcceptCheck == nil {
		return
	}
	checked := p.rdAutoAcceptCheck.Checked()
	if p.desktop != nil && p.desktop.rdEngine != nil {
		cfg := p.desktop.rdEngine.Config()
		if err := p.desktop.rdEngine.SetAutoAccept(checked, cfg.AutoAcceptDeviceIDs); err != nil {
			p.desktop.showError(tr("保存远程桌面自动同意设置", "Save remote desktop auto-accept"), err)
			return
		}
	} else {
		p.previewRDAutoAccept = checked
	}
	p.refreshRemoteDesktopView()
}

func (p *pluginsPanel) showRDAutoAcceptPickerDialog() {
	if p == nil || p.desktop == nil || p.desktop.window == nil {
		return
	}
	members := p.channelMembersExcludingSelf()
	cfg := p.currentRDConfig()
	view, err := p.buildPeerPickerDialogForPlugin(
		p.desktop.window,
		tr("选择远程桌面自动同意成员", "Select Remote Desktop Auto-Accept Peers"),
		tr("可搜索并勾选当前频道的任意成员（含在线与离线）。启用开关后，来自所选成员的远程控制请求将自动同意（独立于文件互传白名单）。", "Search and check any channel member. Remote control requests from selected peers will auto-accept when enabled (separate from File Transfer whitelist)."),
		members,
		cfg.AutoAcceptDeviceIDs,
		false,
		core.PluginIDRemoteDesktop,
	)
	if err != nil {
		p.desktop.showError(tr("打开自动同意成员选择窗口", "Open auto-accept peer picker"), err)
		return
	}
	defer view.dlg.Dispose()
	runThemedDialog(view.dlg)
	if !view.accepted {
		return
	}
	selected := view.model.selectedIDs()
	if p.desktop.rdEngine != nil {
		if err := p.desktop.rdEngine.SetAutoAccept(cfg.AutoAcceptEnabled, selected); err != nil {
			p.desktop.showError(tr("保存远程桌面自动同意白名单", "Save remote desktop whitelist"), err)
			return
		}
	} else {
		p.previewRDAutoIDs = selected
	}
	p.refreshRemoteDesktopView()
}

func (p *pluginsPanel) showRDTargetsPickerDialog() {
	if p == nil || p.desktop == nil || p.desktop.window == nil {
		return
	}
	online := p.onlinePeersExcludingSelf()
	if len(online) == 0 {
		p.desktop.showNotice(clientui.Feedback{
			Title:   tr("暂无在线成员", "No Online Peers"),
			Message: tr("当前频道没有其他在线成员，无法发起远程连接。", "There are no other online peers in the channel right now."),
		})
		return
	}
	view, err := p.buildPeerPickerDialogForPlugin(
		p.desktop.window,
		tr("选择在线被控成员（支持批量请求）", "Select Online Remote Desktop Targets"),
		tr("仅显示当前在线的频道成员，可多选并发发起远程控制请求。未安装远程桌面插件的成员会返回未安装提示。", "Showing online channel peers only. Select one or more peers for batch requests."),
		online,
		p.selectedRDTargetIDs,
		true,
		core.PluginIDRemoteDesktop,
	)
	if err != nil {
		p.desktop.showError(tr("打开被控成员选择窗口", "Open target picker"), err)
		return
	}
	defer view.dlg.Dispose()
	runThemedDialog(view.dlg)
	if !view.accepted {
		return
	}
	p.selectedRDTargetIDs = view.model.selectedIDs()
	p.refreshRemoteDesktopView()
}

func (p *pluginsPanel) requestSelectedRDTargets() {
	if p == nil || p.desktop == nil {
		return
	}
	if len(p.selectedRDTargetIDs) == 0 {
		p.desktop.showAlertDialog(p.desktop.window, alertWarning, tr("未选择被控成员", "No Targets Selected"), tr("请先选择 1 位或多位在线成员。", "Select one or more online peers first."), "")
		return
	}
	onlineMap := make(map[string]clientapi.Device)
	for _, m := range p.onlinePeersExcludingSelf() {
		onlineMap[m.ID] = m
	}
	targets := make([]clientapi.Device, 0, len(p.selectedRDTargetIDs))
	for _, id := range p.selectedRDTargetIDs {
		if dev, ok := onlineMap[id]; ok {
			targets = append(targets, dev)
		}
	}
	cfg := p.currentRDConfig()
	reqCfg := remotedesktop.StreamConfig{
		Quality:  cfg.DefaultQuality,
		FPS:      cfg.DefaultFPS,
		ViewOnly: cfg.DefaultViewOnly,
	}
	p.desktop.requestRemoteControlPeers(targets, reqCfg)
}

func (p *pluginsPanel) openSelectedRDSession() {
	if p == nil || p.desktop == nil || p.desktop.rdEngine == nil || p.desktop.rdViewer == nil || p.rdTable == nil {
		return
	}
	idx := p.rdTable.CurrentIndex()
	if idx < 0 || idx >= len(p.rdSnapshots) {
		return
	}
	snap := p.rdSnapshots[idx]
	if sess := p.desktop.rdEngine.ClientSessionByID(snap.SessionID); sess != nil && !sess.Closed() {
		p.desktop.rdViewer.OpenSession(sess)
	}
}

func (p *pluginsPanel) popOutSelectedRDSession() {
	if p == nil || p.desktop == nil || p.desktop.rdEngine == nil || p.desktop.rdViewer == nil || p.rdTable == nil {
		return
	}
	idx := p.rdTable.CurrentIndex()
	if idx < 0 || idx >= len(p.rdSnapshots) {
		return
	}
	snap := p.rdSnapshots[idx]
	if sess := p.desktop.rdEngine.ClientSessionByID(snap.SessionID); sess != nil && !sess.Closed() {
		p.desktop.rdViewer.PopOutSessionByID(sess)
	}
}

func (p *pluginsPanel) disconnectSelectedRDSession() {
	if p == nil || p.desktop == nil || p.desktop.rdEngine == nil || p.rdTable == nil {
		return
	}
	idx := p.rdTable.CurrentIndex()
	if idx < 0 || idx >= len(p.rdSnapshots) {
		return
	}
	p.desktop.rdEngine.DisconnectSession(p.rdSnapshots[idx].SessionID, remotedesktop.ReasonUserClosed)
	p.refreshRemoteDesktopView()
}

func (p *pluginsPanel) stopAllIncomingRD() {
	if p == nil || p.desktop == nil || p.desktop.rdEngine == nil {
		return
	}
	n := p.desktop.rdEngine.DisconnectAllIncoming(remotedesktop.ReasonHostDisconnected)
	if n > 0 {
		p.desktop.setStatus(trf("已断开 %d 个远程控制连接", "Disconnected %d incoming remote control session(s)", n))
	}
	p.refreshRemoteDesktopView()
}

func (p *pluginsPanel) clearFinishedRDSessions() {
	if p == nil || p.desktop == nil {
		return
	}
	if p.desktop.rdEngine != nil {
		p.desktop.rdEngine.ClearFinishedSessions()
	} else {
		p.rdSnapshots = nil
	}
	p.refreshRemoteDesktopView()
}

// --- Desktop Coordinator Methods for Remote Desktop ---

func (a *desktop) requestRemoteControlPeers(targets []clientapi.Device, reqCfg remotedesktop.StreamConfig) {
	if a == nil {
		return
	}
	if a.pluginMgr == nil || !a.pluginMgr.IsEnabled(core.PluginIDRemoteDesktop) || a.rdEngine == nil {
		a.showAlertDialog(a.window, alertWarning, tr("远程桌面插件未启用", "Remote Desktop Not Enabled"), tr("请先在插件中心安装并启用“远程桌面”插件。", "Install and enable the Remote Desktop plugin first."), "")
		return
	}
	if a.engine == nil {
		a.showAlertDialog(a.window, alertWarning, tr("虚拟局域网未连接", "Virtual LAN Offline"), tr("请先连接虚拟局域网后再发起远程控制。", "Connect Virtual LAN before requesting remote control."), "")
		return
	}

	var missing, offline, ready []clientapi.Device
	for _, peer := range targets {
		if !peer.Online {
			offline = append(offline, peer)
			continue
		}
		if !plugins.PeerHasPlugin(peer, core.PluginIDRemoteDesktop) {
			missing = append(missing, peer)
			continue
		}
		ready = append(ready, peer)
	}

	if len(missing) > 0 && len(ready) == 0 {
		names := make([]string, 0, len(missing))
		for _, m := range missing {
			names = append(names, fmt.Sprintf("%s (%s)", peerDisplayName(m), m.VirtualIP))
		}
		msg := plugins.PeerPluginNotInstalledMessage(currentLang())
		a.showAlertDialog(a.window, alertWarning, msg, msg, strings.Join(names, "\n"))
		return
	}
	if len(ready) == 0 {
		a.showAlertDialog(a.window, alertWarning, tr("无可连接的在线成员", "No Eligible Online Peers"), tr("所选成员当前均不在线或未安装远程桌面插件。", "None of the selected peers are online with Remote Desktop installed."), "")
		return
	}
	if len(missing) > 0 {
		names := make([]string, 0, len(missing))
		for _, m := range missing {
			names = append(names, peerDisplayName(m))
		}
		a.setStatus(trf("部分成员未安装远程桌面插件已跳过：%s", "Skipped peers without Remote Desktop plugin: %s", strings.Join(names, "、")))
	}

	engine := a.rdEngine
	viewer := a.rdViewer
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		results, err := engine.RequestControl(ctx, ready, reqCfg)
		a.ui(func() {
			if a.pluginsUI != nil {
				a.pluginsUI.refreshRemoteDesktopView()
			}
			if err != nil {
				if errors.Is(err, plugins.ErrPeerPluginNotInstalled) {
					msg := plugins.PeerPluginNotInstalledMessage(currentLang())
					a.showAlertDialog(a.window, alertWarning, msg, msg, "")
					return
				}
				a.showError(tr("发起远程控制", "Request remote control"), err)
				return
			}
			var opened int
			var missingRemote []string
			var failedLines []string
			for _, r := range results {
				if r.Error == nil && r.Session != nil {
					if viewer != nil {
						viewer.OpenSession(r.Session)
					}
					opened++
					continue
				}
				if errors.Is(r.Error, plugins.ErrPeerPluginNotInstalled) {
					missingRemote = append(missingRemote, peerDisplayName(r.Peer))
				} else if r.Error != nil {
					failedLines = append(failedLines, fmt.Sprintf("%s: %s", peerDisplayName(r.Peer), r.Error.Error()))
				}
			}
			if opened > 0 {
				a.setStatus(trf("已建立 %d 个远程桌面会话", "Connected %d remote desktop session(s)", opened))
			}
			if len(missingRemote) > 0 {
				msg := plugins.PeerPluginNotInstalledMessage(currentLang())
				a.showAlertDialog(a.window, alertWarning, msg, msg, strings.Join(missingRemote, "\n"))
			} else if len(failedLines) > 0 && opened == 0 {
				a.showAlertDialog(a.window, alertWarning, tr("远程连接未建立", "Remote Control Not Connected"), tr("目标成员拒绝了请求或连接失败。", "Target peer rejected the request or connection failed."), strings.Join(failedLines, "\n"))
			}
		})
	}()
}

// Right-click "远程控制…" menu action on a.peers table.
func (a *desktop) remoteControlSelectedPeer() {
	if a == nil {
		return
	}
	dev, ok := a.selectedPeerDevice()
	if !ok || dev.ID == a.identity.DeviceID.String() {
		return
	}
	if a.pluginMgr == nil || !a.pluginMgr.IsEnabled(core.PluginIDRemoteDesktop) {
		a.showAlertDialog(a.window, alertWarning, tr("远程桌面插件未启用", "Remote Desktop Not Enabled"), tr("请先在插件中心安装并启用“远程桌面”插件。", "Install and enable the Remote Desktop plugin first."), "")
		return
	}
	if !dev.Online {
		a.showAlertDialog(a.window, alertWarning, tr("成员不在线", "Peer Offline"), tr("仅支持向在线成员发起远程控制。", "Remote control can only be requested for online peers."), "")
		return
	}
	if !plugins.PeerHasPlugin(dev, core.PluginIDRemoteDesktop) {
		msg := plugins.PeerPluginNotInstalledMessage(currentLang())
		a.showAlertDialog(a.window, alertWarning, msg, msg, fmt.Sprintf("%s (%s)", peerDisplayName(dev), dev.VirtualIP))
		return
	}
	var reqCfg remotedesktop.StreamConfig
	if a.rdEngine != nil {
		c := a.rdEngine.Config()
		reqCfg = remotedesktop.StreamConfig{Quality: c.DefaultQuality, FPS: c.DefaultFPS, ViewOnly: c.DefaultViewOnly}
	} else {
		reqCfg = remotedesktop.StreamConfig{Quality: remotedesktop.Quality1080p, FPS: remotedesktop.FPS60}
	}
	if !a.isPluginMenuHidden() {
		a.openPluginsTab(pluginsSubRemoteDesktop)
	}
	a.requestRemoteControlPeers([]clientapi.Device{dev}, reqCfg)
}

func (a *desktop) handleRDSessionUpdated(_ remotedesktop.SessionSnapshot) {
	if a == nil || a.closing.Load() {
		return
	}
	a.runOnUI(func() {
		if a.pluginsUI != nil {
			a.pluginsUI.refreshRemoteDesktopView()
		}
	})
}

func (a *desktop) handleRDIncomingChanged(active []remotedesktop.SessionSnapshot) {
	if a == nil || a.closing.Load() {
		return
	}
	if a.rdHostBar != nil {
		a.rdHostBar.Update(active)
	}
	a.runOnUI(func() {
		if a.pluginsUI != nil {
			a.pluginsUI.refreshRemoteDesktopView()
		}
	})
}

func (a *desktop) handleIncomingRDRequest(ctx context.Context, req remotedesktop.IncomingRequest) (remotedesktop.Decision, error) {
	if a == nil || a.closing.Load() || a.window == nil || a.window.IsDisposed() {
		return remotedesktop.DecisionReject, nil
	}
	respCh := make(chan remotedesktop.Decision, 1)
	var mu sync.Mutex
	var activeDlg *walk.Dialog

	a.ui(func() {
		a.showWindow()
		dlg, decisionPtr, err := a.buildIncomingRDRequestDialog(a.window, req)
		if err != nil {
			respCh <- remotedesktop.DecisionReject
			return
		}
		mu.Lock()
		activeDlg = dlg
		mu.Unlock()
		defer func() {
			mu.Lock()
			activeDlg = nil
			mu.Unlock()
			dlg.Dispose()
		}()
		runThemedDialog(dlg)
		respCh <- *decisionPtr
	})

	select {
	case dec := <-respCh:
		return dec, nil
	case <-ctx.Done():
		a.ui(func() {
			mu.Lock()
			d := activeDlg
			mu.Unlock()
			if d != nil && !d.IsDisposed() {
				d.Cancel()
			}
		})
		return remotedesktop.DecisionReject, ctx.Err()
	}
}

func (a *desktop) buildIncomingRDRequestDialog(owner walk.Form, req remotedesktop.IncomingRequest) (*walk.Dialog, *remotedesktop.Decision, error) {
	var dlg *walk.Dialog
	var rejectBtn, acceptBtn, trustBtn *walk.PushButton
	decision := remotedesktop.DecisionReject

	modeText := tr("完全控制桌面（键鼠 + 剪贴板）", "Full Desktop Control (Mouse, Keyboard & Clipboard)")
	if req.ViewOnly {
		modeText = tr("仅观看屏幕（不允许键鼠操作）", "View Screen Only (No Input)")
	}
	summary := trf("成员 %s (%s) 请求远程连接您的电脑。\n请求模式：%s\n请求画质：%s · 帧率：%s",
		"Peer %s (%s) is requesting remote desktop access.\nMode: %s\nRequested: %s · %s",
		req.SenderName, req.SenderIP, modeText, qualityLabel(req.Quality), fpsLabel(req.FPS, req.FPS, 0, false))

	err := (Dialog{
		AssignTo:      &dlg,
		Title:         tr("收到远程桌面连接请求", "Incoming Remote Desktop Request"),
		Icon:          a.appIcon,
		Size:          Size{Width: 530, Height: 295},
		MinSize:       Size{Width: 480, Height: 265},
		Font:          uiFont(10, false),
		Background:    SolidColorBrush{Color: uiWhite},
		Layout:        VBox{MarginsZero: true, SpacingZero: true},
		CancelButton:  &rejectBtn,
		DefaultButton: &acceptBtn,
		Children: []Widget{
			Composite{
				StretchFactor: 1,
				Background:    SolidColorBrush{Color: uiWhite},
				Layout:        VBox{Margins: Margins{Left: 24, Top: 20, Right: 24, Bottom: 16}, Spacing: 10},
				Children: []Widget{
					Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 12}, Children: []Widget{
						newAlertBadgeView(nil, 40, alertWarning, func() walk.Color { return uiWhite }),
						Composite{Background: SolidColorBrush{Color: uiWhite}, StretchFactor: 1, Layout: VBox{MarginsZero: true, Spacing: 4}, Children: []Widget{
							heading(tr("远程桌面访问确认", "Remote Desktop Consent")),
							newWrappedTextView(nil, summary, uiFont(9, false), func() walk.Color { return uiInk }, func() walk.Color { return uiWhite }, 420, 5),
						}},
					}},
					Label{
						Text:         tr("被控期间屏幕顶部会显示悬浮提示条，可随时点击“断开”或按 Ctrl+Alt+Pause 立即终止控制。", "A floating banner appears at top-center while connected; click Stop or press Ctrl+Alt+Pause anytime."),
						TextColor:    uiMuted,
						Font:         uiFont(8, false),
						NoPrefix:     true,
						EllipsisMode: EllipsisEnd,
					},
				},
			},
			Composite{MinSize: Size{Height: 1}, MaxSize: Size{Height: 1}, Background: SolidColorBrush{Color: uiBorder}},
			Composite{
				MinSize:    Size{Height: 62},
				MaxSize:    Size{Height: 62},
				Background: SolidColorBrush{Color: uiSidebar},
				Layout:     HBox{Margins: Margins{Left: 20, Top: 14, Right: 20, Bottom: 14}, Spacing: 8},
				Children: []Widget{
					HSpacer{},
					actionButton(&rejectBtn, tr("拒绝", "Reject"), false, 84, func() {
						decision = remotedesktop.DecisionReject
						dlg.Cancel()
					}),
					actionButton(&acceptBtn, tr("同意本次", "Accept Once"), false, 102, func() {
						decision = remotedesktop.DecisionAccept
						dlg.Accept()
					}),
					actionButton(&trustBtn, tr("同意并自动信任", "Accept & Auto-Trust"), true, 152, func() {
						decision = remotedesktop.DecisionAcceptAndTrust
						dlg.Accept()
					}),
				},
			},
		},
	}).Create(owner)
	if err != nil {
		return nil, &decision, err
	}
	centerDialogOnStart(dlg, owner, 530, 295)
	return dlg, &decision, nil
}
