//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/clientui"
	"github.com/private-radminlan/lanmesh/internal/filetransfer"
	"github.com/private-radminlan/lanmesh/internal/plugins"
	"golang.org/x/sys/windows"
)

func (p *pluginsPanel) buildFileTransferView() Composite {
	promptCard := roundView{
		Composite: Composite{
			MinSize:    Size{Width: 480, Height: 256},
			MaxSize:    Size{Width: 560, Height: 276},
			Background: SolidColorBrush{Color: uiWhite},
			Layout:     VBox{Margins: Margins{Left: 28, Top: 24, Right: 28, Bottom: 24}, Spacing: 12},
			Children: []Widget{
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 12, Alignment: AlignHNearVCenter}, Children: []Widget{
					newAlertBadgeView(&p.ftPromptBadge, 40, alertInfo, func() walk.Color { return uiWhite }),
					Label{AssignTo: &p.ftPromptTitle, Text: tr("文件互传插件尚未安装", "File Transfer Plugin Not Installed"), TextColor: uiInk, Font: uiFont(13, true), NoPrefix: true, StretchFactor: 1},
				}},
				newWrappedTextView(&p.ftPromptDesc, tr("安装内置文件互传插件后，可通过 TLAN 加密虚拟局域网直接向在线成员点对点发送单个或多个文件，支持接收确认弹窗、自动同意白名单与实时进度管理。", "Install the built-in File Transfer plugin to send files directly over TLAN's encrypted virtual LAN to online peers, with consent dialogs, auto-accept whitelist, and live progress."), uiFont(9, false), func() walk.Color { return uiMuted }, func() walk.Color { return uiWhite }, 460, 4),
				VSpacer{StretchFactor: 1},
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 10}, Children: []Widget{
					HSpacer{},
					heroButton(&p.ftPromptActionBtn, tr("安装文件互传插件", "Install File Transfer"), 208, p.onFileTransferPromptAction),
					HSpacer{},
				}},
			},
		},
		fill:   uiWhite,
		radius: 14,
		border: borderColor(uiBorder),
		hud:    false,
	}

	ftPromptContainer := Composite{
		AssignTo:      &p.ftPromptCard,
		Visible:       true,
		StretchFactor: 1,
		Background:    SolidColorBrush{Color: uiBackground},
		Layout:        VBox{MarginsZero: true, SpacingZero: true},
		Children: []Widget{
			VSpacer{StretchFactor: 1},
			Composite{Background: SolidColorBrush{Color: uiBackground}, Layout: HBox{MarginsZero: true}, Children: []Widget{HSpacer{}, promptCard, HSpacer{}}},
			VSpacer{StretchFactor: 1},
		},
	}

	strip := func(children []Widget) roundView {
		return roundView{
			Composite: Composite{
				MinSize:    Size{Height: 38},
				MaxSize:    Size{Height: 38},
				Background: SolidColorBrush{Color: uiTableAlt},
				Layout:     HBox{Margins: Margins{Left: 12, Top: 4, Right: 8, Bottom: 4}, Spacing: 6},
				Children:   children,
			},
			fill:   uiTableAlt,
			radius: 8,
			border: borderColor(uiBorder),
			hud:    false,
		}
	}

	sendCard := roundView{
		Composite: Composite{
			StretchFactor: 1,
			MinSize:       Size{Width: 420, Height: 184},
			MaxSize:       Size{Height: 184},
			Background:    SolidColorBrush{Color: uiWhite},
			Layout:        VBox{Margins: Margins{Left: 16, Top: 14, Right: 16, Bottom: 12}, Spacing: 8},
			Children: []Widget{
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.ftSendTitle, Text: tr("发送文件", "Send Files"), TextColor: uiInk, Font: uiFont(11, true), NoPrefix: true},
					HSpacer{StretchFactor: 1},
					Label{AssignTo: &p.ftSendHint, Text: tr("仅可选择在线成员", "Online peers only"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true},
				}},
				strip([]Widget{
					Label{AssignTo: &p.ftFilesLabel, Text: tr("未选择文件", "No files selected"), TextColor: uiMuted, Font: uiFont(9, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
					HSpacer{StretchFactor: 1},
					headerCompactButton(&p.ftPickFilesBtn, tr("选择文件…", "Files…"), btnSecondary, 86, p.pickFilesToSend),
					headerCompactButton(&p.ftClearFilesBtn, tr("清空", "Clear"), btnGhost, 52, p.clearSelectedFiles),
				}),
				strip([]Widget{
					Label{AssignTo: &p.ftPeersLabel, Text: tr("未选择在线接收人", "No online recipients selected"), TextColor: uiMuted, Font: uiFont(9, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
					HSpacer{StretchFactor: 1},
					headerCompactButton(&p.ftPickPeersBtn, tr("选择接收人…", "Peers…"), btnSecondary, 98, p.showOnlineRecipientsPickerDialog),
				}),
				VSpacer{GreedyLocallyOnly: true},
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.ftSendNote, Text: tr("连接虚拟局域网后可发送", "Connect Virtual LAN to send"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
					HSpacer{StretchFactor: 1},
					compactButton(&p.ftSendBtn, tr("发送文件", "Send Files"), btnPrimary, 102, p.sendSelectedFiles),
				}},
			},
		},
		fill:   uiWhite,
		radius: 12,
		border: borderColor(uiBorder),
		hud:    false,
	}

	autoAcceptRow := Composite{
		MinSize:    Size{Height: 26},
		MaxSize:    Size{Height: 26},
		Background: SolidColorBrush{Color: uiWhite},
		Layout:     HBox{MarginsZero: true, Spacing: 8},
		Children: []Widget{
			CheckBox{
				AssignTo:      &p.ftAutoAcceptCheck,
				Checked:       false,
				MinSize:       Size{Width: 20, Height: 20},
				MaxSize:       Size{Width: 20, Height: 20},
				Accessibility: Accessibility{Name: tr("自动同意以下人员的传输", "Auto-accept transfers from selected peers")},
				OnCheckedChanged: func() {
					p.onAutoAcceptToggled()
				},
			},
			TextLabel{
				AssignTo:  &p.ftAutoAcceptLabel,
				Text:      tr("自动同意以下人员的传输", "Auto-accept transfers from selected peers"),
				TextColor: uiInk,
				Font:      uiFont(9, false),
				NoPrefix:  true,
				OnMouseDown: func(_, _ int, button walk.MouseButton) {
					if button == walk.LeftButton && p.ftAutoAcceptCheck != nil && p.ftAutoAcceptCheck.Enabled() {
						p.ftAutoAcceptCheck.SetChecked(!p.ftAutoAcceptCheck.Checked())
					}
				},
			},
			HSpacer{},
		},
	}

	recvCard := roundView{
		Composite: Composite{
			StretchFactor: 1,
			MinSize:       Size{Width: 420, Height: 184},
			MaxSize:       Size{Height: 184},
			Background:    SolidColorBrush{Color: uiWhite},
			Layout:        VBox{Margins: Margins{Left: 16, Top: 14, Right: 16, Bottom: 12}, Spacing: 8},
			Children: []Widget{
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.ftRecvTitle, Text: tr("接收设置与自动同意", "Receive & Auto-Accept"), TextColor: uiInk, Font: uiFont(11, true), NoPrefix: true},
					HSpacer{StretchFactor: 1},
					Label{AssignTo: &p.ftListenStatus, Text: "○ " + tr("未连接", "Offline"), TextColor: uiMuted, Font: uiFont(8, true), NoPrefix: true},
				}},
				strip([]Widget{
					Label{AssignTo: &p.ftSaveDirCap, Text: tr("保存目录", "Save Folder"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true},
					Label{AssignTo: &p.ftSaveDirLabel, Text: filetransfer.DefaultSaveDir(), TextColor: uiInk, Font: uiMonoFont(8, false), NoPrefix: true, EllipsisMode: EllipsisPath},
					HSpacer{StretchFactor: 1},
					headerCompactButton(&p.ftChangeDirBtn, tr("更改目录", "Change"), btnSecondary, 80, p.changeSaveDir),
					headerCompactButton(&p.ftOpenDirBtn, tr("打开", "Open"), btnGhost, 50, p.openSaveDir),
				}),
				autoAcceptRow,
				VSpacer{GreedyLocallyOnly: true},
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.ftAutoAcceptCount, Text: trf("已选 %d 人", "%d selected", 0), TextColor: uiBlue, Font: uiFont(9, true), NoPrefix: true},
					Label{AssignTo: &p.ftAutoAcceptNames, Text: tr("尚未选择自动同意成员", "No auto-accept peers selected"), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
					HSpacer{StretchFactor: 1},
					compactButton(&p.ftSelectAutoAcceptBtn, tr("选择人员…", "Select Peers…"), btnSecondary, 102, p.showAutoAcceptPickerDialog),
				}},
			},
		},
		fill:   uiWhite,
		radius: 12,
		border: borderColor(uiBorder),
		hud:    false,
	}

	topRow := Composite{
		MinSize:    Size{Height: 184},
		MaxSize:    Size{Height: 184},
		Background: SolidColorBrush{Color: uiBackground},
		Layout:     HBox{MarginsZero: true, Spacing: 12},
		Children:   []Widget{sendCard, recvCard},
	}

	queueCard := roundView{
		Composite: Composite{
			StretchFactor: 1,
			Background:    SolidColorBrush{Color: uiWhite},
			Layout:        VBox{Margins: Margins{Left: 18, Top: 14, Right: 18, Bottom: 12}, Spacing: 8},
			Children: []Widget{
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.ftQueueTitle, Text: tr("传输队列与历史", "Transfer Queue"), TextColor: uiInk, Font: uiFont(11, true), NoPrefix: true},
					Label{AssignTo: &p.ftQueueCount, Text: trf("%d 条", "%d", 0), TextColor: uiMuted, Font: uiFont(9, true), NoPrefix: true},
					HSpacer{},
					compactButton(&p.ftCancelBtn, tr("取消传输", "Cancel"), btnDanger, 88, p.cancelSelectedTransfer),
					compactButton(&p.ftOpenRecvFolderBtn, tr("打开保存目录", "Open Folder"), btnSecondary, 108, p.openSaveDir),
					compactButton(&p.ftClearDoneBtn, tr("清空已完成", "Clear Finished"), btnSecondary, 104, p.clearFinishedTransfers),
				}},
				TableView{
					AssignTo:                    &p.ftTable,
					Model:                       p.ftModel,
					Background:                  SolidColorBrush{Color: uiWhite},
					Font:                        uiFont(9, false),
					StretchFactor:               1,
					MinSize:                     Size{Height: 160},
					CustomRowHeight:             34,
					CustomHeaderHeight:          28,
					LastColumnStretched:         true,
					SelectionHiddenWithoutFocus: true,
					AlternatingRowBG:            true,
					OnCurrentIndexChanged:       p.updateTransferQueueButtons,
					Columns: []TableViewColumn{
						{Title: tr("方向", "Dir"), Width: 64},
						{Title: tr("成员", "Peer"), Width: 198},
						{Title: tr("文件", "Files"), Width: 192},
						{Title: tr("大小", "Size"), Width: 82},
						{Title: tr("进度 / 速率", "Progress"), Width: 138},
						{Title: tr("状态", "Status"), Width: 160},
					},
					StyleCell: p.styleTransferCell,
				},
			},
		},
		fill:   uiWhite,
		radius: 12,
		border: borderColor(uiBorder),
		hud:    false,
	}

	workspace := Composite{
		AssignTo:      &p.ftWorkspace,
		Visible:       false,
		StretchFactor: 1,
		Background:    SolidColorBrush{Color: uiBackground},
		Layout:        VBox{MarginsZero: true, Spacing: 12},
		Children:      []Widget{topRow, queueCard},
	}

	return Composite{
		AssignTo:      &p.transferPane,
		Visible:       false,
		StretchFactor: 1,
		Background:    SolidColorBrush{Color: uiBackground},
		Layout:        VBox{MarginsZero: true, SpacingZero: true},
		Children:      []Widget{ftPromptContainer, workspace},
	}
}

func (p *pluginsPanel) retranslateFileTransfer() {
	if p == nil {
		return
	}
	setLabelIfChanged(p.ftSendTitle, tr("发送文件", "Send Files"))
	setLabelIfChanged(p.ftSendHint, tr("仅可选择在线成员", "Online peers only"))
	setButtonTextIfChanged(p.ftPickFilesBtn, tr("选择文件…", "Files…"))
	setButtonTextIfChanged(p.ftClearFilesBtn, tr("清空", "Clear"))
	setButtonTextIfChanged(p.ftPickPeersBtn, tr("选择接收人…", "Peers…"))
	setButtonTextIfChanged(p.ftSendBtn, tr("发送文件", "Send Files"))
	setLabelIfChanged(p.ftRecvTitle, tr("接收设置与自动同意", "Receive & Auto-Accept"))
	setLabelIfChanged(p.ftSaveDirCap, tr("保存目录", "Save Folder"))
	setButtonTextIfChanged(p.ftChangeDirBtn, tr("更改目录", "Change"))
	setButtonTextIfChanged(p.ftOpenDirBtn, tr("打开", "Open"))
	if p.ftAutoAcceptLabel != nil && !p.ftAutoAcceptLabel.IsDisposed() {
		_ = p.ftAutoAcceptLabel.SetText(tr("自动同意以下人员的传输", "Auto-accept transfers from selected peers"))
	}
	setButtonTextIfChanged(p.ftSelectAutoAcceptBtn, tr("选择人员…", "Select Peers…"))
	setLabelIfChanged(p.ftQueueTitle, tr("传输队列与历史", "Transfer Queue"))
	setButtonTextIfChanged(p.ftCancelBtn, tr("取消传输", "Cancel"))
	setButtonTextIfChanged(p.ftOpenRecvFolderBtn, tr("打开保存目录", "Open Folder"))
	setButtonTextIfChanged(p.ftClearDoneBtn, tr("清空已完成", "Clear Finished"))
	if p.ftPromptDesc != nil {
		p.ftPromptDesc.SetText(tr("安装内置文件互传插件后，可通过 TLAN 加密虚拟局域网直接向在线成员点对点发送单个或多个文件，支持接收确认弹窗、自动同意白名单与实时进度管理。", "Install the built-in File Transfer plugin to send files directly over TLAN's encrypted virtual LAN to online peers, with consent dialogs, auto-accept whitelist, and live progress."))
	}
	if p.ftTable != nil && !p.ftTable.IsDisposed() {
		_ = p.ftTable.Invalidate()
	}
}

func (p *pluginsPanel) styleTransferCell(s *walk.CellStyle) {
	if s.Row() < 0 {
		titles := []string{tr("方向", "Dir"), tr("成员", "Peer"), tr("文件", "Files"), tr("大小", "Size"), tr("进度 / 速率", "Progress"), tr("状态", "Status")}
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
	if s.Row() < 0 || s.Row() >= len(p.ftSnapshots) {
		return
	}
	snap := p.ftSnapshots[s.Row()]
	switch s.Col() {
	case 0:
		if snap.Direction == filetransfer.DirectionSend {
			s.TextColor = uiBlue
		} else {
			s.TextColor = uiSuccess
		}
	case 5:
		switch snap.State {
		case filetransfer.StateCompleted:
			s.TextColor = uiSuccess
		case filetransfer.StateTransferring, filetransfer.StateWaitingConsent:
			s.TextColor = uiBlue
		case filetransfer.StateRejected, filetransfer.StateCanceled:
			s.TextColor = uiWarning
		case filetransfer.StateFailed:
			s.TextColor = uiDanger
		}
	}
}

func (p *pluginsPanel) onFileTransferPromptAction() {
	if p == nil {
		return
	}
	if p.isFileTransferInstalled() && !p.isFileTransferEnabled() {
		p.setPluginEnabled(core.PluginIDFileTransfer, true)
		return
	}
	p.installManifest(core.BuiltinFileTransferManifest(), nil)
}

func (p *pluginsPanel) currentFTConfig() filetransfer.Config {
	if p != nil && p.desktop != nil && p.desktop.ftEngine != nil {
		return p.desktop.ftEngine.Config()
	}
	saveDir := p.previewSaveDir
	if saveDir == "" {
		saveDir = filetransfer.DefaultSaveDir()
	}
	return filetransfer.Config{
		SaveDir:             saveDir,
		AutoAcceptEnabled:   p.previewAutoAccept,
		AutoAcceptDeviceIDs: slices.Clone(p.previewAutoIDs),
	}
}

func (p *pluginsPanel) refreshFileTransferHeader() {
	if p == nil {
		return
	}
	addr := p.activeListenAddr()
	if addr != "" {
		setLabelIfChanged(p.ftListenStatus, "● "+tr("监听中 ", "Listening ")+addr)
		setLabelColorIfChanged(p.ftListenStatus, uiSuccess)
	} else if p.desktop != nil && p.desktop.engine != nil && p.isFileTransferEnabled() {
		setLabelIfChanged(p.ftListenStatus, "● "+tr("就绪", "Ready"))
		setLabelColorIfChanged(p.ftListenStatus, uiSuccess)
	} else {
		setLabelIfChanged(p.ftListenStatus, "○ "+tr("未连接", "Offline"))
		setLabelColorIfChanged(p.ftListenStatus, uiMuted)
	}
	p.updateTabSummary()
}

func (p *pluginsPanel) refreshFileTransferView() {
	if p == nil {
		return
	}
	installed := p.isFileTransferInstalled()
	enabled := p.isFileTransferEnabled()
	if p.ftPromptCard != nil && !p.ftPromptCard.IsDisposed() {
		wantPrompt := !enabled
		if widgetOwnVisible(p.ftPromptCard) != wantPrompt {
			p.ftPromptCard.SetVisible(wantPrompt)
		}
		if wantPrompt {
			if installed {
				setLabelIfChanged(p.ftPromptTitle, tr("文件互传插件已停用", "File Transfer Plugin Disabled"))
				setButtonTextIfChanged(p.ftPromptActionBtn, tr("启用文件互传插件", "Enable File Transfer"))
			} else {
				setLabelIfChanged(p.ftPromptTitle, tr("文件互传插件尚未安装", "File Transfer Plugin Not Installed"))
				setButtonTextIfChanged(p.ftPromptActionBtn, tr("安装文件互传插件", "Install File Transfer"))
			}
			setButtonEnabledIfChanged(p.ftPromptActionBtn, !p.busy)
		}
	}
	if p.ftWorkspace != nil && !p.ftWorkspace.IsDisposed() {
		if widgetOwnVisible(p.ftWorkspace) != enabled {
			p.ftWorkspace.SetVisible(enabled)
			if p.desktop != nil {
				p.desktop.requestCleanRelayout()
			}
		}
	}

	p.refreshFileTransferHeader()

	// Files summary
	if len(p.selectedFiles) == 0 {
		setLabelIfChanged(p.ftFilesLabel, tr("未选择文件", "No files selected"))
		setLabelColorIfChanged(p.ftFilesLabel, uiMuted)
	} else {
		var total int64
		for _, fp := range p.selectedFiles {
			if st, err := os.Stat(fp); err == nil {
				total += st.Size()
			}
		}
		if len(p.selectedFiles) == 1 {
			if total > 0 {
				setLabelIfChanged(p.ftFilesLabel, fmt.Sprintf("%s (%s)", filepath.Base(p.selectedFiles[0]), formatTraffic(uint64(total))))
			} else {
				setLabelIfChanged(p.ftFilesLabel, filepath.Base(p.selectedFiles[0]))
			}
		} else {
			if total > 0 {
				setLabelIfChanged(p.ftFilesLabel, trf("已选 %d 个文件 (%s)", "%d files selected (%s)", len(p.selectedFiles), formatTraffic(uint64(total))))
			} else {
				setLabelIfChanged(p.ftFilesLabel, trf("已选 %d 个文件", "%d files selected", len(p.selectedFiles)))
			}
		}
		setLabelColorIfChanged(p.ftFilesLabel, uiInk)
	}
	setButtonEnabledIfChanged(p.ftClearFilesBtn, len(p.selectedFiles) > 0)

	// Prune offline peers from selectedPeerIDs
	onlineMap := make(map[string]clientapi.Device)
	for _, dev := range p.onlinePeersExcludingSelf() {
		onlineMap[dev.ID] = dev
	}
	validIDs := make([]string, 0, len(p.selectedPeerIDs))
	validNames := make([]string, 0, len(p.selectedPeerIDs))
	for _, id := range p.selectedPeerIDs {
		if dev, ok := onlineMap[id]; ok {
			validIDs = append(validIDs, id)
			validNames = append(validNames, peerDisplayName(dev))
		}
	}
	p.selectedPeerIDs = validIDs

	if len(validIDs) == 0 {
		setLabelIfChanged(p.ftPeersLabel, tr("未选择在线接收人", "No online recipients selected"))
		setLabelColorIfChanged(p.ftPeersLabel, uiMuted)
	} else {
		setLabelIfChanged(p.ftPeersLabel, trf("已选 %d 人: %s", "%d selected: %s", len(validIDs), strings.Join(validNames, ", ")))
		setLabelColorIfChanged(p.ftPeersLabel, uiInk)
	}

	connected := p.desktop != nil && (p.desktop.engine != nil || p.previewListenAddr != "")
	if !connected {
		setLabelIfChanged(p.ftSendNote, tr("请先连接虚拟局域网再发送文件", "Connect Virtual LAN before sending"))
		setLabelColorIfChanged(p.ftSendNote, uiWarning)
	} else if len(onlineMap) == 0 {
		setLabelIfChanged(p.ftSendNote, tr("当前频道暂无其他在线成员", "No other online peers in channel"))
		setLabelColorIfChanged(p.ftSendNote, uiMuted)
	} else {
		setLabelIfChanged(p.ftSendNote, trf("当前有 %d 位在线成员可接收文件", "%d online peer(s) available", len(onlineMap)))
		setLabelColorIfChanged(p.ftSendNote, uiSuccess)
	}
	setButtonEnabledIfChanged(p.ftSendBtn, enabled && connected && len(p.selectedFiles) > 0 && len(p.selectedPeerIDs) > 0)

	// Receive config + Auto-Accept
	cfg := p.currentFTConfig()
	setLabelIfChanged(p.ftSaveDirLabel, cfg.SaveDir)
	if p.ftAutoAcceptCheck != nil && !p.ftAutoAcceptCheck.IsDisposed() && p.ftAutoAcceptCheck.Checked() != cfg.AutoAcceptEnabled {
		p.suppressAutoToggle = true
		p.ftAutoAcceptCheck.SetChecked(cfg.AutoAcceptEnabled)
		p.suppressAutoToggle = false
	}
	setLabelIfChanged(p.ftAutoAcceptCount, trf("已选 %d 人", "%d selected", len(cfg.AutoAcceptDeviceIDs)))
	if len(cfg.AutoAcceptDeviceIDs) == 0 {
		setLabelIfChanged(p.ftAutoAcceptNames, tr("尚未选择自动同意成员", "No auto-accept peers selected"))
	} else {
		nameByID := make(map[string]string)
		if p.desktop != nil {
			for _, m := range p.desktop.members {
				nameByID[m.ID] = peerDisplayName(m)
			}
		}
		names := make([]string, 0, len(cfg.AutoAcceptDeviceIDs))
		for _, id := range cfg.AutoAcceptDeviceIDs {
			if n, ok := nameByID[id]; ok {
				names = append(names, n)
			} else {
				names = append(names, shortAdminID(id))
			}
		}
		setLabelIfChanged(p.ftAutoAcceptNames, strings.Join(names, ", "))
	}

	p.refreshTransferQueue()
}

func (p *pluginsPanel) refreshTransferQueue() {
	if p == nil {
		return
	}
	if p.desktop != nil && p.desktop.ftEngine != nil {
		p.ftSnapshots = p.desktop.ftEngine.Transfers()
	}
	rows := make([][]string, 0, len(p.ftSnapshots))
	for _, s := range p.ftSnapshots {
		dir := "↓ " + tr("接收", "Recv")
		if s.Direction == filetransfer.DirectionSend {
			dir = "↑ " + tr("发送", "Send")
		}
		peer := strings.TrimSpace(s.PeerName)
		if peer == "" {
			peer = shortAdminID(s.PeerID)
		}
		if s.PeerIP != "" {
			peer += " (" + s.PeerIP + ")"
		}
		filesSummary := "—"
		if len(s.FileNames) == 1 {
			filesSummary = s.FileNames[0]
		} else if len(s.FileNames) > 1 {
			filesSummary = trf("%s 等 %d 个文件", "%s (%d files)", s.FileNames[0], len(s.FileNames))
		}
		sizeStr := formatTraffic(uint64(maxInt64(0, s.TotalBytes)))
		progressStr := "0%"
		if s.TotalBytes > 0 {
			pct := float64(s.DoneBytes) * 100 / float64(s.TotalBytes)
			if pct > 100 {
				pct = 100
			}
			if s.State == filetransfer.StateTransferring && s.SpeedBPS > 0 {
				progressStr = fmt.Sprintf("%.0f%% · %s/s", pct, formatTraffic(uint64(s.SpeedBPS)))
			} else {
				progressStr = fmt.Sprintf("%.0f%%", pct)
			}
		} else if s.State == filetransfer.StateCompleted {
			progressStr = "100%"
		}
		rows = append(rows, []string{dir, peer, filesSummary, sizeStr, progressStr, formatTransferStatus(s)})
	}
	p.ftModel.setRows(rows)
	setLabelIfChanged(p.ftQueueCount, trf("%d 条", "%d", len(rows)))
	p.updateTransferQueueButtons()
}

func formatTransferStatus(s filetransfer.TransferSnapshot) string {
	switch s.State {
	case filetransfer.StatePending:
		return tr("准备中", "Pending")
	case filetransfer.StateWaitingConsent:
		return tr("等待确认", "Waiting Consent")
	case filetransfer.StateTransferring:
		return tr("传输中", "Transferring")
	case filetransfer.StateCompleted:
		if s.AutoAccepted {
			return tr("已完成（自动同意）", "Completed (Auto)")
		}
		return tr("已完成", "Completed")
	case filetransfer.StateRejected:
		return tr("对方已拒绝", "Rejected")
	case filetransfer.StateCanceled:
		return tr("已取消", "Canceled")
	case filetransfer.StateFailed:
		if s.ReasonCode == filetransfer.ReasonPluginNotInstalled {
			return plugins.PeerPluginNotInstalledMessage(currentLang())
		}
		if s.Error != "" {
			return tr("失败: ", "Failed: ") + s.Error
		}
		return tr("传输失败", "Failed")
	default:
		return s.State
	}
}

func (p *pluginsPanel) updateTransferQueueButtons() {
	if p == nil {
		return
	}
	canCancel := false
	if p.ftTable != nil && !p.ftTable.IsDisposed() {
		idx := p.ftTable.CurrentIndex()
		if idx >= 0 && idx < len(p.ftSnapshots) && !p.ftSnapshots[idx].IsTerminal() {
			canCancel = true
		}
	}
	hasTerminal := false
	for _, s := range p.ftSnapshots {
		if s.IsTerminal() {
			hasTerminal = true
			break
		}
	}
	setButtonEnabledIfChanged(p.ftCancelBtn, canCancel)
	setButtonEnabledIfChanged(p.ftClearDoneBtn, hasTerminal)
}

func (p *pluginsPanel) cancelSelectedTransfer() {
	if p == nil || p.desktop == nil || p.desktop.ftEngine == nil || p.ftTable == nil {
		return
	}
	idx := p.ftTable.CurrentIndex()
	if idx < 0 || idx >= len(p.ftSnapshots) {
		return
	}
	p.desktop.ftEngine.Cancel(p.ftSnapshots[idx].TransferID)
	p.refreshTransferQueue()
}

func (p *pluginsPanel) clearFinishedTransfers() {
	if p == nil || p.desktop == nil {
		return
	}
	if p.desktop.ftEngine != nil {
		p.desktop.ftEngine.ClearFinishedTransfers()
	} else {
		var kept []filetransfer.TransferSnapshot
		for _, s := range p.ftSnapshots {
			if !s.IsTerminal() {
				kept = append(kept, s)
			}
		}
		p.ftSnapshots = kept
	}
	p.refreshTransferQueue()
}

func (p *pluginsPanel) pickFilesToSend() {
	if p == nil || p.desktop == nil || p.desktop.window == nil {
		return
	}
	dlg := new(walk.FileDialog)
	dlg.Title = tr("选择要发送的文件（支持多选）", "Select Files to Send")
	dlg.Filter = tr("所有文件 (*.*)|*.*", "All Files (*.*)|*.*")
	ok, err := dlg.ShowOpenMultiple(p.desktop.window)
	if err != nil {
		p.desktop.showError(tr("选择文件", "Select files"), err)
		return
	}
	if !ok || len(dlg.FilePaths) == 0 {
		return
	}
	p.selectedFiles = append([]string(nil), dlg.FilePaths...)
	p.refreshFileTransferView()
}

func (p *pluginsPanel) clearSelectedFiles() {
	if p == nil {
		return
	}
	p.selectedFiles = nil
	p.refreshFileTransferView()
}

func (p *pluginsPanel) changeSaveDir() {
	if p == nil || p.desktop == nil || p.desktop.window == nil {
		return
	}
	curDir := p.currentFTConfig().SaveDir
	picked, ok, err := pickClientFolder(p.desktop.window.Handle(), tr("选择文件保存目录", "Select File Save Folder"), curDir)
	if err != nil {
		p.desktop.showError(tr("选择保存目录", "Select save folder"), err)
		return
	}
	if !ok || strings.TrimSpace(picked) == "" {
		return
	}
	if p.desktop.ftEngine != nil {
		if err := p.desktop.ftEngine.SetSaveDir(picked); err != nil {
			p.desktop.showError(tr("保存接收目录", "Save download folder"), err)
			return
		}
	} else {
		p.previewSaveDir = picked
	}
	p.refreshFileTransferView()
}

func (p *pluginsPanel) openSaveDir() {
	if p == nil || p.desktop == nil {
		return
	}
	dir := p.currentFTConfig().SaveDir
	if err := os.MkdirAll(dir, 0o755); err != nil {
		p.desktop.showError(tr("创建保存目录", "Create save folder"), err)
		return
	}
	if err := openFolderInExplorer(dir); err != nil {
		p.desktop.showError(tr("打开保存目录", "Open save folder"), err)
	}
}

func (p *pluginsPanel) onAutoAcceptToggled() {
	if p == nil || p.suppressAutoToggle || p.ftAutoAcceptCheck == nil {
		return
	}
	checked := p.ftAutoAcceptCheck.Checked()
	if p.desktop != nil && p.desktop.ftEngine != nil {
		cfg := p.desktop.ftEngine.Config()
		if err := p.desktop.ftEngine.SetAutoAccept(checked, cfg.AutoAcceptDeviceIDs); err != nil {
			p.desktop.showError(tr("保存自动同意设置", "Save auto-accept setting"), err)
		}
	} else {
		p.previewAutoAccept = checked
	}
	p.refreshFileTransferView()
}

func (p *pluginsPanel) channelMembersExcludingSelf() []clientapi.Device {
	if p == nil || p.desktop == nil {
		return nil
	}
	selfID := p.desktop.identity.DeviceID.String()
	out := make([]clientapi.Device, 0, len(p.desktop.members))
	for _, m := range p.desktop.members {
		if m.ID == "" || m.ID == selfID {
			continue
		}
		out = append(out, m)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		return strings.ToLower(peerDisplayName(out[i])) < strings.ToLower(peerDisplayName(out[j]))
	})
	return out
}

func (p *pluginsPanel) onlinePeersExcludingSelf() []clientapi.Device {
	all := p.channelMembersExcludingSelf()
	out := make([]clientapi.Device, 0, len(all))
	for _, m := range all {
		if m.Online {
			out = append(out, m)
		}
	}
	return out
}

func peerDisplayName(d clientapi.Device) string {
	if n := strings.TrimSpace(d.Name); n != "" {
		return n
	}
	return shortAdminID(d.ID)
}

func (p *pluginsPanel) sendSelectedFiles() {
	if p == nil || p.desktop == nil {
		return
	}
	if len(p.selectedFiles) == 0 {
		p.desktop.showNotice(clientui.Feedback{
			Title:   tr("请先选择文件", "Select files first"),
			Message: tr("点击“选择文件…”添加一个或多个本地文件后再发送。", "Click Files… to choose one or more files first."),
		})
		return
	}
	onlineMap := make(map[string]clientapi.Device)
	for _, m := range p.onlinePeersExcludingSelf() {
		onlineMap[m.ID] = m
	}
	var targets []clientapi.Device
	for _, id := range p.selectedPeerIDs {
		if dev, ok := onlineMap[id]; ok {
			targets = append(targets, dev)
		}
	}
	if len(targets) == 0 {
		p.desktop.showNotice(clientui.Feedback{
			Title:   tr("请选择在线接收人", "Select online recipients"),
			Message: tr("仅支持向当前在线的频道成员发送文件。", "Files can only be sent to currently online channel peers."),
		})
		return
	}
	p.desktop.sendFilesToPeers(targets, append([]string(nil), p.selectedFiles...))
}

func (a *desktop) sendFilesToPeers(targets []clientapi.Device, files []string) {
	if a == nil || len(targets) == 0 || len(files) == 0 {
		return
	}
	if a.pluginMgr == nil || !a.pluginMgr.IsEnabled(core.PluginIDFileTransfer) || a.ftEngine == nil {
		a.showAlertDialog(a.window, alertWarning, tr("文件互传插件未启用", "File Transfer Not Enabled"), tr("请先在插件中心安装并启用“文件互传”插件。", "Install and enable the File Transfer plugin first."), "")
		return
	}
	if a.engine == nil {
		a.showAlertDialog(a.window, alertWarning, tr("虚拟局域网未连接", "Virtual LAN Disconnected"), tr("请先开启虚拟局域网连接后再发送文件。", "Connect to Virtual LAN before sending files."), "")
		return
	}

	var onlineTargets []clientapi.Device
	for _, t := range targets {
		if t.Online {
			onlineTargets = append(onlineTargets, t)
		}
	}
	if len(onlineTargets) == 0 {
		a.showAlertDialog(a.window, alertWarning, tr("接收人不在线", "Recipient Offline"), tr("选中的成员当前不在线，无法发送文件。", "Selected peers are currently offline."), "")
		return
	}

	ready, missing := plugins.CheckMutualBatch(core.PluginIDFileTransfer, onlineTargets, true)
	if len(missing) > 0 {
		names := make([]string, 0, len(missing))
		for _, m := range missing {
			names = append(names, fmt.Sprintf("%s (%s)", peerDisplayName(m), m.VirtualIP))
		}
		exactMsg := plugins.PeerPluginNotInstalledMessage(currentLang())
		detail := tr("以下成员未安装或未启用文件互传插件：\n", "The following peer(s) do not have File Transfer installed or enabled:\n") + strings.Join(names, "\n")
		a.showAlertDialog(a.window, alertWarning, exactMsg, exactMsg, detail)
	}
	if len(ready) == 0 {
		return
	}

	a.setStatus(trf("正在发送 %d 个文件给 %d 位成员…", "Sending %d file(s) to %d peer(s)…", len(files), len(ready)))
	engine := a.ftEngine
	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	go func() {
		results, err := engine.SendFiles(ctx, ready, files)
		a.ui(func() {
			if a.pluginsUI != nil {
				a.pluginsUI.refreshTransferQueue()
			}
			if err != nil {
				if errors.Is(err, plugins.ErrPeerPluginNotInstalled) {
					msg := plugins.PeerPluginNotInstalledMessage(currentLang())
					a.showAlertDialog(a.window, alertWarning, msg, msg, "")
					return
				}
				a.showError(tr("发送文件", "Send files"), err)
				return
			}
			var missingRemote []string
			for _, r := range results {
				if errors.Is(r.Error, plugins.ErrPeerPluginNotInstalled) {
					missingRemote = append(missingRemote, peerDisplayName(r.Peer))
				}
			}
			if len(missingRemote) > 0 {
				msg := plugins.PeerPluginNotInstalledMessage(currentLang())
				a.showAlertDialog(a.window, alertWarning, msg, msg, strings.Join(missingRemote, "\n"))
			}
		})
	}()
}

// Context menu action on a.peers table in pagePower.
func (a *desktop) selectedPeerDevice() (clientapi.Device, bool) {
	if a == nil || a.peers == nil || a.peers.IsDisposed() {
		return clientapi.Device{}, false
	}
	idx := a.peers.CurrentIndex()
	if idx < 0 || idx >= len(a.peerDevices) {
		return clientapi.Device{}, false
	}
	return a.peerDevices[idx], true
}

func (a *desktop) updatePeerContextMenuState() {
	if a == nil {
		return
	}
	dev, ok := a.selectedPeerDevice()
	isOtherOnline := ok && dev.ID != a.identity.DeviceID.String() && dev.Online
	if a.peerSendFileMenuAction != nil {
		ftEnabled := a.pluginsUI != nil && a.pluginsUI.isFileTransferEnabled()
		_ = a.peerSendFileMenuAction.SetVisible(ftEnabled)
		_ = a.peerSendFileMenuAction.SetEnabled(ftEnabled && a.engine != nil && isOtherOnline)
	}
	if a.peerRemoteDesktopMenuAction != nil {
		rdEnabled := a.pluginsUI != nil && a.pluginsUI.isRemoteDesktopEnabled()
		_ = a.peerRemoteDesktopMenuAction.SetVisible(rdEnabled)
		_ = a.peerRemoteDesktopMenuAction.SetEnabled(rdEnabled && a.engine != nil && isOtherOnline)
	}
}

func (a *desktop) sendFileToSelectedPeer() {
	if a == nil {
		return
	}
	dev, ok := a.selectedPeerDevice()
	if !ok || dev.ID == a.identity.DeviceID.String() {
		return
	}
	if a.pluginMgr == nil || !a.pluginMgr.IsEnabled(core.PluginIDFileTransfer) {
		a.showAlertDialog(a.window, alertWarning, tr("文件互传插件未启用", "File Transfer Not Enabled"), tr("请先在插件中心安装并启用“文件互传”插件。", "Install and enable the File Transfer plugin first."), "")
		return
	}
	if !dev.Online {
		a.showAlertDialog(a.window, alertWarning, tr("成员不在线", "Peer Offline"), tr("仅支持向在线成员发送文件。", "Files can only be sent to online peers."), "")
		return
	}
	if !plugins.PeerHasPlugin(dev, core.PluginIDFileTransfer) {
		msg := plugins.PeerPluginNotInstalledMessage(currentLang())
		a.showAlertDialog(a.window, alertWarning, msg, msg, fmt.Sprintf("%s (%s)", peerDisplayName(dev), dev.VirtualIP))
		return
	}
	dlg := new(walk.FileDialog)
	dlg.Title = trf("发送文件给 %s", "Send Files to %s", peerDisplayName(dev))
	dlg.Filter = tr("所有文件 (*.*)|*.*", "All Files (*.*)|*.*")
	accepted, err := dlg.ShowOpenMultiple(a.window)
	if err != nil {
		a.showError(tr("选择文件", "Select files"), err)
		return
	}
	if !accepted || len(dlg.FilePaths) == 0 {
		return
	}
	if !a.isPluginMenuHidden() {
		a.openPluginsTab(pluginsSubTransfer)
	}
	a.sendFilesToPeers([]clientapi.Device{dev}, dlg.FilePaths)
}

func (a *desktop) handleFileTransferProgress(_ filetransfer.TransferSnapshot) {
	if a == nil || a.closing.Load() {
		return
	}
	a.runOnUI(func() {
		if a.pluginsUI != nil {
			a.pluginsUI.refreshTransferQueue()
		}
	})
}

func (a *desktop) handleFileTransferDone(snap filetransfer.TransferSnapshot) {
	if a == nil || a.closing.Load() {
		return
	}
	a.runOnUI(func() {
		if a.pluginsUI != nil {
			a.pluginsUI.refreshFileTransferView()
		}
		if snap.Direction == filetransfer.DirectionReceive && snap.State == filetransfer.StateCompleted {
			a.setStatus(trf("已接收 %d 个文件（来自 %s）", "Received %d file(s) from %s", len(snap.FileNames), snap.PeerName))
		}
	})
}

func (a *desktop) handleIncomingFileOffer(ctx context.Context, offer filetransfer.IncomingOffer) (filetransfer.Decision, error) {
	if a == nil || a.closing.Load() || a.window == nil || a.window.IsDisposed() {
		return filetransfer.DecisionReject, nil
	}
	respCh := make(chan filetransfer.Decision, 1)
	var mu sync.Mutex
	var activeDlg *walk.Dialog

	a.ui(func() {
		a.showWindow()
		dlg, decisionPtr, err := a.buildIncomingOfferDialog(a.window, offer)
		if err != nil {
			respCh <- filetransfer.DecisionReject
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
		return filetransfer.DecisionReject, ctx.Err()
	}
}

func (a *desktop) buildIncomingOfferDialog(owner walk.Form, offer filetransfer.IncomingOffer) (*walk.Dialog, *filetransfer.Decision, error) {
	decision := filetransfer.DecisionReject
	senderName := strings.TrimSpace(offer.SenderName)
	if senderName == "" {
		senderName = shortAdminID(offer.SenderDeviceID)
	}
	var fileLines []string
	for _, f := range offer.Files {
		fileLines = append(fileLines, fmt.Sprintf("• %s  (%s)", f.Name, formatTraffic(uint64(maxInt64(0, f.Size)))))
	}
	fileListText := normalizeWinNewlines(strings.Join(fileLines, "\n"))

	var dlg *walk.Dialog
	var listEdit *walk.TextEdit
	var rejectBtn, acceptBtn, trustBtn *walk.PushButton
	err := (Dialog{
		AssignTo:      &dlg,
		Title:         tr("收到文件传输请求", "Incoming File Transfer"),
		Icon:          a.appIcon,
		Size:          Size{Width: 540, Height: 380},
		MinSize:       Size{Width: 480, Height: 340},
		Font:          uiFont(10, false),
		Background:    SolidColorBrush{Color: uiWhite},
		Layout:        VBox{MarginsZero: true, SpacingZero: true},
		CancelButton:  &rejectBtn,
		DefaultButton: &acceptBtn,
		Children: []Widget{
			Composite{
				StretchFactor: 1,
				Background:    SolidColorBrush{Color: uiWhite},
				Layout:        VBox{Margins: Margins{Left: 24, Top: 20, Right: 24, Bottom: 16}, Spacing: 12},
				Children: []Widget{
					Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 12, Alignment: AlignHNearVCenter}, Children: []Widget{
						newAlertBadgeView(nil, 36, alertInfo, func() walk.Color { return uiWhite }),
						Composite{StretchFactor: 1, Background: SolidColorBrush{Color: uiWhite}, Layout: VBox{MarginsZero: true, Spacing: 2}, Children: []Widget{
							Label{Text: trf("%s 请求向你发送 %d 个文件", "%s wants to send you %d file(s)", senderName, len(offer.Files)), TextColor: uiInk, Font: uiFont(11, true), NoPrefix: true, EllipsisMode: EllipsisEnd},
							Label{Text: trf("总大小 %s · 来自 %s (%s)", "Total %s · From %s (%s)", formatTraffic(uint64(maxInt64(0, offer.TotalBytes))), offer.SenderIP, shortAdminID(offer.SenderDeviceID)), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
						}},
					}},
					roundView{
						Composite: Composite{
							StretchFactor: 1,
							MinSize:       Size{Height: 130},
							Background:    SolidColorBrush{Color: uiTableAlt},
							Layout:        VBox{Margins: Margins{Left: 14, Top: 10, Right: 8, Bottom: 10}, SpacingZero: true},
							Children: []Widget{
								TextEdit{
									AssignTo:      &listEdit,
									Text:          fileListText,
									ReadOnly:      true,
									VScroll:       true,
									StretchFactor: 1,
									Font:          uiMonoFont(9, false),
									TextColor:     uiInk,
									Background:    SolidColorBrush{Color: uiTableAlt},
								},
							},
						},
						fill:   uiTableAlt,
						radius: 10,
						border: borderColor(uiBorder),
					},
				},
			},
			Composite{MinSize: Size{Height: 1}, MaxSize: Size{Height: 1}, Background: SolidColorBrush{Color: uiBorder}},
			Composite{
				MinSize:    Size{Height: 62},
				MaxSize:    Size{Height: 62},
				Background: SolidColorBrush{Color: uiSidebar},
				Layout:     HBox{Margins: Margins{Left: 24, Top: 14, Right: 24, Bottom: 14}, Spacing: 8},
				Children: []Widget{
					actionButton(&rejectBtn, tr("拒绝", "Reject"), false, 88, func() {
						decision = filetransfer.DecisionReject
						dlg.Cancel()
					}),
					HSpacer{},
					actionButton(&acceptBtn, tr("同意接收", "Accept"), false, 102, func() {
						decision = filetransfer.DecisionAccept
						dlg.Accept()
					}),
					actionButton(&trustBtn, tr("同意并自动信任", "Accept & Auto-Accept"), true, 152, func() {
						decision = filetransfer.DecisionAcceptAndTrust
						dlg.Accept()
					}),
				},
			},
		},
	}).Create(owner)
	if err != nil {
		return nil, &decision, err
	}
	if listEdit != nil {
		styleFramelessReadOnlyEdit(listEdit)
	}
	centerDialogOnStart(dlg, owner, 540, 380)
	return dlg, &decision, nil
}

// Searchable checkbox TableModel shared by Auto-Accept Picker & Online Recipients Picker
// across File Transfer and Remote Desktop plugins.
type peerPickerTableModel struct {
	walk.TableModelBase
	all        []clientapi.Device
	filtered   []clientapi.Device
	checked    map[string]bool
	showPlugin bool
	pluginID   string
	onChange   func()
}

func (m *peerPickerTableModel) RowCount() int { return len(m.filtered) }

func (m *peerPickerTableModel) targetPluginID() string {
	if strings.TrimSpace(m.pluginID) != "" {
		return m.pluginID
	}
	return core.PluginIDFileTransfer
}

func (m *peerPickerTableModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.filtered) {
		return ""
	}
	d := m.filtered[row]
	switch col {
	case 0:
		return peerDisplayName(d)
	case 1:
		return shortAdminID(d.ID)
	case 2:
		if d.VirtualIP == "" {
			return "—"
		}
		return d.VirtualIP
	case 3:
		if m.showPlugin {
			if plugins.PeerHasPlugin(d, m.targetPluginID()) {
				return "✓ " + tr("已安装插件", "Plugin Ready")
			}
			return "✗ " + tr("未安装插件", "Not Installed")
		}
		if d.Online {
			return "● " + tr("在线", "Online")
		}
		return "○ " + tr("离线", "Offline")
	default:
		return ""
	}
}

func (m *peerPickerTableModel) Checked(row int) bool {
	if row < 0 || row >= len(m.filtered) {
		return false
	}
	return m.checked[m.filtered[row].ID]
}

func (m *peerPickerTableModel) SetChecked(row int, checked bool) error {
	if row < 0 || row >= len(m.filtered) {
		return nil
	}
	id := m.filtered[row].ID
	if checked {
		m.checked[id] = true
	} else {
		delete(m.checked, id)
	}
	m.PublishRowChanged(row)
	if m.onChange != nil {
		m.onChange()
	}
	return nil
}

func (m *peerPickerTableModel) applyFilter(query string) {
	q := strings.ToLower(strings.TrimSpace(query))
	m.filtered = m.filtered[:0]
	for _, d := range m.all {
		if q == "" ||
			strings.Contains(strings.ToLower(d.Name), q) ||
			strings.Contains(strings.ToLower(d.ID), q) ||
			strings.Contains(strings.ToLower(d.VirtualIP), q) {
			m.filtered = append(m.filtered, d)
		}
	}
	m.PublishRowsReset()
	if m.onChange != nil {
		m.onChange()
	}
}

func (m *peerPickerTableModel) setFilteredChecked(val bool) {
	for _, d := range m.filtered {
		if val {
			m.checked[d.ID] = true
		} else {
			delete(m.checked, d.ID)
		}
	}
	m.PublishRowsReset()
	if m.onChange != nil {
		m.onChange()
	}
}

func (m *peerPickerTableModel) selectedIDs() []string {
	ids := make([]string, 0, len(m.checked))
	for id, ok := range m.checked {
		if ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

type peerPickerDialogView struct {
	dlg        *walk.Dialog
	searchEdit *walk.LineEdit
	table      *walk.TableView
	countLabel *walk.Label
	model      *peerPickerTableModel
	accepted   bool
}

func (p *pluginsPanel) buildPeerPickerDialog(
	owner walk.Form,
	title string,
	subtitle string,
	members []clientapi.Device,
	initialSelected []string,
	showPluginStatus bool,
) (*peerPickerDialogView, error) {
	return p.buildPeerPickerDialogForPlugin(owner, title, subtitle, members, initialSelected, showPluginStatus, core.PluginIDFileTransfer)
}

func (p *pluginsPanel) buildPeerPickerDialogForPlugin(
	owner walk.Form,
	title string,
	subtitle string,
	members []clientapi.Device,
	initialSelected []string,
	showPluginStatus bool,
	pluginID string,
) (*peerPickerDialogView, error) {
	if strings.TrimSpace(pluginID) == "" {
		pluginID = core.PluginIDFileTransfer
	}
	checked := make(map[string]bool, len(initialSelected))
	for _, id := range initialSelected {
		if strings.TrimSpace(id) != "" {
			checked[strings.TrimSpace(id)] = true
		}
	}
	model := &peerPickerTableModel{
		all:        append([]clientapi.Device(nil), members...),
		checked:    checked,
		showPlugin: showPluginStatus,
		pluginID:   pluginID,
	}
	model.filtered = append([]clientapi.Device(nil), members...)

	view := &peerPickerDialogView{model: model}
	var saveBtn, cancelBtn *walk.PushButton

	updateCount := func() {
		if view.countLabel == nil || view.countLabel.IsDisposed() {
			return
		}
		setLabelIfChanged(view.countLabel, trf("已选 %d / 共 %d 人（当前显示 %d）", "Selected %d / %d (%d shown)", len(model.checked), len(model.all), len(model.filtered)))
	}
	model.onChange = updateCount

	col3Title := tr("状态", "Status")
	if showPluginStatus {
		if pluginID == core.PluginIDRemoteDesktop {
			col3Title = tr("远程桌面插件", "Remote Desktop")
		} else {
			col3Title = tr("文件互传插件", "File Transfer")
		}
	}

	err := (Dialog{
		AssignTo:      &view.dlg,
		Title:         title,
		Icon:          p.desktop.appIcon,
		Size:          Size{Width: 590, Height: 520},
		MinSize:       Size{Width: 520, Height: 440},
		Font:          uiFont(10, false),
		Background:    SolidColorBrush{Color: uiWhite},
		Layout:        VBox{MarginsZero: true, SpacingZero: true},
		CancelButton:  &cancelBtn,
		DefaultButton: &saveBtn,
		Children: []Widget{
			Composite{
				StretchFactor: 1,
				Background:    SolidColorBrush{Color: uiWhite},
				Layout:        VBox{Margins: Margins{Left: 24, Top: 20, Right: 24, Bottom: 16}, Spacing: 10},
				Children: []Widget{
					heading(title),
					newWrappedTextView(nil, subtitle, uiFont(9, false), func() walk.Color { return uiMuted }, func() walk.Color { return uiWhite }, 536, 3),
					textInputView{
						assign:     &view.searchEdit,
						cue:        tr("搜索名称 / 设备 ID / 虚拟 IP", "Search name / Device ID / Virtual IP"),
						accessible: tr("搜索成员", "Search peers"),
						maxLength:  128,
						changed: func() {
							if view.searchEdit != nil {
								model.applyFilter(view.searchEdit.Text())
							}
						},
					},
					Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
						Label{AssignTo: &view.countLabel, Text: "", TextColor: uiBlue, Font: uiFont(9, true), NoPrefix: true},
						HSpacer{StretchFactor: 1},
						compactButton(nil, tr("全选当前", "Select All"), btnSecondary, 86, func() {
							model.setFilteredChecked(true)
						}),
						compactButton(nil, tr("清空当前", "Clear Filtered"), btnSecondary, 96, func() {
							model.setFilteredChecked(false)
						}),
					}},
					TableView{
						AssignTo:                    &view.table,
						Model:                       model,
						CheckBoxes:                  true,
						Background:                  SolidColorBrush{Color: uiWhite},
						Font:                        uiFont(9, false),
						StretchFactor:               1,
						MinSize:                     Size{Height: 220},
						CustomRowHeight:             32,
						CustomHeaderHeight:          28,
						LastColumnStretched:         true,
						SelectionHiddenWithoutFocus: true,
						AlternatingRowBG:            true,
						OnItemActivated: func() {
							if view.table != nil {
								idx := view.table.CurrentIndex()
								if idx >= 0 && idx < len(model.filtered) {
									_ = model.SetChecked(idx, !model.Checked(idx))
								}
							}
						},
						Columns: []TableViewColumn{
							{Title: tr("名称", "Name"), Width: 176},
							{Title: tr("设备 ID", "Device ID"), Width: 132},
							{Title: tr("虚拟 IP", "Virtual IP"), Width: 118},
							{Title: col3Title, Width: 112},
						},
						StyleCell: func(s *walk.CellStyle) {
							if s.Row() < 0 {
								titles := []string{tr("名称", "Name"), tr("设备 ID", "Device ID"), tr("虚拟 IP", "Virtual IP"), col3Title}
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
							if s.Row() >= 0 && s.Row() < len(model.filtered) {
								d := model.filtered[s.Row()]
								if s.Col() == 2 {
									s.TextColor = uiBlue
								} else if s.Col() == 3 {
									if showPluginStatus {
										if plugins.PeerHasPlugin(d, pluginID) {
											s.TextColor = uiSuccess
										} else {
											s.TextColor = uiWarning
										}
									} else if d.Online {
										s.TextColor = uiSuccess
									} else {
										s.TextColor = uiMuted
									}
								}
							}
						},
					},
				},
			},
			Composite{MinSize: Size{Height: 1}, MaxSize: Size{Height: 1}, Background: SolidColorBrush{Color: uiBorder}},
			Composite{
				MinSize:    Size{Height: 62},
				MaxSize:    Size{Height: 62},
				Background: SolidColorBrush{Color: uiSidebar},
				Layout:     HBox{Margins: Margins{Left: 24, Top: 14, Right: 24, Bottom: 14}, Spacing: 8},
				Children: []Widget{
					HSpacer{},
					actionButton(&cancelBtn, tr("取消", "Cancel"), false, 88, func() { view.dlg.Cancel() }),
					actionButton(&saveBtn, tr("保存", "Save"), true, 96, func() {
						view.accepted = true
						view.dlg.Accept()
					}),
				},
			},
		},
	}).Create(owner)
	if err != nil {
		return nil, err
	}
	styleFramelessTable(view.table)
	updateCount()
	centerDialogOnStart(view.dlg, owner, 590, 520)
	view.dlg.Starting().Attach(func() {
		if view.table != nil && !view.table.IsDisposed() {
			_ = view.table.SetFocus()
		}
	})
	return view, nil
}

func (p *pluginsPanel) showAutoAcceptPickerDialog() {
	if p == nil || p.desktop == nil || p.desktop.window == nil {
		return
	}
	members := p.channelMembersExcludingSelf()
	cfg := p.currentFTConfig()
	view, err := p.buildPeerPickerDialog(
		p.desktop.window,
		tr("选择自动同意成员", "Select Auto-Accept Peers"),
		tr("可搜索并勾选当前频道的任意成员（含在线与离线）。启用开关后，来自所选成员的传输将自动保存。", "Search and check any channel member (online or offline). Transfers from selected peers will auto-save when enabled."),
		members,
		cfg.AutoAcceptDeviceIDs,
		false,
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
	if p.desktop.ftEngine != nil {
		if err := p.desktop.ftEngine.SetAutoAccept(cfg.AutoAcceptEnabled, selected); err != nil {
			p.desktop.showError(tr("保存自动同意白名单", "Save auto-accept whitelist"), err)
			return
		}
	} else {
		p.previewAutoIDs = selected
	}
	p.refreshFileTransferView()
}

func (p *pluginsPanel) showOnlineRecipientsPickerDialog() {
	if p == nil || p.desktop == nil || p.desktop.window == nil {
		return
	}
	online := p.onlinePeersExcludingSelf()
	if len(online) == 0 {
		p.desktop.showNotice(clientui.Feedback{
			Title:   tr("暂无在线成员", "No Online Peers"),
			Message: tr("当前频道没有其他在线成员，无法选择接收人。", "There are no other online peers in the channel right now."),
		})
		return
	}
	view, err := p.buildPeerPickerDialog(
		p.desktop.window,
		tr("选择在线接收人", "Select Online Recipients"),
		tr("仅显示当前在线的频道成员，可多选并发发送。若对方未安装文件互传插件将提示无法发送。", "Showing online channel peers only. Select one or more recipients."),
		online,
		p.selectedPeerIDs,
		true,
	)
	if err != nil {
		p.desktop.showError(tr("打开接收人选择窗口", "Open recipient picker"), err)
		return
	}
	defer view.dlg.Dispose()
	runThemedDialog(view.dlg)
	if !view.accepted {
		return
	}
	p.selectedPeerIDs = view.model.selectedIDs()
	p.refreshFileTransferView()
}

func centerDialogOnStart(dlg *walk.Dialog, owner walk.Form, widthDP, heightDP int) {
	if dlg == nil {
		return
	}
	dlg.Starting().Attach(func() {
		if dlg.IsDisposed() {
			return
		}
		dpi := dlg.DPI()
		targetW := walk.IntFrom96DPI(widthDP, dpi)
		targetH := walk.IntFrom96DPI(heightDP, dpi)
		b := dlg.BoundsPixels()
		x, y := b.X, b.Y
		if owner != nil && !owner.IsDisposed() {
			ob := owner.BoundsPixels()
			if ob.Width > 0 && ob.Height > 0 {
				x = ob.X + (ob.Width-targetW)/2
				y = ob.Y + (ob.Height-targetH)/2
			}
		}
		var mi win.MONITORINFO
		mi.CbSize = uint32(unsafe.Sizeof(mi))
		if win.GetMonitorInfo(win.MonitorFromWindow(dlg.Handle(), win.MONITOR_DEFAULTTOPRIMARY), &mi) {
			mw := int(mi.RcWork.Right - mi.RcWork.Left)
			mh := int(mi.RcWork.Bottom - mi.RcWork.Top)
			if targetW > mw-32 && mw > 200 {
				targetW = mw - 32
			}
			if targetH > mh-32 && mh > 200 {
				targetH = mh - 32
			}
			if x < int(mi.RcWork.Left)+8 {
				x = int(mi.RcWork.Left) + 8
			}
			if y < int(mi.RcWork.Top)+8 {
				y = int(mi.RcWork.Top) + 8
			}
			if x+targetW > int(mi.RcWork.Right)-8 {
				x = int(mi.RcWork.Right) - 8 - targetW
			}
			if y+targetH > int(mi.RcWork.Bottom)-8 {
				y = int(mi.RcWork.Bottom) - 8 - targetH
			}
		}
		_ = dlg.SetBoundsPixels(walk.Rectangle{X: x, Y: y, Width: targetW, Height: targetH})
		dlg.RequestLayout()
	})
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}

// Modern zero-CGO COM IFileOpenDialog folder picker (with SHBrowseForFolderW fallback)
// so users can browse all drives when choosing the File Transfer download directory.
var (
	ftOle32DLL                     = windows.NewLazySystemDLL("ole32.dll")
	ftCoInitializeEx               = ftOle32DLL.NewProc("CoInitializeEx")
	ftCoUninitialize               = ftOle32DLL.NewProc("CoUninitialize")
	ftCoCreateInstance             = ftOle32DLL.NewProc("CoCreateInstance")
	ftCoTaskMemFree                = ftOle32DLL.NewProc("CoTaskMemFree")
	ftShell32DLL                   = windows.NewLazySystemDLL("shell32.dll")
	ftSHCreateItemFromParsingName  = ftShell32DLL.NewProc("SHCreateItemFromParsingName")
	ftSHBrowseForFolderW           = ftShell32DLL.NewProc("SHBrowseForFolderW")
	ftSHGetPathFromIDListW         = ftShell32DLL.NewProc("SHGetPathFromIDListW")
	ftLegacyBrowseCbOnce           sync.Once
	ftLegacyBrowseCbPtr            uintptr
	ftCLSIDFileOpenDialog          = windows.GUID{Data1: 0xDC1C5A9C, Data2: 0xE88A, Data3: 0x4DDE, Data4: [8]byte{0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7}}
	ftIIDFileOpenDialog            = windows.GUID{Data1: 0xD57C7288, Data2: 0xD4AD, Data3: 0x4768, Data4: [8]byte{0xBE, 0x02, 0x9D, 0x96, 0x95, 0x32, 0xD9, 0x60}}
	ftIIDShellItem                 = windows.GUID{Data1: 0x43826D1E, Data2: 0xE718, Data3: 0x42EE, Data4: [8]byte{0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE}}
)

type ftFileOpenDialogVtbl struct {
	QueryInterface      uintptr
	AddRef              uintptr
	Release             uintptr
	Show                uintptr
	SetFileTypes        uintptr
	SetFileTypeIndex    uintptr
	GetFileTypeIndex    uintptr
	Advise              uintptr
	Unadvise            uintptr
	SetOptions          uintptr
	GetOptions          uintptr
	SetDefaultFolder    uintptr
	SetFolder           uintptr
	GetFolder           uintptr
	GetCurrentSelection uintptr
	SetFileName         uintptr
	GetFileName         uintptr
	SetTitle            uintptr
	SetOkButtonLabel    uintptr
	SetFileNameLabel    uintptr
	GetResult           uintptr
}

type ftFileOpenDialog struct{ vtbl *ftFileOpenDialogVtbl }

type ftShellItemVtbl struct {
	QueryInterface uintptr
	AddRef         uintptr
	Release        uintptr
	BindToHandler  uintptr
	GetParent      uintptr
	GetDisplayName uintptr
}

type ftShellItem struct{ vtbl *ftShellItemVtbl }

type ftBrowseInfoW struct {
	HwndOwner      win.HWND
	PidlRoot       uintptr
	PszDisplayName *uint16
	LpszTitle      *uint16
	UlFlags        uint32
	Lpfn           uintptr
	LParam         uintptr
	IImage         int32
}

func ftLegacyBrowseCallback(hwnd uintptr, uMsg uint32, _ uintptr, lpData uintptr) uintptr {
	if uMsg == 1 && lpData != 0 {
		win.SendMessage(win.HWND(hwnd), 0x0400+103, 1, lpData)
	}
	return 0
}

func pickClientFolder(owner win.HWND, title, initialDir string) (string, bool, error) {
	if picked, ok, err := pickClientFolderModern(owner, title, initialDir); err == nil {
		return picked, ok, nil
	}
	return pickClientFolderLegacy(owner, title, initialDir)
}

func pickClientFolderModern(owner win.HWND, title, initialDir string) (string, bool, error) {
	if err := ftCoInitializeEx.Find(); err != nil {
		return "", false, err
	}
	if err := ftCoCreateInstance.Find(); err != nil {
		return "", false, err
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hrInit, _, _ := ftCoInitializeEx.Call(0, 0x2|0x4)
	if uint32(hrInit) == 0 || uint32(hrInit) == 1 {
		defer ftCoUninitialize.Call()
	} else if uint32(hrInit) != 0x80010106 {
		return "", false, fmt.Errorf("CoInitializeEx failed: 0x%08x", uint32(hrInit))
	}

	var dlg *ftFileOpenDialog
	hrCreate, _, _ := ftCoCreateInstance.Call(
		uintptr(unsafe.Pointer(&ftCLSIDFileOpenDialog)),
		0,
		1,
		uintptr(unsafe.Pointer(&ftIIDFileOpenDialog)),
		uintptr(unsafe.Pointer(&dlg)),
	)
	if int32(uint32(hrCreate)) < 0 || dlg == nil {
		return "", false, fmt.Errorf("CoCreateInstance failed: 0x%08x", uint32(hrCreate))
	}
	defer syscall.SyscallN(dlg.vtbl.Release, uintptr(unsafe.Pointer(dlg)))

	var opts uint32
	_, _, _ = syscall.SyscallN(dlg.vtbl.GetOptions, uintptr(unsafe.Pointer(dlg)), uintptr(unsafe.Pointer(&opts)))
	_, _, _ = syscall.SyscallN(dlg.vtbl.SetOptions, uintptr(unsafe.Pointer(dlg)), uintptr(opts|0x20|0x40|0x800|0x8))
	if title != "" {
		if ptr, err := windows.UTF16PtrFromString(title); err == nil {
			_, _, _ = syscall.SyscallN(dlg.vtbl.SetTitle, uintptr(unsafe.Pointer(dlg)), uintptr(unsafe.Pointer(ptr)))
			runtime.KeepAlive(ptr)
		}
	}
	if dir := resolveExistingAncestor(initialDir); dir != "" && ftSHCreateItemFromParsingName.Find() == nil {
		if ptr, err := windows.UTF16PtrFromString(dir); err == nil {
			var item *ftShellItem
			hrItem, _, _ := ftSHCreateItemFromParsingName.Call(uintptr(unsafe.Pointer(ptr)), 0, uintptr(unsafe.Pointer(&ftIIDShellItem)), uintptr(unsafe.Pointer(&item)))
			runtime.KeepAlive(ptr)
			if int32(uint32(hrItem)) >= 0 && item != nil {
				_, _, _ = syscall.SyscallN(dlg.vtbl.SetFolder, uintptr(unsafe.Pointer(dlg)), uintptr(unsafe.Pointer(item)))
				_, _, _ = syscall.SyscallN(dlg.vtbl.SetDefaultFolder, uintptr(unsafe.Pointer(dlg)), uintptr(unsafe.Pointer(item)))
				_, _, _ = syscall.SyscallN(item.vtbl.Release, uintptr(unsafe.Pointer(item)))
			}
		}
	}

	hrShow, _, _ := syscall.SyscallN(dlg.vtbl.Show, uintptr(unsafe.Pointer(dlg)), uintptr(owner))
	if uint32(hrShow) == 0x800704C7 {
		return "", false, nil
	}
	if int32(uint32(hrShow)) < 0 {
		return "", false, fmt.Errorf("IFileOpenDialog.Show failed: 0x%08x", uint32(hrShow))
	}
	var res *ftShellItem
	hrRes, _, _ := syscall.SyscallN(dlg.vtbl.GetResult, uintptr(unsafe.Pointer(dlg)), uintptr(unsafe.Pointer(&res)))
	if int32(uint32(hrRes)) < 0 || res == nil {
		return "", false, fmt.Errorf("IFileOpenDialog.GetResult failed: 0x%08x", uint32(hrRes))
	}
	defer syscall.SyscallN(res.vtbl.Release, uintptr(unsafe.Pointer(res)))

	var psz *uint16
	hrName, _, _ := syscall.SyscallN(res.vtbl.GetDisplayName, uintptr(unsafe.Pointer(res)), 0x80058000, uintptr(unsafe.Pointer(&psz)))
	if int32(uint32(hrName)) < 0 || psz == nil {
		return "", false, fmt.Errorf("GetDisplayName failed: 0x%08x", uint32(hrName))
	}
	defer ftCoTaskMemFree.Call(uintptr(unsafe.Pointer(psz)))
	picked := strings.TrimSpace(windows.UTF16PtrToString(psz))
	return picked, picked != "", nil
}

func pickClientFolderLegacy(owner win.HWND, title, initialDir string) (string, bool, error) {
	if err := ftSHBrowseForFolderW.Find(); err != nil {
		return "", false, err
	}
	if err := ftSHGetPathFromIDListW.Find(); err != nil {
		return "", false, err
	}
	ftLegacyBrowseCbOnce.Do(func() {
		ftLegacyBrowseCbPtr = syscall.NewCallback(ftLegacyBrowseCallback)
	})
	var titlePtr, initPtr *uint16
	if title != "" {
		titlePtr, _ = windows.UTF16PtrFromString(title)
	}
	if dir := resolveExistingAncestor(initialDir); dir != "" {
		initPtr, _ = windows.UTF16PtrFromString(dir)
	}
	var dispBuf [win.MAX_PATH]uint16
	bi := ftBrowseInfoW{
		HwndOwner:      owner,
		PidlRoot:       0,
		PszDisplayName: &dispBuf[0],
		LpszTitle:      titlePtr,
		UlFlags:        0x0001 | 0x0040,
		Lpfn:           ftLegacyBrowseCbPtr,
		LParam:         uintptr(unsafe.Pointer(initPtr)),
	}
	pidl, _, _ := ftSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	runtime.KeepAlive(titlePtr)
	runtime.KeepAlive(initPtr)
	if pidl == 0 {
		return "", false, nil
	}
	defer ftCoTaskMemFree.Call(pidl)
	var pathBuf [win.MAX_PATH]uint16
	ok, _, _ := ftSHGetPathFromIDListW.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	if ok == 0 {
		return "", false, nil
	}
	picked := strings.TrimSpace(windows.UTF16ToString(pathBuf[:]))
	return picked, picked != "", nil
}

func resolveExistingAncestor(raw string) string {
	dir := strings.TrimSpace(raw)
	if dir == "" {
		return ""
	}
	dir = filepath.Clean(dir)
	for dir != "" {
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}
