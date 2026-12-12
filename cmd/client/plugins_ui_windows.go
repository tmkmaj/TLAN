//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/clientui"
	"github.com/private-radminlan/lanmesh/internal/filetransfer"
	"github.com/private-radminlan/lanmesh/internal/plugins"
	"github.com/private-radminlan/lanmesh/internal/remotedesktop"
	"github.com/private-radminlan/lanmesh/pkg/pluginsdk"
)

const (
	pluginsSubCenter = iota
	pluginsSubTransfer
	pluginsSubRemoteDesktop
)

type pluginCatalogRow struct {
	Manifest      core.PluginManifest
	Installed     bool
	Enabled       bool
	Sideloaded    bool
	ChannelDef    bool
	InstalledVer  string
	UpdateAvail   bool
	RuntimeState  string
	LastError     string
	InstalledInfo plugins.InstalledPlugin
}

type pluginCatalogTableModel struct {
	walk.TableModelBase
	rows [][]string
}

func (m *pluginCatalogTableModel) RowCount() int { return len(m.rows) }

func (m *pluginCatalogTableModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.rows) || col < 0 || col >= len(m.rows[row]) {
		return ""
	}
	return m.rows[row][col]
}

func (m *pluginCatalogTableModel) setRows(rows [][]string) {
	if len(rows) == len(m.rows) {
		for i := range rows {
			if strings.Join(rows[i], "\x00") != strings.Join(m.rows[i], "\x00") {
				m.rows[i] = rows[i]
				m.PublishRowChanged(i)
			}
		}
		return
	}
	m.rows = rows
	m.PublishRowsReset()
	if len(rows) > 0 {
		m.PublishRowsChanged(0, len(rows)-1)
	}
}

type pluginsPanel struct {
	desktop *desktop
	page    *walk.Composite

	subTab int

	// Top segmented bar
	tabCenterBtn    *walk.PushButton
	tabTransferBtn  *walk.PushButton
	tabRemoteBtn    *walk.PushButton
	tabSummaryLabel *walk.Label
	openDirBtn      *walk.PushButton
	refreshBtn      *walk.PushButton

	// Sub-panes
	centerPane   *walk.Composite
	transferPane *walk.Composite
	remotePane   *walk.Composite

	// Plugin Center widgets
	centerTitle          *walk.Label
	centerHint           *walk.Label
	installBtn           *walk.PushButton
	toggleBtn            *walk.PushButton
	uninstallBtn         *walk.PushButton
	downloadRow          *walk.Composite
	downloadLabel        *walk.Label
	downloadBar          *smoothProgressBar
	catalogTable         *walk.TableView
	catalogModel         *pluginCatalogTableModel
	selectedInfoLabel    *walk.Label
	quickOpenTransferBtn *walk.PushButton
	quickOpenRemoteBtn   *walk.PushButton

	// File Transfer widgets
	ftPromptCard          *walk.Composite
	ftPromptBadge         *alertBadge
	ftPromptTitle         *walk.Label
	ftPromptDesc          *wrappedTextBlock
	ftPromptActionBtn     *walk.PushButton
	ftWorkspace           *walk.Composite
	ftSendTitle           *walk.Label
	ftSendHint            *walk.Label
	ftFilesLabel          *walk.Label
	ftPickFilesBtn        *walk.PushButton
	ftClearFilesBtn       *walk.PushButton
	ftPeersLabel          *walk.Label
	ftPickPeersBtn        *walk.PushButton
	ftSendNote            *walk.Label
	ftSendBtn             *walk.PushButton
	ftRecvTitle           *walk.Label
	ftListenStatus        *walk.Label
	ftSaveDirCap          *walk.Label
	ftSaveDirLabel        *walk.Label
	ftChangeDirBtn        *walk.PushButton
	ftOpenDirBtn          *walk.PushButton
	ftAutoAcceptCheck     *walk.CheckBox
	ftAutoAcceptLabel     *walk.TextLabel
	ftAutoAcceptCount     *walk.Label
	ftAutoAcceptNames     *walk.Label
	ftSelectAutoAcceptBtn *walk.PushButton
	ftQueueTitle          *walk.Label
	ftQueueCount          *walk.Label
	ftCancelBtn           *walk.PushButton
	ftOpenRecvFolderBtn   *walk.PushButton
	ftClearDoneBtn        *walk.PushButton
	ftTable               *walk.TableView
	ftModel               *pluginCatalogTableModel

	// Remote Desktop widgets
	rdPromptCard          *walk.Composite
	rdPromptBadge         *alertBadge
	rdPromptTitle         *walk.Label
	rdPromptDesc          *wrappedTextBlock
	rdPromptActionBtn     *walk.PushButton
	rdWorkspace           *walk.Composite
	rdConnectTitle        *walk.Label
	rdConnectHint         *walk.Label
	rdTargetsLabel        *walk.Label
	rdPickTargetsBtn      *walk.PushButton
	rdQualityCap          *walk.Label
	rdQualityCombo        *walk.ComboBox
	rdFPSCap              *walk.Label
	rdFPSCombo            *walk.ComboBox
	rdViewOnlyCheck       *walk.CheckBox
	rdConnectNote         *walk.Label
	rdConnectBtn          *walk.PushButton
	rdHostTitle           *walk.Label
	rdListenStatus        *walk.Label
	rdDisplayCap          *walk.Label
	rdDisplayLabel        *walk.Label
	rdStopIncomingBtn     *walk.PushButton
	rdAutoAcceptCheck     *walk.CheckBox
	rdAutoAcceptLabel     *walk.TextLabel
	rdAutoAcceptCount     *walk.Label
	rdAutoAcceptNames     *walk.Label
	rdSelectAutoAcceptBtn *walk.PushButton
	rdSessionsTitle       *walk.Label
	rdSessionsCount       *walk.Label
	rdOpenTabBtn          *walk.PushButton
	rdPopOutBtn           *walk.PushButton
	rdDisconnectBtn       *walk.PushButton
	rdClearDoneBtn        *walk.PushButton
	rdTable               *walk.TableView
	rdModel               *pluginCatalogTableModel

	// State
	catalog              []core.PluginManifest
	rows                 []pluginCatalogRow
	busy                 bool
	downloading          bool
	selectedFiles        []string
	selectedPeerIDs      []string
	suppressAutoToggle   bool
	ftSnapshots          []filetransfer.TransferSnapshot
	previewInstalled     bool
	previewListenAddr    string
	previewSaveDir       string
	previewAutoAccept    bool
	previewAutoIDs       []string
	selectedRDTargetIDs  []string
	suppressRDDefaults   bool
	suppressRDAutoToggle bool
	rdSnapshots          []remotedesktop.SessionSnapshot
	previewRDInstalled   bool
	previewRDListenAddr  string
	previewRDAutoAccept  bool
	previewRDAutoIDs     []string
}

func newPluginsPanel(d *desktop) *pluginsPanel {
	return &pluginsPanel{
		desktop:      d,
		catalogModel: &pluginCatalogTableModel{},
		ftModel:      &pluginCatalogTableModel{},
		rdModel:      &pluginCatalogTableModel{},
	}
}

func (a *desktop) initializePlugins() {
	if a == nil || a.smokeMode {
		return
	}
	_ = a.initializePluginsAt("")
}

func (a *desktop) initializePluginsAt(rootDir string) error {
	if a == nil {
		return nil
	}
	mgr, err := plugins.NewManager(plugins.ManagerOptions{
		RootDir:     rootDir,
		HostVersion: core.CurrentVersion,
		Callbacks: plugins.HostCallbacks{
			OnConsent: a.handleExternalPluginConsent,
			OnNotify:  a.handleExternalPluginNotify,
			OnStatus: func(_ string, _ plugins.RuntimeStatus) {
				a.runOnUI(func() {
					if a.pluginsUI != nil {
						a.pluginsUI.rebuildCatalogRows()
					}
				})
			},
		},
	})
	if err != nil {
		if !a.smokeMode {
			a.showNotice(clientui.Feedback{
				Title:   tr("初始化插件系统失败", "Plugin system init failed"),
				Message: tr("本地插件管理器未能加载，您仍可正常使用虚拟局域网与端口映射。", "Local plugin manager could not initialize. Virtual LAN and Port Mapping remain available."),
				Detail:  err.Error(),
			})
		}
		return err
	}

	ftCfgPath := filepath.Join(mgr.PluginDataDir(core.PluginIDFileTransfer), "config.json")
	ftEngine, err := filetransfer.NewEngine(filetransfer.EngineOptions{
		ConfigPath:      ftCfgPath,
		OnIncomingOffer: a.handleIncomingFileOffer,
		OnProgress:      a.handleFileTransferProgress,
		OnTransferDone:  a.handleFileTransferDone,
	})
	if err != nil {
		return err
	}
	mgr.RegisterBuiltin(ftEngine)

	rdCfgPath := filepath.Join(mgr.PluginDataDir(core.PluginIDRemoteDesktop), "config.json")
	rdEngine, err := remotedesktop.NewEngine(remotedesktop.EngineOptions{
		ConfigPath:        rdCfgPath,
		OnIncomingRequest: a.handleIncomingRDRequest,
		OnSessionUpdated:  a.handleRDSessionUpdated,
		OnIncomingChanged: a.handleRDIncomingChanged,
	})
	if err != nil {
		return err
	}
	mgr.RegisterBuiltin(rdEngine)

	a.pluginMgr = mgr
	a.ftEngine = ftEngine
	a.rdEngine = rdEngine
	if a.rdViewer == nil {
		a.rdViewer = newRDViewerManager(func(msg string) {
			a.runOnUI(func() {
				a.setStatus(msg)
				if a.pluginsUI != nil {
					a.pluginsUI.refreshRemoteDesktopView()
				}
			})
		})
	}
	if a.rdHostBar == nil {
		a.rdHostBar = newRDHostBanner(func(reasonCode string) {
			if a.rdEngine != nil {
				a.rdEngine.DisconnectAllIncoming(reasonCode)
			}
		})
	}

	ctx := a.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	_ = mgr.StartEnabled(ctx)
	a.syncPluginPeerContext()
	if a.pluginsUI != nil {
		a.pluginsUI.rebuildCatalogRows()
		a.pluginsUI.refreshFileTransferView()
		a.pluginsUI.refreshRemoteDesktopView()
	}
	a.updatePeerContextMenuState()
	return nil
}

func (a *desktop) closePlugins() {
	if a == nil {
		return
	}
	a.pluginsCloseOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if a.rdViewer != nil {
			a.rdViewer.CloseAll()
		}
		if a.rdHostBar != nil {
			a.rdHostBar.Close()
		}
		if a.pluginMgr != nil {
			_ = a.pluginMgr.StopAll(ctx)
		}
		if a.ftEngine != nil {
			_ = a.ftEngine.Close()
		}
		if a.rdEngine != nil {
			_ = a.rdEngine.Close()
		}
	})
}

func (a *desktop) handleExternalPluginConsent(ctx context.Context, pluginID string, req pluginsdk.ConsentRequest) (pluginsdk.ConsentResponse, error) {
	if a == nil || a.closing.Load() || a.window == nil || a.window.IsDisposed() {
		return pluginsdk.ConsentResponse{Decision: pluginsdk.ConsentReject}, nil
	}
	respCh := make(chan string, 1)
	var mu sync.Mutex
	var activeDlg *walk.Dialog
	a.ui(func() {
		title := strings.TrimSpace(req.Title)
		if title == "" {
			title = trf("插件请求确认 (%s)", "Plugin Consent Request (%s)", pluginID)
		}
		msg := strings.TrimSpace(req.Message)
		if req.PeerName != "" || req.PeerIP != "" {
			peerLine := strings.TrimSpace(req.PeerName)
			if req.PeerIP != "" {
				peerLine += " (" + req.PeerIP + ")"
			}
			if msg != "" {
				msg = peerLine + "\n" + msg
			} else {
				msg = peerLine
			}
		}
		if req.Details != "" {
			msg += "\n\n" + req.Details
		}
		a.showWindow()
		var dlg *walk.Dialog
		var acceptBtn, rejectBtn *walk.PushButton
		decision := pluginsdk.ConsentReject
		err := (Dialog{
			AssignTo:      &dlg,
			Title:         title,
			Icon:          a.appIcon,
			Size:          Size{Width: 480, Height: 240},
			MinSize:       Size{Width: 420, Height: 210},
			Font:          uiFont(10, false),
			Background:    SolidColorBrush{Color: uiWhite},
			Layout:        VBox{Margins: Margins{Left: 24, Top: 20, Right: 24, Bottom: 18}, Spacing: 12},
			CancelButton:  &rejectBtn,
			DefaultButton: &acceptBtn,
			Children: []Widget{
				heading(title),
				newWrappedTextView(nil, msg, uiFont(9, false), func() walk.Color { return uiInk }, func() walk.Color { return uiWhite }, 420, 6),
				VSpacer{StretchFactor: 1},
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					HSpacer{},
					actionButton(&rejectBtn, tr("拒绝", "Reject"), false, 88, func() {
						decision = pluginsdk.ConsentReject
						dlg.Cancel()
					}),
					actionButton(&acceptBtn, tr("同意", "Accept"), true, 88, func() {
						decision = pluginsdk.ConsentAccept
						dlg.Accept()
					}),
				}},
			},
		}).Create(a.window)
		if err != nil {
			respCh <- pluginsdk.ConsentReject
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
		respCh <- decision
	})
	select {
	case dec := <-respCh:
		return pluginsdk.ConsentResponse{Decision: dec}, nil
	case <-ctx.Done():
		a.ui(func() {
			mu.Lock()
			d := activeDlg
			mu.Unlock()
			if d != nil && !d.IsDisposed() {
				d.Cancel()
			}
		})
		return pluginsdk.ConsentResponse{Decision: pluginsdk.ConsentReject}, ctx.Err()
	}
}

func (a *desktop) handleExternalPluginNotify(pluginID string, params pluginsdk.NotifyParams) {
	if a == nil || a.closing.Load() {
		return
	}
	a.ui(func() {
		title := strings.TrimSpace(params.Title)
		if title == "" {
			title = pluginID
		}
		a.showNotice(clientui.Feedback{
			Title:   title,
			Message: strings.TrimSpace(params.Message),
		})
	})
}

func (a *desktop) isPluginMenuHidden() bool {
	if a == nil {
		return false
	}
	return len(a.channelPlugins.DefaultPlugins) == 0 && a.channelPlugins.HidePluginMenu
}

// applyChannelPluginPolicy enforces the v1.5.0 channel plugin visibility rule:
// when DefaultPlugins is empty AND HidePluginMenu is true, a.railPlugins is hidden
// completely (and any active pagePlugins switches back to pagePower) so the UI
// remains 100% identical to v1.4.1.
func (a *desktop) applyChannelPluginPolicy(cfg core.ChannelPluginConfig) {
	if a == nil {
		return
	}
	norm, err := cfg.Normalized()
	if err != nil {
		norm = cfg.Clone()
		if len(norm.DefaultPlugins) > 0 {
			norm.HidePluginMenu = false
		}
	}
	a.channelPlugins = norm
	a.membership.ChannelPlugins = norm.Clone()
	hide := len(norm.DefaultPlugins) == 0 && norm.HidePluginMenu
	visChanged := false
	if a.railPlugins != nil && !a.railPlugins.IsDisposed() {
		wantVis := !hide
		if widgetOwnVisible(a.railPlugins) != wantVis {
			a.railPlugins.SetVisible(wantVis)
			visChanged = true
		}
	}
	if hide && a.page == pagePlugins {
		a.showPage(pagePower)
	}
	if a.pluginsUI != nil {
		a.pluginsUI.rebuildCatalogRows()
	}
	if visChanged {
		a.invalidateRail()
		a.requestCleanRelayout()
	}
}

func (a *desktop) syncInstalledPluginsToServer() {
	if a == nil || a.smokeMode || a.pluginMgr == nil || a.api == nil || a.api.Token == "" || a.membership.Network.ID == "" {
		return
	}
	apiCopy := *a.api
	nid := core.NetworkID(a.membership.Network.ID)
	did := a.identity.DeviceID
	mgr := a.pluginMgr
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		apiCopy.Context = ctx
		dev, err := mgr.SyncToServer(&apiCopy, nid, did)
		cancel()
		if err != nil {
			return
		}
		a.ui(func() {
			a.membership.Member.InstalledPlugins = append([]string(nil), dev.InstalledPlugins...)
			for i := range a.members {
				if a.members[i].ID == did.String() {
					a.members[i].InstalledPlugins = append([]string(nil), dev.InstalledPlugins...)
				}
			}
		})
	}()
}

func (a *desktop) buildPluginRuntimeContext() (pluginsdk.ContextUpdateParams, filetransfer.PeerContext) {
	connected := a.engine != nil
	did := a.identity.DeviceID.String()
	peersSDK := make([]pluginsdk.PeerInfo, 0, len(a.members))
	peersFT := make([]clientapi.Device, 0, len(a.members))
	for _, m := range a.members {
		peersSDK = append(peersSDK, pluginsdk.PeerInfo{
			ID:               m.ID,
			Name:             m.Name,
			VirtualIP:        m.VirtualIP,
			Online:           m.Online,
			InstalledPlugins: append([]string(nil), m.InstalledPlugins...),
		})
		cp := m
		cp.InstalledPlugins = append([]string(nil), m.InstalledPlugins...)
		peersFT = append(peersFT, cp)
	}
	sdkCtx := pluginsdk.ContextUpdateParams{
		Connected:      connected,
		NetworkID:      a.membership.Network.ID,
		LocalDeviceID:  did,
		LocalName:      a.identity.DisplayName,
		LocalVirtualIP: a.membership.Member.VirtualIP,
		Peers:          peersSDK,
	}
	ftCtx := filetransfer.PeerContext{
		Connected:      connected,
		NetworkID:      a.membership.Network.ID,
		LocalDeviceID:  did,
		LocalName:      a.identity.DisplayName,
		LocalVirtualIP: a.membership.Member.VirtualIP,
		Peers:          peersFT,
	}
	return sdkCtx, ftCtx
}

func (a *desktop) syncPluginPeerContext() {
	if a == nil {
		return
	}
	sdkCtx, ftCtx := a.buildPluginRuntimeContext()
	rdCtx := remotedesktop.PeerContext{
		Connected:      ftCtx.Connected,
		NetworkID:      ftCtx.NetworkID,
		LocalDeviceID:  ftCtx.LocalDeviceID,
		LocalName:      ftCtx.LocalName,
		LocalVirtualIP: ftCtx.LocalVirtualIP,
		Peers:          ftCtx.Peers,
	}
	if a.engine != nil {
		s := a.engine.Status()
		paths := make(map[string]string, len(s.Peers))
		for _, peer := range s.Peers {
			paths[peer.ID] = peer.Path
		}
		rdCtx.PeerPaths = paths
	}
	mgr := a.pluginMgr
	ft := a.ftEngine
	rd := a.rdEngine
	if mgr != nil || ft != nil || rd != nil {
		go func() {
			a.pluginCtxMu.Lock()
			defer a.pluginCtxMu.Unlock()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			if ft != nil {
				_ = ft.SetPeerContext(ftCtx)
			}
			if rd != nil {
				_ = rd.SetPeerContext(rdCtx)
			}
			if mgr != nil {
				_ = mgr.UpdateContext(ctx, sdkCtx)
			}
			a.runOnUI(func() {
				if a.pluginsUI != nil {
					a.pluginsUI.refreshFileTransferHeader()
					a.pluginsUI.refreshRemoteDesktopHeader()
				}
			})
		}()
	}
	a.updatePeerContextMenuState()
	if a.pluginsUI != nil {
		a.pluginsUI.refreshFileTransferView()
		a.pluginsUI.refreshRemoteDesktopView()
	}
}

func (a *desktop) openPlugins() {
	if a == nil || a.isPluginMenuHidden() {
		return
	}
	a.railSelection = 0
	a.invalidateRail()
	a.showPage(pagePlugins)
}

func (a *desktop) openPluginsTab(subTab int) {
	if a == nil || a.isPluginMenuHidden() {
		return
	}
	if a.pluginsUI != nil {
		a.pluginsUI.setSubTab(subTab)
	}
	a.openPlugins()
}

func (a *desktop) refreshPluginCatalog() {
	if a == nil || a.pluginsUI == nil {
		return
	}
	a.pluginsUI.refreshCatalog()
}

func (p *pluginsPanel) view() Composite {
	subTabBar := roundView{
		Composite: Composite{
			MinSize:    Size{Height: 52},
			MaxSize:    Size{Height: 52},
			Background: SolidColorBrush{Color: uiWhite},
			Layout:     HBox{Margins: Margins{Left: 16, Top: 10, Right: 16, Bottom: 10}, Spacing: 8},
			Children: []Widget{
				compactButton(&p.tabCenterBtn, tr("插件中心", "Plugin Center"), btnPrimary, 108, func() { p.setSubTab(pluginsSubCenter) }),
				compactButton(&p.tabTransferBtn, tr("文件互传", "File Transfer"), btnSecondary, 104, func() { p.setSubTab(pluginsSubTransfer) }),
				compactButton(&p.tabRemoteBtn, tr("远程桌面", "Remote Desktop"), btnSecondary, 112, func() { p.setSubTab(pluginsSubRemoteDesktop) }),
				Composite{MinSize: Size{Width: 1, Height: 20}, MaxSize: Size{Width: 1, Height: 20}, Background: SolidColorBrush{Color: uiBorder}},
				Label{AssignTo: &p.tabSummaryLabel, Text: tr("按需安装插件", "Voluntary plugin install"), TextColor: uiMuted, Font: uiFont(9, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
				HSpacer{StretchFactor: 1},
				compactButton(&p.openDirBtn, tr("打开插件目录", "Open Folder"), btnSecondary, 112, p.openPluginsFolder),
				compactButton(&p.refreshBtn, tr("刷新", "Refresh"), btnSecondary, 74, p.refreshCatalog),
			},
		},
		fill:   uiWhite,
		radius: 12,
		border: borderColor(uiBorder),
		hud:    false,
	}

	centerCard := roundView{
		Composite: Composite{
			AssignTo:      &p.centerPane,
			StretchFactor: 1,
			Background:    SolidColorBrush{Color: uiWhite},
			Layout:        VBox{Margins: Margins{Left: 18, Top: 14, Right: 18, Bottom: 14}, Spacing: 8},
			Children: []Widget{
				Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
					Label{AssignTo: &p.centerTitle, Text: tr("插件中心", "Plugin Center"), TextColor: uiInk, Font: uiFont(12, true), NoPrefix: true},
					HSpacer{StretchFactor: 1},
					compactButton(&p.installBtn, tr("下载并安装", "Install"), btnPrimary, 106, p.installSelected),
					compactButton(&p.toggleBtn, tr("停用", "Disable"), btnSecondary, 78, p.toggleSelected),
					compactButton(&p.uninstallBtn, tr("卸载", "Uninstall"), btnDanger, 72, p.uninstallSelected),
				}},
				Label{AssignTo: &p.centerHint, Text: tr("频道推荐插件可按需下载安装，也可将本地开发的插件放入插件目录自动识别。", "Recommended channel plugins are installed voluntarily; local plugins in the plugin folder are detected automatically."), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
				Composite{
					AssignTo:   &p.downloadRow,
					Visible:    false,
					MinSize:    Size{Height: 28},
					MaxSize:    Size{Height: 28},
					Background: SolidColorBrush{Color: uiTableAlt},
					Layout:     HBox{Margins: Margins{Left: 12, Top: 4, Right: 12, Bottom: 4}, Spacing: 10},
					Children: []Widget{
						Label{AssignTo: &p.downloadLabel, Text: "", TextColor: uiBlue, Font: uiFont(9, true), NoPrefix: true},
						newSmoothProgressBarView(&p.downloadBar, 10, func() walk.Color { return uiTableAlt }),
					},
				},
				TableView{
					AssignTo:                    &p.catalogTable,
					Model:                       p.catalogModel,
					Background:                  SolidColorBrush{Color: uiWhite},
					Font:                        uiFont(9, false),
					StretchFactor:               1,
					MinSize:                     Size{Height: 220},
					CustomRowHeight:             36,
					CustomHeaderHeight:          30,
					LastColumnStretched:         true,
					SelectionHiddenWithoutFocus: true,
					AlternatingRowBG:            true,
					OnCurrentIndexChanged:       p.updateCatalogButtons,
					Columns: []TableViewColumn{
						{Title: tr("名称", "Name"), Width: 132},
						{Title: tr("版本", "Version"), Width: 118},
						{Title: tr("来源", "Source"), Width: 128},
						{Title: tr("状态", "Status"), Width: 96},
						{Title: tr("说明", "Description"), Width: 200},
					},
					StyleCell: p.styleCatalogCell,
				},
				roundView{
					Composite: Composite{
						MinSize:    Size{Height: 44},
						MaxSize:    Size{Height: 44},
						Background: SolidColorBrush{Color: uiTableAlt},
						Layout:     HBox{Margins: Margins{Left: 14, Top: 6, Right: 12, Bottom: 6}, Spacing: 10},
						Children: []Widget{
							Label{AssignTo: &p.selectedInfoLabel, Text: tr("选择一个插件查看详情或执行安装操作。", "Select a plugin to view details or install."), TextColor: uiMuted, Font: uiFont(9, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
							HSpacer{StretchFactor: 1},
							compactButton(&p.quickOpenTransferBtn, tr("打开文件互传 →", "Open File Transfer →"), btnSecondary, 134, func() { p.setSubTab(pluginsSubTransfer) }),
							compactButton(&p.quickOpenRemoteBtn, tr("打开远程桌面 →", "Open Remote Desktop →"), btnSecondary, 144, func() { p.setSubTab(pluginsSubRemoteDesktop) }),
						},
					},
					fill:   uiTableAlt,
					radius: 9,
					border: borderColor(uiBorder),
					hud:    false,
				},
			},
		},
		fill:   uiWhite,
		radius: 12,
		border: borderColor(uiBorder),
		hud:    false,
	}

	transferPane := p.buildFileTransferView()
	remotePane := p.buildRemoteDesktopView()

	return Composite{
		AssignTo:      &p.page,
		Visible:       false,
		StretchFactor: 1,
		Background:    SolidColorBrush{Color: uiBackground},
		Layout:        VBox{Margins: Margins{Left: 20, Top: 16, Right: 20, Bottom: 18}, Spacing: 12, Alignment: AlignHNearVNear},
		Children: []Widget{
			subTabBar,
			centerCard,
			transferPane,
			remotePane,
		},
	}
}

func (p *pluginsPanel) postBuild() {
	if p == nil {
		return
	}
	styleFramelessTable(p.catalogTable)
	styleFramelessTable(p.ftTable)
	styleFramelessTable(p.rdTable)
	p.catalog = core.BuiltinPluginManifests()
	p.setSubTab(pluginsSubCenter)
	p.rebuildCatalogRows()
	p.refreshFileTransferView()
	p.refreshRemoteDesktopView()
}

func (p *pluginsPanel) setSubTab(tab int) {
	if p == nil {
		return
	}
	p.subTab = tab
	if p.centerPane != nil && !p.centerPane.IsDisposed() {
		p.centerPane.SetVisible(tab == pluginsSubCenter)
	}
	if p.transferPane != nil && !p.transferPane.IsDisposed() {
		p.transferPane.SetVisible(tab == pluginsSubTransfer)
	}
	if p.remotePane != nil && !p.remotePane.IsDisposed() {
		p.remotePane.SetVisible(tab == pluginsSubRemoteDesktop)
	}
	p.styleTabButtons()
	switch tab {
	case pluginsSubTransfer:
		p.refreshFileTransferView()
	case pluginsSubRemoteDesktop:
		p.refreshRemoteDesktopView()
	default:
		p.rebuildCatalogRows()
	}
	if p.desktop != nil {
		p.desktop.requestCleanRelayout()
	}
}

func (p *pluginsPanel) styleTabButtons() {
	if p == nil {
		return
	}
	centerVar, ftVar, rdVar := btnSecondary, btnSecondary, btnSecondary
	switch p.subTab {
	case pluginsSubTransfer:
		ftVar = btnPrimary
	case pluginsSubRemoteDesktop:
		rdVar = btnPrimary
	default:
		centerVar = btnPrimary
	}
	setActionButtonVariant(p.tabCenterBtn, centerVar)
	setActionButtonVariant(p.tabTransferBtn, ftVar)
	setActionButtonVariant(p.tabRemoteBtn, rdVar)
	p.updateTabSummary()
}

func (p *pluginsPanel) pluginDisplayVersion(pluginID, fallback string) string {
	if p != nil && p.desktop != nil && p.desktop.pluginMgr != nil {
		if v := strings.TrimSpace(p.desktop.pluginMgr.InstalledVersion(pluginID)); v != "" {
			return core.FormatPluginVersion(v)
		}
	}
	return core.FormatPluginVersion(fallback)
}

func (p *pluginsPanel) updateTabSummary() {
	if p == nil || p.tabSummaryLabel == nil || p.tabSummaryLabel.IsDisposed() {
		return
	}
	if p.subTab == pluginsSubTransfer {
		ver := p.pluginDisplayVersion(core.PluginIDFileTransfer, core.PluginVersionFileTransfer)
		if p.isFileTransferEnabled() {
			addr := p.activeListenAddr()
			if addr != "" {
				setLabelIfChanged(p.tabSummaryLabel, trf("文件互传 %s 已就绪 · 监听 %s", "File Transfer %s ready · %s", ver, addr))
			} else {
				setLabelIfChanged(p.tabSummaryLabel, trf("文件互传 %s 已启用 · 连接虚拟局域网后开始监听", "File Transfer %s enabled · Connect Virtual LAN to listen", ver))
			}
		} else {
			setLabelIfChanged(p.tabSummaryLabel, trf("文件互传 %s 未启用", "File Transfer %s not enabled", ver))
		}
		return
	}
	if p.subTab == pluginsSubRemoteDesktop {
		ver := p.pluginDisplayVersion(core.PluginIDRemoteDesktop, core.PluginVersionRemoteDesktop)
		if p.isRemoteDesktopEnabled() {
			addr := p.activeRDListenAddr()
			if addr != "" {
				setLabelIfChanged(p.tabSummaryLabel, trf("远程桌面 %s 已就绪 · 监听 %s", "Remote Desktop %s ready · %s", ver, addr))
			} else {
				setLabelIfChanged(p.tabSummaryLabel, trf("远程桌面 %s 已启用 · 连接虚拟局域网后开始监听", "Remote Desktop %s enabled · Connect Virtual LAN to listen", ver))
			}
		} else {
			setLabelIfChanged(p.tabSummaryLabel, trf("远程桌面 %s 未启用", "Remote Desktop %s not enabled", ver))
		}
		return
	}
	installedCount := 0
	updateCount := 0
	for _, r := range p.rows {
		if r.Installed {
			installedCount++
			if r.UpdateAvail {
				updateCount++
			}
		}
	}
	if updateCount > 0 {
		setLabelIfChanged(p.tabSummaryLabel, trf("共 %d 个插件 · 已安装 %d 个 · %d 个可更新", "%d plugins · %d installed · %d update(s)", len(p.rows), installedCount, updateCount))
	} else {
		setLabelIfChanged(p.tabSummaryLabel, trf("共 %d 个插件 · 已安装 %d 个", "%d plugins · %d installed", len(p.rows), installedCount))
	}
}

func (p *pluginsPanel) retranslate() {
	if p == nil {
		return
	}
	setButtonTextIfChanged(p.tabCenterBtn, tr("插件中心", "Plugin Center"))
	setButtonTextIfChanged(p.tabTransferBtn, tr("文件互传", "File Transfer"))
	setButtonTextIfChanged(p.tabRemoteBtn, tr("远程桌面", "Remote Desktop"))
	setButtonTextIfChanged(p.openDirBtn, tr("打开插件目录", "Open Folder"))
	setButtonTextIfChanged(p.refreshBtn, tr("刷新", "Refresh"))
	setLabelIfChanged(p.centerTitle, tr("插件中心", "Plugin Center"))
	setLabelIfChanged(p.centerHint, tr("频道推荐插件可按需下载安装，也可将本地开发的插件放入插件目录自动识别。", "Recommended channel plugins are installed voluntarily; local plugins in the plugin folder are detected automatically."))
	setButtonTextIfChanged(p.installBtn, tr("下载并安装", "Install"))
	setButtonTextIfChanged(p.uninstallBtn, tr("卸载", "Uninstall"))
	setButtonTextIfChanged(p.quickOpenTransferBtn, tr("打开文件互传 →", "Open File Transfer →"))
	setButtonTextIfChanged(p.quickOpenRemoteBtn, tr("打开远程桌面 →", "Open Remote Desktop →"))
	p.retranslateFileTransfer()
	p.retranslateRemoteDesktop()
	p.rebuildCatalogRows()
	p.refreshFileTransferView()
	p.refreshRemoteDesktopView()
	if p.catalogTable != nil && !p.catalogTable.IsDisposed() {
		_ = p.catalogTable.Invalidate()
	}
}

func (p *pluginsPanel) styleCatalogCell(s *walk.CellStyle) {
	if s.Row() < 0 {
		titles := []string{tr("名称", "Name"), tr("版本", "Version"), tr("来源", "Source"), tr("状态", "Status"), tr("说明", "Description")}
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
	if s.Row() < 0 || s.Row() >= len(p.rows) {
		return
	}
	row := p.rows[s.Row()]
	switch s.Col() {
	case 1:
		if row.UpdateAvail {
			s.TextColor = uiBlue
		} else {
			s.TextColor = uiInk
		}
	case 2:
		if row.ChannelDef {
			s.TextColor = uiBlue
		} else {
			s.TextColor = uiMuted
		}
	case 3:
		if !row.Installed {
			s.TextColor = uiMuted
		} else if row.UpdateAvail {
			s.TextColor = uiBlue
		} else if !row.Enabled {
			s.TextColor = uiWarning
		} else if row.RuntimeState == plugins.StatusCrashed {
			s.TextColor = uiDanger
		} else {
			s.TextColor = uiSuccess
		}
	case 4:
		s.TextColor = uiMuted
	}
}

func localizedPluginName(m core.PluginManifest) string {
	if currentLang() == langZH && strings.TrimSpace(m.NameZH) != "" {
		return strings.TrimSpace(m.NameZH)
	}
	if strings.TrimSpace(m.Name) != "" {
		return strings.TrimSpace(m.Name)
	}
	return m.ID
}

func localizedPluginDesc(m core.PluginManifest) string {
	if currentLang() == langZH && strings.TrimSpace(m.DescriptionZH) != "" {
		return strings.TrimSpace(m.DescriptionZH)
	}
	if strings.TrimSpace(m.Description) != "" {
		return strings.TrimSpace(m.Description)
	}
	return "—"
}

func (p *pluginsPanel) rebuildCatalogRows() {
	if p == nil {
		return
	}
	byID := make(map[string]pluginCatalogRow)
	defaults := make(map[string]bool)
	if p.desktop != nil {
		for _, id := range p.desktop.channelPlugins.DefaultPlugins {
			defaults[id] = true
		}
	}

	// Ensure all built-in plugins (file-transfer, remote-desktop) are always in catalog.
	for _, builtin := range core.BuiltinPluginManifests() {
		byID[builtin.ID] = pluginCatalogRow{
			Manifest:   builtin,
			ChannelDef: defaults[builtin.ID],
		}
	}
	for _, m := range p.catalog {
		byID[m.ID] = pluginCatalogRow{
			Manifest:   m.Clone(),
			ChannelDef: defaults[m.ID],
		}
	}

	if p.desktop != nil && p.desktop.pluginMgr != nil {
		statuses := p.desktop.pluginMgr.AllRuntimeStatuses()
		for _, rec := range p.desktop.pluginMgr.InstalledPlugins() {
			row, exists := byID[rec.Manifest.ID]
			if !exists {
				row = pluginCatalogRow{
					Manifest:   rec.Manifest.Clone(),
					ChannelDef: defaults[rec.Manifest.ID],
				}
			} else if rec.Sideloaded {
				row.Manifest = rec.Manifest.Clone()
			}
			row.Installed = true
			row.Enabled = rec.Enabled
			row.Sideloaded = rec.Sideloaded
			row.InstalledVer = rec.Manifest.Version
			row.UpdateAvail = !rec.Sideloaded && core.IsPluginUpdateAvailable(rec.Manifest.Version, row.Manifest.Version)
			row.InstalledInfo = rec
			if st, ok := statuses[rec.Manifest.ID]; ok {
				row.RuntimeState = st.State
				row.LastError = st.LastError
			}
			byID[rec.Manifest.ID] = row
		}
	} else {
		if p.previewInstalled {
			if row, ok := byID[core.PluginIDFileTransfer]; ok {
				row.Installed = true
				row.Enabled = true
				row.InstalledVer = row.Manifest.Version
				row.RuntimeState = plugins.StatusRunning
				byID[core.PluginIDFileTransfer] = row
			}
		}
		if p.previewRDInstalled {
			if row, ok := byID[core.PluginIDRemoteDesktop]; ok {
				row.Installed = true
				row.Enabled = true
				row.InstalledVer = row.Manifest.Version
				row.RuntimeState = plugins.StatusRunning
				byID[core.PluginIDRemoteDesktop] = row
			}
		}
	}

	rows := make([]pluginCatalogRow, 0, len(byID))
	for _, r := range byID {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].ChannelDef != rows[j].ChannelDef {
			return rows[i].ChannelDef
		}
		if rows[i].Manifest.Builtin != rows[j].Manifest.Builtin {
			return rows[i].Manifest.Builtin
		}
		return rows[i].Manifest.ID < rows[j].Manifest.ID
	})

	p.rows = rows
	tableRows := make([][]string, 0, len(rows))
	for _, r := range rows {
		var badges []string
		if r.ChannelDef {
			badges = append(badges, "★ "+tr("频道默认", "Recommended"))
		}
		switch {
		case r.Manifest.Builtin || r.Manifest.Runtime == core.PluginRuntimeBuiltin:
			badges = append(badges, tr("内置", "Built-in"))
		case r.Sideloaded:
			badges = append(badges, tr("本地", "Local"))
		default:
			badges = append(badges, tr("服务端", "Server"))
		}

		statusText := tr("未安装", "Not Installed")
		if r.Installed {
			if r.UpdateAvail {
				statusText = "↑ " + tr("可更新", "Update available")
			} else if !r.Enabled {
				statusText = "○ " + tr("已停用", "Disabled")
			} else if r.RuntimeState == plugins.StatusCrashed {
				statusText = "▲ " + tr("运行异常", "Crashed")
			} else {
				statusText = "● " + tr("运行中", "Running")
			}
		}

		versionCell := core.FormatPluginVersion(r.Manifest.Version)
		if r.Installed && r.InstalledVer != "" {
			if r.UpdateAvail {
				versionCell = core.FormatPluginVersion(r.InstalledVer) + " → " + core.FormatPluginVersion(r.Manifest.Version)
			} else {
				versionCell = core.FormatPluginVersion(r.InstalledVer)
			}
		}

		tableRows = append(tableRows, []string{
			localizedPluginName(r.Manifest),
			versionCell,
			strings.Join(badges, " · "),
			statusText,
			localizedPluginDesc(r.Manifest),
		})
	}
	p.catalogModel.setRows(tableRows)
	if p.catalogTable != nil && !p.catalogTable.IsDisposed() && p.catalogTable.CurrentIndex() < 0 && len(rows) > 0 {
		_ = p.catalogTable.SetCurrentIndex(0)
	}
	p.updateCatalogButtons()
	p.updateTabSummary()
}

func (p *pluginsPanel) selectedRow() (pluginCatalogRow, bool) {
	if p == nil || p.catalogTable == nil || p.catalogTable.IsDisposed() {
		return pluginCatalogRow{}, false
	}
	idx := p.catalogTable.CurrentIndex()
	if idx < 0 || idx >= len(p.rows) {
		return pluginCatalogRow{}, false
	}
	return p.rows[idx], true
}

func (p *pluginsPanel) updateCatalogButtons() {
	if p == nil {
		return
	}
	row, ok := p.selectedRow()
	canInstall := ok && !p.busy && (!row.Installed || row.UpdateAvail)
	canToggle := ok && !p.busy && row.Installed
	canUninstall := ok && !p.busy && row.Installed && !row.Sideloaded

	setButtonEnabledIfChanged(p.installBtn, canInstall)
	setButtonEnabledIfChanged(p.toggleBtn, canToggle)
	setButtonEnabledIfChanged(p.uninstallBtn, canUninstall)
	setButtonEnabledIfChanged(p.refreshBtn, !p.busy)

	if ok && row.UpdateAvail {
		setButtonTextIfChanged(p.installBtn, trf("更新至 %s", "Update %s", core.FormatPluginVersion(row.Manifest.Version)))
	} else {
		setButtonTextIfChanged(p.installBtn, tr("下载并安装", "Install"))
	}

	if ok && row.Installed && !row.Enabled {
		setButtonTextIfChanged(p.toggleBtn, tr("启用", "Enable"))
	} else {
		setButtonTextIfChanged(p.toggleBtn, tr("停用", "Disable"))
	}

	if p.quickOpenTransferBtn != nil && !p.quickOpenTransferBtn.IsDisposed() {
		showOpenFT := ok && row.Manifest.ID == core.PluginIDFileTransfer && row.Installed && row.Enabled
		if widgetOwnVisible(p.quickOpenTransferBtn) != showOpenFT {
			p.quickOpenTransferBtn.SetVisible(showOpenFT)
		}
	}
	if p.quickOpenRemoteBtn != nil && !p.quickOpenRemoteBtn.IsDisposed() {
		showOpenRD := ok && row.Manifest.ID == core.PluginIDRemoteDesktop && row.Installed && row.Enabled
		if widgetOwnVisible(p.quickOpenRemoteBtn) != showOpenRD {
			p.quickOpenRemoteBtn.SetVisible(showOpenRD)
		}
	}

	if !ok {
		setLabelIfChanged(p.selectedInfoLabel, tr("选择一个插件查看详情或执行安装操作。", "Select a plugin to view details or install."))
		return
	}
	verDisplay := core.FormatPluginVersion(row.Manifest.Version)
	if row.Installed && row.InstalledVer != "" {
		if row.UpdateAvail {
			verDisplay = core.FormatPluginVersion(row.InstalledVer) + " → " + core.FormatPluginVersion(row.Manifest.Version)
		} else {
			verDisplay = core.FormatPluginVersion(row.InstalledVer)
		}
	}
	parts := []string{
		"ID: " + row.Manifest.ID,
		tr("版本: ", "Version: ") + verDisplay,
	}
	if row.Manifest.Author != "" {
		parts = append(parts, tr("作者: ", "Author: ")+row.Manifest.Author)
	}
	if repo := strings.TrimSpace(row.Manifest.Repository); repo != "" {
		slug := strings.TrimPrefix(strings.TrimPrefix(repo, "https://github.com/"), "https://")
		parts = append(parts, tr("仓库: ", "Repo: ")+slug)
	}
	if minVer := strings.TrimSpace(row.Manifest.MinClientVersion); minVer != "" {
		parts = append(parts, tr("最低客户端: ", "Min TLAN: ")+core.FormatPluginVersion(minVer))
	}
	if row.Manifest.Runtime == core.PluginRuntimeBuiltin {
		parts = append(parts, tr("内置引擎", "Built-in"))
	} else {
		sandbox := row.Manifest.Sandbox
		if sandbox == "" {
			sandbox = core.PluginSandboxRestricted
		}
		parts = append(parts, tr("外部进程 · ", "External · ")+sandbox)
	}
	if row.Manifest.MutualRequired {
		parts = append(parts, tr("需双方安装", "Mutual install required"))
	}
	if row.LastError != "" {
		parts = append(parts, tr("错误: ", "Error: ")+row.LastError)
	}
	setLabelIfChanged(p.selectedInfoLabel, strings.Join(parts, "  ·  "))
}

func (p *pluginsPanel) setBusy(busy bool) {
	if p == nil {
		return
	}
	p.busy = busy
	p.updateCatalogButtons()
	p.refreshFileTransferView()
	p.refreshRemoteDesktopView()
}

func (p *pluginsPanel) setDownloadProgress(visible bool, label string, ratio float64) {
	if p == nil {
		return
	}
	p.downloading = visible
	if p.downloadRow != nil && !p.downloadRow.IsDisposed() {
		if widgetOwnVisible(p.downloadRow) != visible {
			p.downloadRow.SetVisible(visible)
			if p.desktop != nil {
				p.desktop.requestCleanRelayout()
			}
		}
	}
	setLabelIfChanged(p.downloadLabel, label)
	if p.downloadBar != nil {
		p.downloadBar.SetProgress(ratio)
	}
}

func (p *pluginsPanel) refreshCatalog() {
	if p == nil || p.desktop == nil || p.busy {
		return
	}
	if p.desktop.pluginMgr != nil {
		_, _ = p.desktop.pluginMgr.ScanLocalPlugins()
	}
	if p.desktop.smokeMode || p.desktop.api == nil || p.desktop.api.Token == "" {
		p.rebuildCatalogRows()
		p.refreshFileTransferView()
		return
	}
	p.setBusy(true)
	apiCopy := *p.desktop.api
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		apiCopy.Context = ctx
		resp, err := apiCopy.GetPlugins()
		cancel()
		p.desktop.ui(func() {
			p.setBusy(false)
			if err != nil {
				p.rebuildCatalogRows()
				p.desktop.setStatus(tr("无法刷新服务端插件目录，已显示本地可用插件。", "Could not fetch server plugin catalog; showing local plugins."))
				return
			}
			p.catalog = resp.Catalog
			p.desktop.applyChannelPluginPolicy(resp.ChannelConfig)
			p.rebuildCatalogRows()
			p.refreshFileTransferView()
		})
	}()
}

func (p *pluginsPanel) installManifest(manifest core.PluginManifest, onDone func(bool)) {
	if p == nil || p.desktop == nil || p.busy {
		return
	}
	if p.desktop.pluginMgr == nil {
		if err := p.desktop.initializePluginsAt(""); err != nil {
			p.desktop.showError(tr("初始化插件管理器", "Initialize plugin manager"), err)
			if onDone != nil {
				onDone(false)
			}
			return
		}
	}
	wasInstalled := p.desktop.pluginMgr.IsInstalled(manifest.ID)
	p.setBusy(true)
	isExternal := manifest.Runtime == core.PluginRuntimeExternal
	if isExternal {
		p.setDownloadProgress(true, trf("正在下载 %s…", "Downloading %s…", localizedPluginName(manifest)), 0.05)
	}
	var apiCopy *clientapi.Client
	if p.desktop.api != nil {
		cp := *p.desktop.api
		apiCopy = &cp
	}
	mgr := p.desktop.pluginMgr
	parentCtx := p.desktop.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	go func() {
		var lastTick time.Time
		_, err := mgr.Install(parentCtx, manifest, apiCopy, func(written, total int64) {
			if !isExternal {
				return
			}
			now := time.Now()
			if now.Sub(lastTick) < 60*time.Millisecond && (total <= 0 || written < total) {
				return
			}
			lastTick = now
			ratio := 0.1
			label := trf("正在下载 %s (%s)…", "Downloading %s (%s)…", localizedPluginName(manifest), formatTraffic(uint64(written)))
			if total > 0 {
				ratio = float64(written) / float64(total)
				label = trf("正在下载 %s %.0f%% (%s / %s)…", "Downloading %s %.0f%% (%s / %s)…", localizedPluginName(manifest), ratio*100, formatTraffic(uint64(written)), formatTraffic(uint64(total)))
			}
			p.desktop.ui(func() {
				p.setDownloadProgress(true, label, ratio)
			})
		})
		p.desktop.ui(func() {
			p.setDownloadProgress(false, "", 0)
			p.setBusy(false)
			if err != nil {
				p.desktop.showError(tr("安装插件", "Install plugin"), err)
				if onDone != nil {
					onDone(false)
				}
				return
			}
			p.desktop.syncInstalledPluginsToServer()
			p.desktop.syncPluginPeerContext()
			p.rebuildCatalogRows()
			p.refreshFileTransferView()
			p.refreshRemoteDesktopView()
			if wasInstalled {
				p.desktop.setStatus(trf("已更新插件: %s %s", "Updated plugin: %s %s", localizedPluginName(manifest), core.FormatPluginVersion(manifest.Version)))
			} else {
				p.desktop.setStatus(trf("已安装插件: %s %s", "Installed plugin: %s %s", localizedPluginName(manifest), core.FormatPluginVersion(manifest.Version)))
			}
			if onDone != nil {
				onDone(true)
			}
		})
	}()
}

func (p *pluginsPanel) installSelected() {
	row, ok := p.selectedRow()
	if !ok || (row.Installed && !row.UpdateAvail) {
		return
	}
	p.installManifest(row.Manifest, nil)
}

func (p *pluginsPanel) toggleSelected() {
	row, ok := p.selectedRow()
	if !ok || !row.Installed || p.desktop == nil || p.desktop.pluginMgr == nil || p.busy {
		return
	}
	p.setPluginEnabled(row.Manifest.ID, !row.Enabled)
}

func (p *pluginsPanel) setPluginEnabled(pluginID string, enabled bool) {
	if p == nil || p.desktop == nil || p.desktop.pluginMgr == nil || p.busy {
		return
	}
	p.setBusy(true)
	mgr := p.desktop.pluginMgr
	parentCtx := p.desktop.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	go func() {
		err := mgr.SetEnabled(parentCtx, pluginID, enabled)
		p.desktop.ui(func() {
			p.setBusy(false)
			if err != nil {
				p.desktop.showError(tr("切换插件状态", "Toggle plugin"), err)
				return
			}
			p.desktop.syncInstalledPluginsToServer()
			p.desktop.syncPluginPeerContext()
			p.rebuildCatalogRows()
			p.refreshFileTransferView()
			p.refreshRemoteDesktopView()
		})
	}()
}

func (p *pluginsPanel) uninstallSelected() {
	row, ok := p.selectedRow()
	if !ok || !row.Installed || row.Sideloaded || p.desktop == nil || p.desktop.pluginMgr == nil || p.busy {
		return
	}
	msg := trf("确定要卸载插件“%s”吗？卸载后将立即停止该插件服务，您随时可重新安装。", "Uninstall plugin %q? Its service will stop immediately; you can reinstall it anytime.", localizedPluginName(row.Manifest))
	if walk.MsgBox(p.desktop.window, tr("卸载插件", "Uninstall Plugin"), msg, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
		return
	}
	p.setBusy(true)
	mgr := p.desktop.pluginMgr
	parentCtx := p.desktop.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	go func() {
		err := mgr.Uninstall(parentCtx, row.Manifest.ID)
		p.desktop.ui(func() {
			p.setBusy(false)
			if err != nil {
				p.desktop.showError(tr("卸载插件", "Uninstall plugin"), err)
				return
			}
			p.desktop.syncInstalledPluginsToServer()
			p.desktop.syncPluginPeerContext()
			p.rebuildCatalogRows()
			p.refreshFileTransferView()
			p.refreshRemoteDesktopView()
			p.desktop.setStatus(trf("已卸载插件: %s", "Uninstalled plugin: %s", localizedPluginName(row.Manifest)))
		})
	}()
}

func (p *pluginsPanel) openPluginsFolder() {
	if p == nil || p.desktop == nil {
		return
	}
	var dir string
	if p.desktop.pluginMgr != nil {
		dir = p.desktop.pluginMgr.RootDir()
	} else {
		var err error
		dir, err = plugins.DefaultRootDir()
		if err != nil {
			p.desktop.showError(tr("打开插件目录", "Open plugin folder"), err)
			return
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		p.desktop.showError(tr("创建插件目录", "Create plugin folder"), err)
		return
	}
	if err := openFolderInExplorer(dir); err != nil {
		p.desktop.showError(tr("打开插件目录", "Open plugin folder"), err)
	}
}

func openFolderInExplorer(dir string) error {
	clean := filepath.Clean(strings.TrimSpace(dir))
	if clean == "" {
		return errors.New("empty folder path")
	}
	return exec.Command("explorer.exe", clean).Start()
}

func (p *pluginsPanel) isFileTransferInstalled() bool {
	if p == nil {
		return false
	}
	if p.desktop != nil && p.desktop.pluginMgr != nil {
		return p.desktop.pluginMgr.IsInstalled(core.PluginIDFileTransfer)
	}
	return p.previewInstalled
}

func (p *pluginsPanel) isFileTransferEnabled() bool {
	if p == nil {
		return false
	}
	if p.desktop != nil && p.desktop.pluginMgr != nil {
		return p.desktop.pluginMgr.IsEnabled(core.PluginIDFileTransfer)
	}
	return p.previewInstalled
}

func (p *pluginsPanel) activeListenAddr() string {
	if p == nil {
		return ""
	}
	if p.desktop != nil && p.desktop.ftEngine != nil {
		return p.desktop.ftEngine.ListenAddr()
	}
	return p.previewListenAddr
}

func (p *pluginsPanel) isChannelDefault(id string) bool {
	if p == nil || p.desktop == nil {
		return false
	}
	return slices.Contains(p.desktop.channelPlugins.DefaultPlugins, id)
}

func (p *pluginsPanel) previewPopulatePlugins(catalog []core.PluginManifest, channelCfg core.ChannelPluginConfig, ftInstalled bool) {
	if p == nil {
		return
	}
	p.catalog = catalog
	p.previewInstalled = ftInstalled
	p.previewRDInstalled = ftInstalled
	if p.desktop != nil {
		p.desktop.applyChannelPluginPolicy(channelCfg)
	}
	p.rebuildCatalogRows()
	p.refreshFileTransferView()
	p.refreshRemoteDesktopView()
}
