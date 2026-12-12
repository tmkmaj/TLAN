//go:build windows

package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
)

type adminPluginPickerModel struct {
	walk.TableModelBase
	items    []core.PluginManifest
	checked  map[string]bool
	onChange func()
}

func (m *adminPluginPickerModel) RowCount() int { return len(m.items) }

func (m *adminPluginPickerModel) Value(row, col int) interface{} {
	if row < 0 || row >= len(m.items) {
		return ""
	}
	item := m.items[row]
	switch col {
	case 0:
		return localizedPluginName(item)
	case 1:
		return item.ID
	case 2:
		return "v" + strings.TrimPrefix(strings.TrimSpace(item.Version), "v")
	case 3:
		if item.Builtin || item.Runtime == core.PluginRuntimeBuiltin {
			return tr("内置", "Built-in")
		}
		return tr("自定义", "Custom")
	case 4:
		return localizedPluginDesc(item)
	default:
		return ""
	}
}

func (m *adminPluginPickerModel) Checked(row int) bool {
	if row < 0 || row >= len(m.items) {
		return false
	}
	return m.checked[m.items[row].ID]
}

func (m *adminPluginPickerModel) SetChecked(row int, checked bool) error {
	if row < 0 || row >= len(m.items) {
		return nil
	}
	id := m.items[row].ID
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

func (m *adminPluginPickerModel) selectedIDs() []string {
	ids := make([]string, 0, len(m.checked))
	for id, ok := range m.checked {
		if ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	return ids
}

func (m *adminPluginPickerModel) setItems(items []core.PluginManifest) {
	m.items = append([]core.PluginManifest(nil), items...)
	// Keep checked state only for plugins still in catalog.
	valid := make(map[string]bool, len(m.items))
	for _, it := range m.items {
		valid[it.ID] = true
	}
	for id := range m.checked {
		if !valid[id] {
			delete(m.checked, id)
		}
	}
	m.PublishRowsReset()
	if m.onChange != nil {
		m.onChange()
	}
}

func (p *adminPanel) editChannelPlugins() {
	if p == nil || p.desktop == nil || p.desktop.adminAPI == nil || p.busy {
		return
	}
	api := p.desktop.adminAPI
	resp, err := api.GetPlugins()
	if err != nil {
		p.showError(tr("读取频道插件配置", "Load channel plugins"), err)
		return
	}
	checked := make(map[string]bool, len(resp.ChannelConfig.DefaultPlugins))
	for _, id := range resp.ChannelConfig.DefaultPlugins {
		checked[id] = true
	}
	model := &adminPluginPickerModel{
		items:   append([]core.PluginManifest(nil), resp.Catalog...),
		checked: checked,
	}

	var dlg *walk.Dialog
	var table *walk.TableView
	var hideMenuCheck *walk.CheckBox
	var uploadBtn, deleteBtn, saveBtn, cancelBtn *walk.PushButton
	var hintLabel *walk.Label

	syncHideCheckAndButtons := func() {
		hasDefaults := len(model.checked) > 0
		if hideMenuCheck != nil && !hideMenuCheck.IsDisposed() {
			if hasDefaults && hideMenuCheck.Checked() {
				hideMenuCheck.SetChecked(false)
			}
			hideMenuCheck.SetEnabled(!hasDefaults)
		}
		if hintLabel != nil && !hintLabel.IsDisposed() {
			if hasDefaults {
				setLabelIfChanged(hintLabel, trf("已勾选 %d 个频道默认插件（客户端将展示推荐徽章供用户自愿安装，插件菜单保持显示）。", "%d default plugin(s) selected (recommended for voluntary install; plugin menu remains visible).", len(model.checked)))
			} else {
				setLabelIfChanged(hintLabel, tr("当前无频道默认插件。您可以勾选下方选项在客户端隐藏插件菜单，保持 v1.4.1 简洁界面。", "No default plugins selected. You may hide the client plugin menu below to match v1.4.1."))
			}
		}
		canDelete := false
		if table != nil && !table.IsDisposed() {
			idx := table.CurrentIndex()
			if idx >= 0 && idx < len(model.items) && !model.items[idx].Builtin {
				canDelete = true
			}
		}
		setButtonEnabledIfChanged(deleteBtn, canDelete)
	}
	model.onChange = syncHideCheckAndButtons

	reloadCatalog := func() {
		fresh, loadErr := api.GetPlugins()
		if loadErr != nil {
			walk.MsgBox(dlg, tr("刷新插件目录失败", "Refresh Failed"), loadErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
			return
		}
		model.setItems(fresh.Catalog)
		syncHideCheckAndButtons()
	}

	onUploadCustom := func() {
		if p.showUploadCustomPluginDialog(dlg, api) {
			reloadCatalog()
		}
	}

	onDeleteCustom := func() {
		if table == nil {
			return
		}
		idx := table.CurrentIndex()
		if idx < 0 || idx >= len(model.items) {
			return
		}
		item := model.items[idx]
		if item.Builtin {
			return
		}
		confirm := trf("确定删除自定义插件“%s”（%s）吗？", "Delete custom plugin %q (%s)?", localizedPluginName(item), item.ID)
		if walk.MsgBox(dlg, tr("删除自定义插件", "Delete Custom Plugin"), confirm, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
			return
		}
		if delErr := api.DeletePlugin(item.ID); delErr != nil {
			walk.MsgBox(dlg, tr("删除失败", "Delete Failed"), delErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
			return
		}
		reloadCatalog()
	}

	initialHide := resp.ChannelConfig.HidePluginMenu && len(resp.ChannelConfig.DefaultPlugins) == 0

	err = (Dialog{
		AssignTo:      &dlg,
		Title:         tr("频道插件管理", "Channel Plugins"),
		Icon:          p.desktop.appIcon,
		Size:          Size{Width: 680, Height: 520},
		MinSize:       Size{Width: 600, Height: 450},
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
					Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
						heading(tr("勾选频道默认插件", "Channel Default Plugins")),
						HSpacer{},
						compactButton(&uploadBtn, tr("上传自定义插件", "Upload Plugin"), btnSecondary, 126, onUploadCustom),
						compactButton(&deleteBtn, tr("删除自定义插件", "Delete Plugin"), btnDanger, 126, onDeleteCustom),
					}},
					Label{AssignTo: &hintLabel, Text: "", TextColor: uiMuted, Font: uiFont(9, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
					TableView{
						AssignTo:                    &table,
						Model:                       model,
						CheckBoxes:                  true,
						Background:                  SolidColorBrush{Color: uiWhite},
						Font:                        uiFont(9, false),
						StretchFactor:               1,
						MinSize:                     Size{Height: 220},
						CustomRowHeight:             34,
						CustomHeaderHeight:          28,
						LastColumnStretched:         true,
						SelectionHiddenWithoutFocus: true,
						AlternatingRowBG:            true,
						OnCurrentIndexChanged:       syncHideCheckAndButtons,
						OnItemActivated: func() {
							if table != nil {
								idx := table.CurrentIndex()
								if idx >= 0 && idx < len(model.items) {
									_ = model.SetChecked(idx, !model.Checked(idx))
								}
							}
						},
						Columns: []TableViewColumn{
							{Title: tr("名称", "Name"), Width: 146},
							{Title: "ID", Width: 118},
							{Title: tr("版本", "Version"), Width: 92},
							{Title: tr("来源", "Source"), Width: 82},
							{Title: tr("说明", "Description"), Width: 200},
						},
						StyleCell: func(s *walk.CellStyle) {
							if s.Row() < 0 {
								titles := []string{tr("名称", "Name"), "ID", tr("版本", "Version"), tr("来源", "Source"), tr("说明", "Description")}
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
							if s.Col() == 4 {
								s.TextColor = uiMuted
							}
						},
					},
					themedCheckBox(&hideMenuCheck, tr("频道无默认插件时隐藏客户端插件菜单", "Hide client plugin menu when channel has no default plugins"), initialHide),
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
					actionButton(&cancelBtn, tr("取消", "Cancel"), false, 88, func() { dlg.Cancel() }),
					actionButton(&saveBtn, tr("保存配置", "Save"), true, 98, func() {
						defaults := model.selectedIDs()
						hide := false
						if len(defaults) == 0 && hideMenuCheck != nil {
							hide = hideMenuCheck.Checked()
						}
						cfg := core.ChannelPluginConfig{
							DefaultPlugins: defaults,
							HidePluginMenu: hide,
						}
						dlg.Accept()
						p.run(tr("保存频道插件配置", "Save channel plugins"), func(c *clientapi.AdminClient) error {
							saved, saveErr := c.SetChannelPluginConfig(cfg)
							if saveErr != nil {
								return saveErr
							}
							p.desktop.ui(func() {
								p.desktop.applyChannelPluginPolicy(saved)
								p.desktop.refreshPluginCatalog()
							})
							return nil
						})
					}),
				},
			},
		},
	}).Create(p.desktop.window)
	if err != nil {
		p.showError(tr("打开频道插件管理", "Open channel plugins"), err)
		return
	}
	defer dlg.Dispose()
	styleFramelessTable(table)
	syncHideCheckAndButtons()
	centerDialogOnStart(dlg, p.desktop.window, 680, 520)
	runThemedDialog(dlg)
}

func (p *adminPanel) showUploadCustomPluginDialog(owner walk.Form, api *clientapi.AdminClient) bool {
	var dlg *walk.Dialog
	var manifestPathEdit, binaryPathEdit *walk.LineEdit
	var previewLabel *walk.Label
	var uploadBtn, cancelBtn *walk.PushButton
	var parsedManifest *core.PluginManifest
	uploaded := false

	pickManifest := func() {
		fd := new(walk.FileDialog)
		fd.Title = tr("选择插件 manifest.json", "Select Plugin manifest.json")
		fd.Filter = "JSON (*.json)|*.json|All Files (*.*)|*.*"
		ok, err := fd.ShowOpen(dlg)
		if err != nil || !ok || fd.FilePath == "" {
			return
		}
		raw, rErr := os.ReadFile(fd.FilePath)
		if rErr != nil {
			walk.MsgBox(dlg, tr("读取清单失败", "Read Manifest Failed"), rErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
			return
		}
		var m core.PluginManifest
		if jErr := json.Unmarshal(raw, &m); jErr != nil {
			walk.MsgBox(dlg, tr("解析清单失败", "Invalid Manifest JSON"), jErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
			return
		}
		if m.Runtime == "" {
			m.Runtime = core.PluginRuntimeExternal
		}
		if vErr := m.Validate(); vErr != nil {
			walk.MsgBox(dlg, tr("清单校验失败", "Manifest Validation Failed"), vErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconWarning)
			return
		}
		if m.Runtime != core.PluginRuntimeExternal {
			walk.MsgBox(dlg, tr("不支持的运行模式", "Unsupported Runtime"), tr("仅支持上传 runtime 为 external 的自定义插件。", "Only external plugins can be uploaded."), walk.MsgBoxOK|walk.MsgBoxIconWarning)
			return
		}
		parsedManifest = &m
		_ = manifestPathEdit.SetText(fd.FilePath)
		preview := trf("已解析: %s (%s) %s · 入口 %s", "Parsed: %s (%s) %s · Entry %s", localizedPluginName(m), m.ID, core.FormatPluginVersion(m.Version), m.Entrypoint)
		if repo := strings.TrimSpace(m.Repository); repo != "" {
			preview += " · " + strings.TrimPrefix(strings.TrimPrefix(repo, "https://github.com/"), "https://")
		}
		setLabelIfChanged(previewLabel, preview)
	}

	pickBinary := func() {
		fd := new(walk.FileDialog)
		fd.Title = tr("选择插件可执行文件", "Select Plugin Binary")
		fd.Filter = tr("可执行文件 (*.exe)|*.exe|所有文件 (*.*)|*.*", "Executables (*.exe)|*.exe|All Files (*.*)|*.*")
		ok, err := fd.ShowOpen(dlg)
		if err != nil || !ok || fd.FilePath == "" {
			return
		}
		_ = binaryPathEdit.SetText(fd.FilePath)
	}

	err := (Dialog{
		AssignTo:      &dlg,
		Title:         tr("上传自定义插件", "Upload Custom Plugin"),
		Icon:          p.desktop.appIcon,
		Size:          Size{Width: 540, Height: 300},
		MinSize:       Size{Width: 480, Height: 270},
		Font:          uiFont(10, false),
		Background:    SolidColorBrush{Color: uiWhite},
		Layout:        VBox{Margins: Margins{Left: 24, Top: 20, Right: 24, Bottom: 18}, Spacing: 12},
		CancelButton:  &cancelBtn,
		DefaultButton: &uploadBtn,
		Children: []Widget{
			heading(tr("上传自定义插件到服务器", "Upload Custom Plugin to Server")),
			Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				formLabel(tr("清单文件", "Manifest"), 82),
				LineEdit{AssignTo: &manifestPathEdit, ReadOnly: true, CueBanner: "manifest.json", Font: uiFont(9, false), TextColor: uiInk, Background: SolidColorBrush{Color: uiWhite}, StretchFactor: 1},
				compactButton(nil, tr("浏览…", "Browse…"), btnSecondary, 82, pickManifest),
			}},
			Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				formLabel(tr("程序文件", "Binary"), 82),
				LineEdit{AssignTo: &binaryPathEdit, ReadOnly: true, CueBanner: tr("选择插件 .exe 二进制文件", "Select plugin .exe binary"), Font: uiFont(9, false), TextColor: uiInk, Background: SolidColorBrush{Color: uiWhite}, StretchFactor: 1},
				compactButton(nil, tr("浏览…", "Browse…"), btnSecondary, 82, pickBinary),
			}},
			Label{AssignTo: &previewLabel, Text: tr("服务端会自动计算 SHA-256 并向频道内用户提供按需下载；同 ID 上传新版本可直接推送更新。", "Server computes SHA-256 automatically and hosts the plugin for voluntary download; uploading a newer version for the same ID pushes an update."), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
			VSpacer{StretchFactor: 1},
			Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
				HSpacer{},
				actionButton(&cancelBtn, tr("取消", "Cancel"), false, 84, func() { dlg.Cancel() }),
				actionButton(&uploadBtn, tr("上传插件", "Upload"), true, 102, func() {
					if parsedManifest == nil {
						walk.MsgBox(dlg, tr("请选择 manifest.json", "Manifest Required"), tr("请先选择有效的插件 manifest.json 文件。", "Select a valid manifest.json file first."), walk.MsgBoxOK|walk.MsgBoxIconWarning)
						return
					}
					binPath := strings.TrimSpace(binaryPathEdit.Text())
					if binPath == "" {
						walk.MsgBox(dlg, tr("请选择插件二进制文件", "Binary Required"), tr("请选择要上传的插件程序文件。", "Select the plugin binary file to upload."), walk.MsgBoxOK|walk.MsgBoxIconWarning)
						return
					}
					f, openErr := os.Open(binPath)
					if openErr != nil {
						walk.MsgBox(dlg, tr("打开文件失败", "Open File Failed"), openErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
						return
					}
					defer f.Close()
					ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
					defer cancel()
					if _, upErr := api.RegisterPluginMultipart(ctx, *parsedManifest, filepath.Base(binPath), f); upErr != nil {
						walk.MsgBox(dlg, tr("上传插件失败", "Upload Failed"), upErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
						return
					}
					uploaded = true
					dlg.Accept()
				}),
			}},
		},
	}).Create(owner)
	if err != nil {
		p.showError(tr("打开上传插件窗口", "Open upload plugin dialog"), err)
		return false
	}
	defer dlg.Dispose()
	centerDialogOnStart(dlg, owner, 540, 300)
	runThemedDialog(dlg)
	return uploaded
}

var releaseVersionRe = regexp.MustCompile(`(\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)[0-9A-Za-z.-]*)?)`)

func guessReleaseVersionFromFilename(name string) string {
	if m := releaseVersionRe.FindStringSubmatch(filepath.Base(name)); len(m) > 1 {
		return m[1]
	}
	return core.CurrentVersion
}

func (p *adminPanel) editClientRelease() {
	if p == nil || p.desktop == nil || p.desktop.adminAPI == nil || p.busy {
		return
	}
	api := p.desktop.adminAPI
	curResp, err := api.GetClientRelease(core.ReleasePlatformWindowsAMD64)
	if err != nil {
		p.showError(tr("读取客户端发布信息", "Load client release"), err)
		return
	}

	var dlg *walk.Dialog
	var currentSummary, currentMeta *walk.Label
	var versionEdit, filePathEdit *walk.LineEdit
	var kindCombo *walk.ComboBox
	var notesZHEdit, notesENEdit *walk.TextEdit
	var deleteBtn, uploadBtn, cancelBtn *walk.PushButton

	refreshCurrentCard := func(resp core.ClientReleaseResponse) {
		if resp.Available && resp.Release != nil {
			r := resp.Release
			kindText := tr("安装包", "Installer")
			if r.Kind == core.ReleaseKindExe {
				kindText = tr("绿色版", "Portable EXE")
			}
			shaShort := r.SHA256
			if len(shaShort) > 16 {
				shaShort = shaShort[:16] + "…"
			}
			pub := "—"
			if !r.PublishedAt.IsZero() {
				pub = r.PublishedAt.Local().Format("2006-01-02 15:04")
			}
			setLabelIfChanged(currentSummary, trf("当前托管: %s · %s (%s)", "Hosted: %s · %s (%s)", formatVersionTag(r.Version), kindText, r.Filename))
			setLabelIfChanged(currentMeta, trf("大小 %s · SHA-256 %s · 发布于 %s", "Size %s · SHA-256 %s · Published %s", formatTraffic(uint64(maxInt64(0, r.Size))), shaShort, pub))
			setButtonEnabledIfChanged(deleteBtn, true)
		} else {
			setLabelIfChanged(currentSummary, tr("当前服务器未托管 Windows 客户端更新包", "No Windows client release is currently hosted"))
			setLabelIfChanged(currentMeta, tr("上传安装包 (TLAN-Setup-*.exe) 或绿色版 (TLAN.exe) 后，客户端即可一键检查并更新。", "Upload an Installer (TLAN-Setup-*.exe) or Portable EXE (TLAN.exe) to enable client self-updates."))
			setButtonEnabledIfChanged(deleteBtn, false)
		}
	}

	pickPackage := func(kind string) {
		fd := new(walk.FileDialog)
		if kind == core.ReleaseKindInstaller {
			fd.Title = tr("选择 Windows 安装包 (TLAN-Setup-*.exe)", "Select Windows Installer (TLAN-Setup-*.exe)")
			if kindCombo != nil {
				_ = kindCombo.SetCurrentIndex(0)
			}
		} else {
			fd.Title = tr("选择 Windows 绿色版 (TLAN.exe)", "Select Windows Portable (TLAN.exe)")
			if kindCombo != nil {
				_ = kindCombo.SetCurrentIndex(1)
			}
		}
		fd.Filter = tr("Windows 程序 (*.exe)|*.exe|所有文件 (*.*)|*.*", "Windows Executables (*.exe)|*.exe|All Files (*.*)|*.*")
		ok, openErr := fd.ShowOpen(dlg)
		if openErr != nil || !ok || fd.FilePath == "" {
			return
		}
		_ = filePathEdit.SetText(fd.FilePath)
		if strings.TrimSpace(versionEdit.Text()) == "" {
			_ = versionEdit.SetText(guessReleaseVersionFromFilename(fd.FilePath))
		}
	}

	onDelete := func() {
		if walk.MsgBox(dlg, tr("移除客户端发布", "Delete Client Release"), tr("确定从服务器移除当前托管的 Windows 客户端更新包吗？", "Remove the hosted Windows client release from the server?"), walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
			return
		}
		if delErr := api.DeleteClientRelease(core.ReleasePlatformWindowsAMD64); delErr != nil {
			walk.MsgBox(dlg, tr("移除失败", "Delete Failed"), delErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
			return
		}
		curResp = core.ClientReleaseResponse{Available: false, ServerVersion: curResp.ServerVersion}
		refreshCurrentCard(curResp)
		p.refreshData()
	}

	onUpload := func() {
		ver := strings.TrimSpace(versionEdit.Text())
		if ver == "" {
			walk.MsgBox(dlg, tr("版本号不能为空", "Version Required"), tr("请输入发布版本号，例如 1.5.0-beta-2。", "Enter a release version, e.g. 1.5.0-beta-2."), walk.MsgBoxOK|walk.MsgBoxIconWarning)
			return
		}
		if _, _, vErr := core.ParseMajorMinor(ver); vErr != nil {
			walk.MsgBox(dlg, tr("版本号格式无效", "Invalid Version"), vErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconWarning)
			return
		}
		pkgPath := strings.TrimSpace(filePathEdit.Text())
		if pkgPath == "" {
			walk.MsgBox(dlg, tr("请选择更新包文件", "File Required"), tr("请先选择要上传的 .exe 安装包或绿色版程序。", "Select an installer or portable .exe file first."), walk.MsgBoxOK|walk.MsgBoxIconWarning)
			return
		}
		kind := core.ReleaseKindInstaller
		if kindCombo != nil && kindCombo.CurrentIndex() == 1 {
			kind = core.ReleaseKindExe
		}
		f, openErr := os.Open(pkgPath)
		if openErr != nil {
			walk.MsgBox(dlg, tr("打开文件失败", "Open File Failed"), openErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
			return
		}
		defer f.Close()

		setButtonEnabledIfChanged(uploadBtn, false)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		saved, upErr := api.UploadClientRelease(ctx, clientapi.UploadClientReleaseRequest{
			Version:  ver,
			Platform: core.ReleasePlatformWindowsAMD64,
			Kind:     kind,
			Filename: filepath.Base(pkgPath),
			NotesZH:  strings.TrimSpace(notesZHEdit.Text()),
			NotesEN:  strings.TrimSpace(notesENEdit.Text()),
			Body:     f,
		})
		cancel()
		setButtonEnabledIfChanged(uploadBtn, true)
		if upErr != nil {
			walk.MsgBox(dlg, tr("上传更新包失败", "Upload Release Failed"), upErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
			return
		}
		curResp.Available = true
		curResp.Release = &saved
		refreshCurrentCard(curResp)
		p.refreshData()
		walk.MsgBox(dlg, tr("发布成功", "Release Published"), trf("已发布 Windows 客户端 %s (%s)。", "Published Windows client %s (%s).", formatVersionTag(saved.Version), saved.Filename), walk.MsgBoxOK|walk.MsgBoxIconInformation)
	}

	defaultVer := core.CurrentVersion
	defaultNotesZH := ""
	defaultNotesEN := ""
	if curResp.Release != nil {
		defaultVer = curResp.Release.Version
		defaultNotesZH = curResp.Release.NotesZH
		defaultNotesEN = curResp.Release.NotesEN
	}

	err = (Dialog{
		AssignTo:      &dlg,
		Title:         tr("客户端更新发布管理", "Client Release Management"),
		Icon:          p.desktop.appIcon,
		Size:          Size{Width: 640, Height: 560},
		MinSize:       Size{Width: 560, Height: 500},
		Font:          uiFont(10, false),
		Background:    SolidColorBrush{Color: uiWhite},
		Layout:        VBox{MarginsZero: true, SpacingZero: true},
		CancelButton:  &cancelBtn,
		DefaultButton: &uploadBtn,
		Children: []Widget{
			Composite{
				StretchFactor: 1,
				Background:    SolidColorBrush{Color: uiWhite},
				Layout:        VBox{Margins: Margins{Left: 24, Top: 20, Right: 24, Bottom: 16}, Spacing: 10},
				Children: []Widget{
					heading(tr("托管 Windows 客户端更新包", "Hosted Windows Client Release")),
					roundView{
						Composite: Composite{
							Background: SolidColorBrush{Color: uiTableAlt},
							Layout:     VBox{Margins: Margins{Left: 14, Top: 10, Right: 14, Bottom: 10}, Spacing: 4},
							Children: []Widget{
								Composite{Background: SolidColorBrush{Color: uiTableAlt}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
									Label{AssignTo: &currentSummary, Text: "", TextColor: uiInk, Font: uiFont(10, true), NoPrefix: true, EllipsisMode: EllipsisEnd, StretchFactor: 1},
									headerCompactButton(&deleteBtn, tr("移除发布", "Delete Release"), btnDanger, 96, onDelete),
								}},
								Label{AssignTo: &currentMeta, Text: "", TextColor: uiMuted, Font: uiMonoFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd},
							},
						},
						fill:   uiTableAlt,
						radius: 10,
						border: borderColor(uiBorder),
					},
					Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
						formLabel(tr("版本号", "Version"), 76),
						LineEdit{AssignTo: &versionEdit, Text: defaultVer, MaxLength: 32, CueBanner: core.CurrentVersion, Font: uiMonoFont(9, false), TextColor: uiInk, Background: SolidColorBrush{Color: uiWhite}, MinSize: Size{Width: 132}, MaxSize: Size{Width: 160}},
						formLabel(tr("包类型", "Type"), 58),
						comboBoxView{ComboBox: ComboBox{
							AssignTo:     &kindCombo,
							Model:        []string{tr("安装包 (TLAN-Setup-*.exe)", "Installer (TLAN-Setup-*.exe)"), tr("绿色版 (TLAN.exe)", "Portable (TLAN.exe)")},
							CurrentIndex: 0,
							Font:         uiFont(9, false),
							MinSize:      Size{Width: 230, Height: 30},
							MaxSize:      Size{Height: 30},
						}},
						HSpacer{},
					}},
					Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 8}, Children: []Widget{
						formLabel(tr("程序文件", "File"), 76),
						LineEdit{AssignTo: &filePathEdit, ReadOnly: true, CueBanner: tr("选择安装包或绿色版 .exe 文件", "Select installer or portable .exe"), Font: uiFont(9, false), TextColor: uiInk, Background: SolidColorBrush{Color: uiWhite}, StretchFactor: 1},
						compactButton(nil, tr("上传安装包", "Pick Installer"), btnSecondary, 102, func() { pickPackage(core.ReleaseKindInstaller) }),
						compactButton(nil, tr("上传绿色版", "Pick Portable"), btnSecondary, 102, func() { pickPackage(core.ReleaseKindExe) }),
					}},
					Label{Text: tr("中文更新说明", "Release Notes (ZH)"), TextColor: uiMuted, Font: uiFont(9, true), NoPrefix: true},
					TextEdit{AssignTo: &notesZHEdit, Text: normalizeWinNewlines(defaultNotesZH), VScroll: true, MinSize: Size{Height: 74}, StretchFactor: 1, Font: uiFont(9, false), TextColor: uiInk, Background: SolidColorBrush{Color: uiWhite}},
					Label{Text: tr("English Release Notes", "Release Notes (EN)"), TextColor: uiMuted, Font: uiFont(9, true), NoPrefix: true},
					TextEdit{AssignTo: &notesENEdit, Text: normalizeWinNewlines(defaultNotesEN), VScroll: true, MinSize: Size{Height: 74}, StretchFactor: 1, Font: uiFont(9, false), TextColor: uiInk, Background: SolidColorBrush{Color: uiWhite}},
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
					actionButton(&cancelBtn, tr("关闭", "Close"), false, 88, func() { dlg.Cancel() }),
					actionButton(&uploadBtn, tr("上传并发布", "Upload & Publish"), true, 132, onUpload),
				},
			},
		},
	}).Create(p.desktop.window)
	if err != nil {
		p.showError(tr("打开客户端更新发布窗口", "Open client release dialog"), err)
		return
	}
	defer dlg.Dispose()
	refreshCurrentCard(curResp)
	centerDialogOnStart(dlg, p.desktop.window, 640, 560)
	runThemedDialog(dlg)
}

func (p *adminPanel) syncChannelPluginButtons() {
	if p == nil {
		return
	}
	setButtonEnabledIfChanged(p.channelPluginsBtn, !p.busy)
	setButtonEnabledIfChanged(p.clientReleaseBtn, !p.busy)
}
