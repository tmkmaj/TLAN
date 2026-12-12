//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/lxn/win"
	"github.com/private-radminlan/lanmesh/core"
	"golang.org/x/sys/windows/registry"
)

type setupUI struct {
	mw          *walk.MainWindow
	heroWidget  *walk.CustomWidget
	stepBadge   *walk.Label
	headingLbl  *walk.Label
	subtitleLbl *walk.Label
	existingBox *walk.Composite
	existingLbl *walk.Label

	configView   *walk.Composite
	progressView *walk.Composite
	doneView     *walk.Composite

	dirCardTitle *walk.Label
	dirSizeLbl   *walk.Label
	dirEdit      *walk.LineEdit
	optCardTitle *walk.Label
	startMenuCB  *walk.CheckBox
	desktopCB    *walk.CheckBox
	startupCB    *walk.CheckBox
	launchCB     *walk.CheckBox

	progTitleLbl  *walk.Label
	progPctLbl    *walk.Label
	progBar       *walk.CustomWidget
	progDetailLbl *walk.Label
	stepLabels    [4]*walk.Label

	doneBadge     *walk.CustomWidget
	doneTitleLbl  *walk.Label
	donePathLbl   *walk.Label
	doneTipLbl    *walk.Label
	footerHintLbl *walk.Label

	langBtn    *modernButton
	browseBtn  *modernButton
	cancelBtn  *modernButton
	primaryBtn *modernButton

	hasExisting          bool
	existing             existingInstall
	initialDir           string
	initialLaunchAtLogin bool
	installedDir         string
	launchedAfterInstall bool

	stage       int // 0 = config, 1 = installing, 2 = done
	progressPct int
	activeStep  int
	hiddenSmoke bool
}

func main() {
	cli, err := parseInstallerFlags(os.Args[1:])
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}

	if cli.SilentUpdate {
		if err := runSilentUpdate(silentUpdateOptions{
			InstallDir:  cli.InstallDir,
			WaitPID:     cli.WaitPID,
			LaunchAfter: cli.LaunchAfter,
		}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if err := initGDIPlus(); err != nil {
		walk.MsgBox(nil, "TLAN Setup", err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
		return
	}

	if cli.UICheck {
		if err := runInstallerUICheck(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	if cli.Uninstall {
		runUninstallUI()
		return
	}

	ui := newSetupUI()
	preview := strings.ToLower(strings.TrimSpace(cli.UIPreview))
	switch preview {
	case "zh":
		setInstLang(instLangZH)
	case "en":
		setInstLang(instLangEN)
	case "ru":
		setInstLang(instLangRU)
	}

	if err := ui.build(); err != nil {
		walk.MsgBox(nil, "TLAN Setup", err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
		return
	}
	if preview == "progress" {
		ui.setStage(1)
		ui.updateProgress(64, 2, tr3("正在添加到开始菜单与应用列表…", "Registering Start Menu & Apps list…", "Создание ярлыка в меню «Пуск»…"))
	} else if preview == "done" {
		ui.installedDir = ui.initialDir
		ui.setStage(2)
	}
	centerWindowOnScreen(ui.mw)
	ui.mw.Run()
}

func newSetupUI() *setupUI {
	existing, hasExisting := detectExistingInstall()
	initialDir := defaultInstallDir()
	initialLaunch := false
	if hasExisting && existing.Dir != "" {
		initialDir = existing.Dir
		initialLaunch = detectExistingStartupSetting()
	}
	return &setupUI{
		hasExisting:          hasExisting,
		existing:             existing,
		initialDir:           initialDir,
		initialLaunchAtLogin: initialLaunch,
	}
}

func (u *setupUI) existingBannerText() string {
	if !u.hasExisting {
		return ""
	}
	ver := formatVersionLabelLang(u.existing.Version, currentInstLang())
	return tr3(
		"检测到已安装版本：TLAN "+ver+"（"+u.existing.Dir+"）— 将平滑覆盖升级",
		"Existing install: TLAN "+ver+" ("+u.existing.Dir+") — Ready to upgrade",
		"Найдена TLAN "+ver+" ("+u.existing.Dir+") — обновление",
	)
}

func (u *setupUI) stepTexts() [4]string {
	return [4]string{
		tr3("停止正在运行的 TLAN 实例", "Stop running TLAN instances", "Остановка запущенных экземпляров TLAN"),
		tr3("解压 TLAN 客户端、Wintun 驱动与 FRP 引擎", "Extract TLAN client, Wintun driver & FRP engine", "Копирование клиента TLAN, драйвера Wintun и FRP"),
		tr3("创建开始菜单与桌面快捷方式", "Create Start Menu & Desktop shortcuts", "Создание ярлыков в меню «Пуск» и на рабочем столе"),
		tr3("注册 Windows 应用列表与自启动项", "Register Windows Apps entry & startup settings", "Регистрация в списке программ Windows и автозапуске"),
	}
}

func (u *setupUI) refreshStepChecklist() {
	steps := u.stepTexts()
	for i, lbl := range u.stepLabels {
		if lbl == nil || lbl.IsDisposed() {
			continue
		}
		prefix := "○  "
		col := colMuted
		if u.stage == 2 || i < u.activeStep {
			prefix = "✓  "
			col = colSuccessDeep
		} else if i == u.activeStep && u.stage == 1 {
			prefix = "●  "
			col = colBlue
		}
		_ = lbl.SetText(prefix + steps[i])
		lbl.SetTextColor(col)
	}
}

func (u *setupUI) updateProgress(pct, step int, msg string) {
	u.progressPct = pct
	u.activeStep = step
	if u.progPctLbl != nil && !u.progPctLbl.IsDisposed() {
		_ = u.progPctLbl.SetText(fmt.Sprintf("%d%%", pct))
	}
	if u.progDetailLbl != nil && !u.progDetailLbl.IsDisposed() {
		_ = u.progDetailLbl.SetText(msg)
	}
	if u.progBar != nil && !u.progBar.IsDisposed() {
		_ = u.progBar.Invalidate()
	}
	u.refreshStepChecklist()
}

func (u *setupUI) setStage(stage int) {
	u.stage = stage
	if u.configView != nil {
		u.configView.SetVisible(stage == 0)
	}
	if u.progressView != nil {
		u.progressView.SetVisible(stage == 1)
	}
	if u.doneView != nil {
		u.doneView.SetVisible(stage == 2)
	}
	if u.existingBox != nil {
		u.existingBox.SetVisible(stage == 0 && u.hasExisting)
	}
	if u.langBtn != nil {
		u.langBtn.SetEnabled(stage != 1)
	}
	if u.cancelBtn != nil {
		u.cancelBtn.SetEnabled(stage != 1)
	}
	if u.primaryBtn != nil {
		u.primaryBtn.SetEnabled(stage != 1)
	}
	u.retranslate()
	if u.mw != nil && !u.mw.IsDisposed() {
		u.mw.RequestLayout()
	}
}

func (u *setupUI) retranslate() {
	if u.mw != nil && !u.mw.IsDisposed() {
		_ = u.mw.SetTitle(tr3(
			"TLAN "+core.CurrentVersionTag+" 安装向导",
			"TLAN "+core.CurrentVersionTag+" Setup",
			"Установка TLAN "+core.CurrentVersionTag,
		))
	}
	if u.heroWidget != nil && !u.heroWidget.IsDisposed() {
		_ = u.heroWidget.Invalidate()
	}
	if u.langBtn != nil {
		u.langBtn.SetText(instLangSwitchLabel())
	}
	if u.stepBadge != nil {
		switch u.stage {
		case 0:
			_ = u.stepBadge.SetText(tr3("步骤 1 / 2 · 安装配置", "STEP 1 OF 2 · CONFIGURATION", "ШАГ 1 ИЗ 2 · НАСТРОЙКА"))
		case 1:
			_ = u.stepBadge.SetText(tr3("步骤 2 / 2 · 正在部署组件", "STEP 2 OF 2 · INSTALLING", "ШАГ 2 ИЗ 2 · УСТАНОВКА"))
		case 2:
			_ = u.stepBadge.SetText(tr3("安装就绪 · 已完成", "COMPLETE · READY TO LAUNCH", "ГОТОВО · УСТАНОВКА ЗАВЕРШЕНА"))
		}
	}
	if u.headingLbl != nil {
		switch u.stage {
		case 0:
			_ = u.headingLbl.SetText(tr3(
				"安装 TLAN "+core.CurrentVersionTag,
				"Install TLAN "+core.CurrentVersionTag,
				"Установка TLAN "+core.CurrentVersionTag,
			))
		case 1:
			_ = u.headingLbl.SetText(tr3(
				"正在安装 TLAN "+core.CurrentVersionTag+"…",
				"Installing TLAN "+core.CurrentVersionTag+"…",
				"Установка TLAN "+core.CurrentVersionTag+"…",
			))
		case 2:
			_ = u.headingLbl.SetText(tr3(
				"TLAN "+core.CurrentVersionTag+" 安装完成",
				"TLAN "+core.CurrentVersionTag+" is Ready",
				"TLAN "+core.CurrentVersionTag+" готов к работе",
			))
		}
	}
	if u.subtitleLbl != nil {
		switch u.stage {
		case 0:
			_ = u.subtitleLbl.SetText(tr3(
				"单文件完整部署 TLAN 客户端、Wintun 虚拟网卡驱动及内置 FRP 引擎。",
				"Installs TLAN desktop client, Wintun driver, and built-in FRP engine.",
				"Устанавливает клиент TLAN, драйвер Wintun и встроенный движок FRP.",
			))
		case 1:
			_ = u.subtitleLbl.SetText(tr3(
				"请稍候，安装向导正在复制核心文件并注册系统快捷方式。",
				"Please wait while setup extracts core files and registers shortcuts.",
				"Подождите: копируются файлы и регистрируются ярлыки Windows.",
			))
		case 2:
			_ = u.subtitleLbl.SetText(tr3(
				"所有核心组件与系统快捷方式已就绪，您可以立即启动 TLAN。",
				"All components and shortcuts are ready. You can now launch TLAN.",
				"Все компоненты и ярлыки готовы. Теперь можно запустить TLAN.",
			))
		}
	}
	if u.existingLbl != nil && u.hasExisting {
		_ = u.existingLbl.SetText(u.existingBannerText())
	}
	if u.dirCardTitle != nil {
		_ = u.dirCardTitle.SetText(tr3("安装位置", "Install Location", "Папка установки"))
	}
	if u.dirSizeLbl != nil {
		_ = u.dirSizeLbl.SetText(tr3("~46 MB · 含 Wintun 与 FRP", "~46 MB · Wintun & FRP included", "~46 МБ · Wintun и FRP включены"))
	}
	if u.browseBtn != nil {
		u.browseBtn.SetText(tr3("浏览…", "Browse…", "Обзор…"))
	}
	if u.optCardTitle != nil {
		_ = u.optCardTitle.SetText(tr3("安装选项", "Setup Options", "Параметры установки"))
	}
	if u.startMenuCB != nil {
		_ = u.startMenuCB.SetText(tr3(
			"添加到开始菜单（最近添加）与系统应用列表",
			"Add to Start Menu (Recently Added) && Windows Apps",
			"Добавить в меню «Пуск» и список приложений Windows",
		))
	}
	if u.desktopCB != nil {
		_ = u.desktopCB.SetText(tr3("创建桌面快捷方式", "Create Desktop shortcut", "Создать ярлык на рабочем столе"))
	}
	if u.startupCB != nil {
		_ = u.startupCB.SetText(tr3(
			"开机自动启动 TLAN（静默驻留托盘）",
			"Launch TLAN automatically at Windows startup",
			"Запускать TLAN автоматически при входе в Windows",
		))
	}
	if u.launchCB != nil {
		_ = u.launchCB.SetText(tr3(
			"安装完成后立即启动 TLAN",
			"Launch TLAN immediately after installation",
			"Запустить TLAN сразу после установки",
		))
	}
	if u.progTitleLbl != nil {
		_ = u.progTitleLbl.SetText(tr3("部署进度", "Deployment Progress", "Ход установки"))
	}
	u.refreshStepChecklist()
	if u.doneTitleLbl != nil {
		_ = u.doneTitleLbl.SetText(tr3("安装成功完成！", "Installation Complete!", "Установка успешно завершена!"))
	}
	if u.donePathLbl != nil {
		dir := u.installedDir
		if dir == "" {
			dir = u.initialDir
		}
		_ = u.donePathLbl.SetText(tr3("安装目录：", "Installed to: ", "Папка: ") + dir)
	}
	if u.doneTipLbl != nil {
		if u.launchedAfterInstall {
			_ = u.doneTipLbl.SetText(tr3(
				"TLAN 客户端已启动，请保持客户端与服务端的 Major.Minor 版本一致。",
				"TLAN has launched. Keep client and server on the same Major.Minor version.",
				"TLAN запущен. Версии Major.Minor клиента и сервера должны совпадать.",
			))
		} else {
			_ = u.doneTipLbl.SetText(tr3(
				"点击下方「立即启动 TLAN」开始使用（创建虚拟网卡需管理员权限）。",
				"Click Launch TLAN below to start (Administrator privileges required).",
				"Нажмите «Запустить TLAN» ниже (требуются права администратора).",
			))
		}
	}
	if u.footerHintLbl != nil {
		_ = u.footerHintLbl.SetText(tr3("TLAN 官方安装程序 · x64", "TLAN Official Setup · x64", "Официальный установщик TLAN · x64"))
	}
	if u.cancelBtn != nil {
		if u.stage == 2 {
			u.cancelBtn.SetText(tr3("关闭", "Close", "Закрыть"))
		} else {
			u.cancelBtn.SetText(tr3("取消", "Cancel", "Отмена"))
		}
	}
	if u.primaryBtn != nil {
		switch u.stage {
		case 0:
			if u.hasExisting {
				u.primaryBtn.SetText(tr3("升级并安装", "Upgrade Now", "Обновить"))
			} else {
				u.primaryBtn.SetText(tr3("立即安装", "Install Now", "Установить"))
			}
		case 1:
			u.primaryBtn.SetText(tr3("安装中…", "Installing…", "Установка…"))
		case 2:
			if u.launchedAfterInstall {
				u.primaryBtn.SetText(tr3("完成", "Finish", "Готово"))
			} else {
				u.primaryBtn.SetText(tr3("立即启动 TLAN", "Launch TLAN", "Запустить TLAN"))
			}
		}
	}
}

func (u *setupUI) onBrowseClicked() {
	if u.stage != 0 {
		return
	}
	var owner win.HWND
	if u.mw != nil && !u.mw.IsDisposed() {
		owner = u.mw.Handle()
	}
	title := tr3("选择 TLAN 安装文件夹", "Select TLAN Install Folder", "Выберите папку установки TLAN")
	initialDir := resolveBrowseInitialDir(u.dirEdit.Text())
	picked, ok, err := pickInstallFolder(owner, title, initialDir)
	if err != nil {
		walk.MsgBox(u.mw, tr3("无法打开文件夹选择窗口", "Cannot Open Folder Picker", "Не удалось открыть выбор папки"), err.Error(), walk.MsgBoxOK|walk.MsgBoxIconWarning)
		return
	}
	if ok && picked != "" {
		if normalized := normalizePickedInstallDir(picked); normalized != "" {
			_ = u.dirEdit.SetText(normalized)
		}
	}
}

func (u *setupUI) onPrimaryClicked() {
	if u.stage == 1 {
		return
	}
	if u.stage == 2 {
		if !u.launchedAfterInstall && u.installedDir != "" {
			exePath := filepath.Join(u.installedDir, "TLAN.exe")
			cmd := exec.Command(exePath)
			cmd.Dir = u.installedDir
			_ = cmd.Start()
		}
		u.mw.Close()
		return
	}

	cleanedDir, err := validateInstallDir(u.dirEdit.Text())
	if err != nil {
		walk.MsgBox(u.mw, tr3("安装目录无效", "Invalid Install Folder", "Неверная папка установки"), err.Error(), walk.MsgBoxOK|walk.MsgBoxIconWarning)
		return
	}
	selectedDir := cleanedDir
	if found, ok := detectExistingInstall(selectedDir); ok {
		promptTitle, promptBody := formatExistingInstallPromptLang(found, core.CurrentVersion, currentInstLang())
		if walk.MsgBox(u.mw, promptTitle, promptBody, walk.MsgBoxYesNo|walk.MsgBoxIconQuestion) != walk.DlgCmdYes {
			return
		}
	}

	opts := installOptions{
		InstallDir:      selectedDir,
		StartMenu:       u.startMenuCB.Checked(),
		DesktopShortcut: u.desktopCB.Checked(),
		LaunchAtLogin:   u.startupCB.Checked(),
		LaunchAfter:     u.launchCB.Checked(),
	}
	u.installedDir = selectedDir
	u.launchedAfterInstall = opts.LaunchAfter
	u.setStage(1)
	u.updateProgress(6, 0, tr3("正在准备安装环境…", "Preparing installation…", "Подготовка установки…"))

	go func() {
		instErr := installTLANWithProgress(opts, func(pct, step int, msg string) {
			u.mw.Synchronize(func() {
				u.updateProgress(pct, step, msg)
			})
		})
		u.mw.Synchronize(func() {
			if instErr != nil {
				u.setStage(0)
				walk.MsgBox(u.mw, tr3("安装失败", "Installation Failed", "Ошибка установки"), instErr.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
				return
			}
			u.updateProgress(100, 4, tr3("安装已完成！", "Installation complete!", "Установка завершена!"))
			u.setStage(2)
		})
	}()
}

func (u *setupUI) build() error {
	icon, _ := walk.NewIconFromResource("APP")

	langBtn, langBtnWidget := newModernButton(instLangSwitchLabel(), btnSecondary, 88, 28, func() {
		if u.stage == 1 {
			return
		}
		cycleInstLang()
		u.retranslate()
	})
	u.langBtn = langBtn

	browseBtn, browseBtnWidget := newModernButton(tr3("浏览…", "Browse…", "Обзор…"), btnSecondary, 84, 30, u.onBrowseClicked)
	u.browseBtn = browseBtn

	cancelBtn, cancelBtnWidget := newModernButton(tr3("取消", "Cancel", "Отмена"), btnSecondary, 92, 36, func() {
		if u.stage != 1 {
			u.mw.Close()
		}
	})
	u.cancelBtn = cancelBtn

	primaryBtn, primaryBtnWidget := newModernButton(tr3("立即安装", "Install Now", "Установить"), btnPrimary, 144, 36, u.onPrimaryClicked)
	u.primaryBtn = primaryBtn

	leftRow := func(bg walk.Color, child Widget) Composite {
		return Composite{
			Background: SolidColorBrush{Color: bg},
			Layout:     HBox{MarginsZero: true, SpacingZero: true},
			Children:   []Widget{child, HSpacer{}},
		}
	}

	centerRow := func(bg walk.Color, child Widget) Composite {
		return Composite{
			Background: SolidColorBrush{Color: bg},
			Layout:     HBox{MarginsZero: true, SpacingZero: true},
			Children:   []Widget{HSpacer{}, child, HSpacer{}},
		}
	}

	cardWrap := func(children []Widget) Composite {
		return Composite{
			Background: SolidColorBrush{Color: colBorder},
			Layout:     VBox{Margins: Margins{Left: 1, Top: 1, Right: 1, Bottom: 1}, SpacingZero: true},
			Children: []Widget{
				Composite{
					Background: SolidColorBrush{Color: colSurface},
					Layout:     VBox{Margins: Margins{Left: 18, Top: 14, Right: 18, Bottom: 15}, Spacing: 10},
					Children:   children,
				},
			},
		}
	}

	stepWidgets := make([]Widget, 4)
	for i := 0; i < 4; i++ {
		idx := i
		stepWidgets[idx] = leftRow(colSurface, Label{
			AssignTo:  &u.stepLabels[idx],
			Text:      "",
			TextColor: colMuted,
			Font:      Font{Family: "Microsoft YaHei UI", PointSize: 9},
			NoPrefix:  true,
		})
	}

	err := (MainWindow{
		AssignTo:   &u.mw,
		Title:      "TLAN " + core.CurrentVersionTag + " Setup",
		Icon:       icon,
		Visible:    !u.hiddenSmoke,
		Size:       Size{Width: 800, Height: 520},
		MinSize:    Size{Width: 800, Height: 520},
		MaxSize:    Size{Width: 800, Height: 520},
		Font:       Font{Family: "Microsoft YaHei UI", PointSize: 9},
		Background: SolidColorBrush{Color: colCanvas},
		Layout:     HBox{MarginsZero: true, SpacingZero: true},
		Children: []Widget{
			// Left Hero Sidebar (254px)
			CustomWidget{
				AssignTo:            &u.heroWidget,
				MinSize:             Size{Width: 254},
				MaxSize:             Size{Width: 254},
				ClearsBackground:    false,
				InvalidatesOnResize: true,
				Paint: func(canvas *walk.Canvas, updateBounds walk.Rectangle) error {
					return paintHeroSidebar(canvas, u.heroWidget.ClientBoundsPixels(), u.heroWidget.DPI())
				},
			},
			// Right Setup Workspace
			Composite{
				StretchFactor: 1,
				Background:    SolidColorBrush{Color: colCanvas},
				Layout:        VBox{MarginsZero: true, SpacingZero: true},
				Children: []Widget{
					// Main Content Area
					Composite{
						StretchFactor: 1,
						Background:    SolidColorBrush{Color: colCanvas},
						Layout:        VBox{Margins: Margins{Left: 26, Top: 20, Right: 26, Bottom: 14}, Spacing: 12},
						Children: []Widget{
							// Top Meta Row (Step Badge + Language Switcher)
							Composite{
								MinSize:    Size{Height: 30},
								MaxSize:    Size{Height: 30},
								Background: SolidColorBrush{Color: colCanvas},
								Layout:     HBox{MarginsZero: true, Spacing: 8},
								Children: []Widget{
									Label{
										AssignTo:  &u.stepBadge,
										Text:      "",
										TextColor: colBlue,
										Font:      Font{Family: "Microsoft YaHei UI", PointSize: 8, Bold: true},
										NoPrefix:  true,
									},
									HSpacer{},
									langBtnWidget,
								},
							},
							// Title + Subtitle
							Composite{
								MinSize:    Size{Height: 54},
								MaxSize:    Size{Height: 54},
								Background: SolidColorBrush{Color: colCanvas},
								Layout:     VBox{MarginsZero: true, Spacing: 4},
								Children: []Widget{
									leftRow(colCanvas, Label{
										AssignTo:  &u.headingLbl,
										Text:      "",
										TextColor: colInk,
										Font:      Font{Family: "Microsoft YaHei UI", PointSize: 15, Bold: true},
										NoPrefix:  true,
									}),
									leftRow(colCanvas, Label{
										AssignTo:  &u.subtitleLbl,
										Text:      "",
										TextColor: colMuted,
										Font:      Font{Family: "Microsoft YaHei UI", PointSize: 9},
										NoPrefix:  true,
									}),
								},
							},
							// Existing Install Notice Strip
							Composite{
								AssignTo:   &u.existingBox,
								Visible:    u.hasExisting,
								Background: SolidColorBrush{Color: colBorderStrong},
								Layout:     VBox{Margins: Margins{Left: 1, Top: 1, Right: 1, Bottom: 1}, SpacingZero: true},
								Children: []Widget{
									Composite{
										Background: SolidColorBrush{Color: colBlueSoft},
										Layout:     HBox{Margins: Margins{Left: 14, Top: 8, Right: 14, Bottom: 8}},
										Children: []Widget{
											Label{
												AssignTo:  &u.existingLbl,
												Text:      u.existingBannerText(),
												TextColor: colBlueDeep,
												Font:      Font{Family: "Microsoft YaHei UI", PointSize: 8, Bold: true},
												NoPrefix:  true,
											},
											HSpacer{},
										},
									},
								},
							},
							// STAGE 0: Configuration Cards
							Composite{
								AssignTo:      &u.configView,
								StretchFactor: 1,
								Background:    SolidColorBrush{Color: colCanvas},
								Layout:        VBox{MarginsZero: true, Spacing: 12},
								Children: []Widget{
									cardWrap([]Widget{
										Composite{
											Background: SolidColorBrush{Color: colSurface},
											Layout:     HBox{MarginsZero: true, Spacing: 8},
											Children: []Widget{
												Label{AssignTo: &u.dirCardTitle, Text: "", TextColor: colInk, Font: Font{Family: "Microsoft YaHei UI", PointSize: 9, Bold: true}, NoPrefix: true},
												HSpacer{},
												Label{AssignTo: &u.dirSizeLbl, Text: "", TextColor: colMuted, Font: Font{Family: "Microsoft YaHei UI", PointSize: 8}, NoPrefix: true},
											},
										},
										Composite{
											Background: SolidColorBrush{Color: colSurface},
											Layout:     HBox{MarginsZero: true, Spacing: 8},
											Children: []Widget{
												LineEdit{
													AssignTo:      &u.dirEdit,
													Text:          u.initialDir,
													StretchFactor: 1,
													MinSize:       Size{Height: 30},
													Font:          Font{Family: "Consolas", PointSize: 9},
													TextColor:     colInk,
													Background:    SolidColorBrush{Color: colSurface},
												},
												browseBtnWidget,
											},
										},
									}),
									cardWrap([]Widget{
										leftRow(colSurface, Label{AssignTo: &u.optCardTitle, Text: "", TextColor: colInk, Font: Font{Family: "Microsoft YaHei UI", PointSize: 9, Bold: true}, NoPrefix: true}),
										leftRow(colSurface, CheckBox{AssignTo: &u.startMenuCB, Checked: true, Background: SolidColorBrush{Color: colSurface}, Text: ""}),
										leftRow(colSurface, CheckBox{AssignTo: &u.desktopCB, Checked: true, Background: SolidColorBrush{Color: colSurface}, Text: ""}),
										leftRow(colSurface, CheckBox{AssignTo: &u.startupCB, Checked: u.initialLaunchAtLogin, Background: SolidColorBrush{Color: colSurface}, Text: ""}),
										leftRow(colSurface, CheckBox{AssignTo: &u.launchCB, Checked: true, Background: SolidColorBrush{Color: colSurface}, Text: ""}),
									}),
									VSpacer{},
								},
							},
							// STAGE 1: Live Progress View
							Composite{
								AssignTo:      &u.progressView,
								Visible:       false,
								StretchFactor: 1,
								Background:    SolidColorBrush{Color: colCanvas},
								Layout:        VBox{MarginsZero: true, Spacing: 12},
								Children: []Widget{
									cardWrap(append([]Widget{
										Composite{
											Background: SolidColorBrush{Color: colSurface},
											Layout:     HBox{MarginsZero: true, Spacing: 8},
											Children: []Widget{
												Label{AssignTo: &u.progTitleLbl, Text: "", TextColor: colInk, Font: Font{Family: "Microsoft YaHei UI", PointSize: 10, Bold: true}, NoPrefix: true},
												HSpacer{},
												Label{AssignTo: &u.progPctLbl, Text: "0%", TextColor: colBlue, Font: Font{Family: "Consolas", PointSize: 11, Bold: true}, NoPrefix: true},
											},
										},
										CustomWidget{
											AssignTo:            &u.progBar,
											MinSize:             Size{Height: 22},
											MaxSize:             Size{Height: 22},
											ClearsBackground:    false,
											InvalidatesOnResize: true,
											Paint: func(canvas *walk.Canvas, updateBounds walk.Rectangle) error {
												return paintProgressBar(canvas, u.progBar.ClientBoundsPixels(), u.progBar.DPI(), u.progressPct)
											},
										},
										leftRow(colSurface, Label{AssignTo: &u.progDetailLbl, Text: "", TextColor: colMuted, Font: Font{Family: "Microsoft YaHei UI", PointSize: 9}, NoPrefix: true}),
										Composite{MinSize: Size{Height: 1}, MaxSize: Size{Height: 1}, Background: SolidColorBrush{Color: colBorder}},
									}, stepWidgets...)),
									VSpacer{},
								},
							},
							// STAGE 2: Completion View
							Composite{
								AssignTo:      &u.doneView,
								Visible:       false,
								StretchFactor: 1,
								Background:    SolidColorBrush{Color: colCanvas},
								Layout:        VBox{MarginsZero: true, Spacing: 12},
								Children: []Widget{
									cardWrap([]Widget{
										VSpacer{Size: 12},
										centerRow(colSurface, CustomWidget{
											AssignTo:         &u.doneBadge,
											MinSize:          Size{Width: 68, Height: 68},
											MaxSize:          Size{Width: 68, Height: 68},
											ClearsBackground: false,
											Paint: func(canvas *walk.Canvas, updateBounds walk.Rectangle) error {
												return paintSuccessBadge(canvas, u.doneBadge.ClientBoundsPixels(), u.doneBadge.DPI())
											},
										}),
										centerRow(colSurface, Label{AssignTo: &u.doneTitleLbl, Text: "", TextColor: colInk, Font: Font{Family: "Microsoft YaHei UI", PointSize: 13, Bold: true}, NoPrefix: true}),
										centerRow(colSurface, Label{AssignTo: &u.donePathLbl, Text: "", TextColor: colBlue, Font: Font{Family: "Consolas", PointSize: 9, Bold: true}, NoPrefix: true}),
										centerRow(colSurface, Label{AssignTo: &u.doneTipLbl, Text: "", TextColor: colMuted, Font: Font{Family: "Microsoft YaHei UI", PointSize: 9}, NoPrefix: true}),
										VSpacer{Size: 12},
									}),
									VSpacer{},
								},
							},
						},
					},
					// Bottom Action Footer
					Composite{MinSize: Size{Height: 1}, MaxSize: Size{Height: 1}, Background: SolidColorBrush{Color: colBorder}},
					Composite{
						MinSize:    Size{Height: 62},
						MaxSize:    Size{Height: 62},
						Background: SolidColorBrush{Color: colSurface},
						Layout:     HBox{Margins: Margins{Left: 26, Top: 12, Right: 26, Bottom: 12}, Spacing: 10},
						Children: []Widget{
							Label{
								AssignTo:  &u.footerHintLbl,
								Text:      "",
								TextColor: colMuted,
								Font:      Font{Family: "Microsoft YaHei UI", PointSize: 8},
								NoPrefix:  true,
							},
							HSpacer{},
							cancelBtnWidget,
							primaryBtnWidget,
						},
					},
				},
			},
		},
	}).Create()
	if err != nil {
		return err
	}
	// Disable maximize box and resize border for a crisp fixed-size mainstream wizard frame.
	if h := u.mw.Handle(); h != 0 {
		style := win.GetWindowLong(h, win.GWL_STYLE)
		style &^= win.WS_MAXIMIZEBOX | win.WS_THICKFRAME
		win.SetWindowLong(h, win.GWL_STYLE, style)
		win.SetWindowPos(h, 0, 0, 0, 0, 0, win.SWP_NOMOVE|win.SWP_NOSIZE|win.SWP_NOZORDER|win.SWP_FRAMECHANGED)
	}
	u.langBtn.attachHoverSubclass()
	u.browseBtn.attachHoverSubclass()
	u.cancelBtn.attachHoverSubclass()
	u.primaryBtn.attachHoverSubclass()
	u.retranslate()
	return nil
}

func runUninstallUI() {
	dir := ""
	if key, err := registry.OpenKey(registry.LOCAL_MACHINE, uninstallRegKeyPath, registry.QUERY_VALUE); err == nil {
		if loc, _, err := key.GetStringValue("InstallLocation"); err == nil {
			dir = loc
		}
		_ = key.Close()
	}
	if dir == "" {
		if self, err := os.Executable(); err == nil {
			dir = filepath.Dir(self)
		}
	}

	var mw *walk.MainWindow
	var titleLbl, descLbl, pathLbl, statusLbl *walk.Label
	var removeDataCB *walk.CheckBox
	var langBtn, cancelBtn, removeBtn *modernButton
	busy := false

	retranslateUninstall := func() {
		if mw != nil && !mw.IsDisposed() {
			_ = mw.SetTitle(tr3("卸载 TLAN", "Uninstall TLAN", "Удаление TLAN"))
		}
		if langBtn != nil {
			langBtn.SetText(instLangSwitchLabel())
		}
		if titleLbl != nil {
			_ = titleLbl.SetText(tr3("卸载 TLAN 客户端", "Uninstall TLAN Client", "Удаление клиента TLAN"))
		}
		if descLbl != nil {
			_ = descLbl.SetText(tr3(
				"将停止运行中的 TLAN，移除程序文件、快捷方式及系统自启动项。",
				"Stops running TLAN instances and removes program files, shortcuts, and startup entries.",
				"Остановит TLAN и удалит файлы программы, ярлыки и запись автозапуска.",
			))
		}
		if pathLbl != nil {
			_ = pathLbl.SetText(tr3("安装目录：", "Install directory: ", "Папка установки: ") + dir)
		}
		if removeDataCB != nil {
			_ = removeDataCB.SetText(tr3(
				"同时删除本机保存的网络凭据与配置（%AppData%\\TLAN）",
				"Also remove saved network credentials and configuration (%AppData%\\TLAN)",
				"Также удалить сохраненные ключи и настройки (%AppData%\\TLAN)",
			))
		}
		if cancelBtn != nil {
			cancelBtn.SetText(tr3("取消", "Cancel", "Отмена"))
		}
		if removeBtn != nil {
			if busy {
				removeBtn.SetText(tr3("卸载中…", "Removing…", "Удаление…"))
			} else {
				removeBtn.SetText(tr3("确认卸载", "Uninstall", "Удалить"))
			}
		}
	}

	langBtn, langWidget := newModernButton(instLangSwitchLabel(), btnSecondary, 88, 28, func() {
		if busy {
			return
		}
		cycleInstLang()
		retranslateUninstall()
	})
	cancelBtn, cancelWidget := newModernButton(tr3("取消", "Cancel", "Отмена"), btnSecondary, 90, 34, func() {
		if !busy {
			mw.Close()
		}
	})
	removeBtn, removeWidget := newModernButton(tr3("确认卸载", "Uninstall", "Удалить"), btnDanger, 118, 34, func() {
		if busy {
			return
		}
		busy = true
		removeBtn.SetEnabled(false)
		cancelBtn.SetEnabled(false)
		langBtn.SetEnabled(false)
		retranslateUninstall()
		removeUserData := removeDataCB.Checked()
		_ = statusLbl.SetText(tr3("正在卸载 TLAN…", "Uninstalling TLAN…", "Удаление TLAN…"))
		go func() {
			err := uninstallTLAN(dir, removeUserData)
			mw.Synchronize(func() {
				busy = false
				if err != nil {
					removeBtn.SetEnabled(true)
					cancelBtn.SetEnabled(true)
					langBtn.SetEnabled(true)
					retranslateUninstall()
					_ = statusLbl.SetText("")
					walk.MsgBox(mw, tr3("卸载失败", "Uninstall Failed", "Ошибка удаления"), err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
					return
				}
				walk.MsgBox(mw, tr3("卸载完成", "Uninstalled", "Удаление завершено"), tr3("TLAN 已卸载完成。", "TLAN has been uninstalled.", "TLAN успешно удален."), walk.MsgBoxOK|walk.MsgBoxIconInformation)
				mw.Close()
			})
		}()
	})

	icon, _ := walk.NewIconFromResource("APP")
	err := (MainWindow{
		AssignTo:   &mw,
		Title:      tr3("卸载 TLAN", "Uninstall TLAN", "Удаление TLAN"),
		Icon:       icon,
		Size:       Size{Width: 520, Height: 280},
		MinSize:    Size{Width: 480, Height: 260},
		MaxSize:    Size{Width: 600, Height: 340},
		Font:       Font{Family: "Microsoft YaHei UI", PointSize: 9},
		Background: SolidColorBrush{Color: colCanvas},
		Layout:     VBox{MarginsZero: true, SpacingZero: true},
		Children: []Widget{
			Composite{
				StretchFactor: 1,
				Background:    SolidColorBrush{Color: colCanvas},
				Layout:        VBox{Margins: Margins{Left: 24, Top: 20, Right: 24, Bottom: 16}, Spacing: 11},
				Children: []Widget{
					Composite{
						Background: SolidColorBrush{Color: colCanvas},
						Layout:     HBox{MarginsZero: true, Spacing: 8},
						Children: []Widget{
							Label{AssignTo: &titleLbl, Text: "", TextColor: colInk, Font: Font{Family: "Microsoft YaHei UI", PointSize: 13, Bold: true}, NoPrefix: true},
							HSpacer{},
							langWidget,
						},
					},
					Label{AssignTo: &descLbl, Text: "", TextColor: colMuted, NoPrefix: true},
					Label{AssignTo: &pathLbl, Text: "", TextColor: colBlueDeep, Font: Font{Family: "Consolas", PointSize: 9, Bold: true}, NoPrefix: true},
					CheckBox{AssignTo: &removeDataCB, Checked: false, Background: SolidColorBrush{Color: colCanvas}, Text: ""},
					VSpacer{},
					Label{AssignTo: &statusLbl, Text: "", TextColor: colMuted, NoPrefix: true},
				},
			},
			Composite{MinSize: Size{Height: 1}, MaxSize: Size{Height: 1}, Background: SolidColorBrush{Color: colBorder}},
			Composite{
				MinSize:    Size{Height: 58},
				MaxSize:    Size{Height: 58},
				Background: SolidColorBrush{Color: colSurface},
				Layout:     HBox{Margins: Margins{Left: 24, Top: 12, Right: 24, Bottom: 12}, Spacing: 10},
				Children: []Widget{
					HSpacer{},
					cancelWidget,
					removeWidget,
				},
			},
		},
	}).Create()
	if err != nil {
		walk.MsgBox(nil, "Uninstall TLAN", err.Error(), walk.MsgBoxOK|walk.MsgBoxIconError)
		return
	}
	langBtn.attachHoverSubclass()
	cancelBtn.attachHoverSubclass()
	removeBtn.attachHoverSubclass()
	retranslateUninstall()
	centerWindowOnScreen(mw)
	mw.Run()
}

// runInstallerUICheck constructs the full redesigned installer hidden and exercises
// all 3 languages (ZH, EN, RU), all 3 stages (config, progress, done), and GDI+ painting.
func runInstallerUICheck() error {
	if err := initGDIPlus(); err != nil {
		return err
	}
	u := &setupUI{
		hasExisting:          true,
		existing:             existingInstall{Dir: `C:\Program Files\TLAN`, Version: "1.4.0"},
		initialDir:           `C:\Program Files\TLAN`,
		initialLaunchAtLogin: true,
		hiddenSmoke:          true,
	}
	setInstLang(instLangZH)
	if err := u.build(); err != nil {
		return err
	}
	defer u.mw.Dispose()

	for _, lang := range []string{instLangZH, instLangEN, instLangRU} {
		setInstLang(lang)
		u.setStage(0)
		u.setStage(1)
		u.updateProgress(55, 1, tr("正在复制客户端文件…", "Extracting client files…"))
		u.installedDir = u.initialDir
		u.setStage(2)
	}

	// Exercise offscreen GDI+ painting directly against the window DC.
	dc := win.GetDC(u.mw.Handle())
	if dc == 0 {
		return fmt.Errorf("failed to acquire window DC for installer paint check")
	}
	defer win.ReleaseDC(u.mw.Handle(), dc)
	rHero := win.RECT{Right: 254, Bottom: 510}
	if err := drawBuffered(dc, rHero, func(mdc win.HDC, c *gpCanvas, w, h int) {
		c.fillRectGradient(0, 0, w, h, colHeroTop, colHeroBot)
		c.drawBrandEmblem(22, 24, 44)
	}); err != nil {
		return err
	}
	return nil
}
