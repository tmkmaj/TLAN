//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/lxn/walk"
	. "github.com/lxn/walk/declarative"
	"github.com/private-radminlan/lanmesh/core"
	"github.com/private-radminlan/lanmesh/internal/clientapi"
	"github.com/private-radminlan/lanmesh/internal/clientui"
	"github.com/private-radminlan/lanmesh/internal/updater"
)

func (a *desktop) checkForUpdatesManual() {
	if a == nil || a.window == nil || a.window.IsDisposed() {
		return
	}
	if a.api == nil || strings.TrimSpace(a.api.BaseURL) == "" {
		a.showAlertDialog(a.window, alertWarning, tr("检查更新", "Check for Updates"), tr("请先配置服务器地址后再检查客户端更新。", "Configure a server address before checking for updates."), "")
		return
	}
	apiCopy := *a.api
	a.setStatus(tr("正在检查客户端更新…", "Checking for updates…"))
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		apiCopy.Context = ctx
		res, err := updater.CheckUpdate(&apiCopy, core.CurrentVersion)
		cancel()
		a.ui(func() {
			if err != nil {
				a.showError(tr("检查更新", "Check for updates"), err)
				return
			}
			if !res.Available || res.Release == nil {
				msg := tr("当前服务器尚未发布 Windows 客户端更新包。", "The server does not currently host a Windows client update package.")
				if res.ServerVersion != "" {
					msg += "\n" + trf("当前版本：%s · 服务端版本：%s", "Current: %s · Server: %s", formatVersionTag(res.CurrentVersion), formatVersionTag(res.ServerVersion))
				}
				a.showAlertDialog(a.window, alertInfo, tr("暂无可用更新", "No Update Available"), msg, "")
				return
			}
			if !res.UpdateNeeded && !res.Outdated {
				msg := trf("当前已是最新版本（%s）。\n服务端托管版本：%s", "You are already on the latest version (%s).\nServer hosted release: %s", formatVersionTag(res.CurrentVersion), formatVersionTag(res.Release.Version))
				a.showAlertDialog(a.window, alertInfo, tr("已是最新版本", "Up to Date"), msg, "")
				return
			}
			a.showUpdateDialog(&apiCopy, res)
		})
	}()
}

// checkForUpdatesQuietly checks once per server per session after login/restore
// and opens the update modal only when a newer client release is available.
func (a *desktop) checkForUpdatesQuietly() {
	if a == nil || a.smokeMode || a.api == nil || strings.TrimSpace(a.api.BaseURL) == "" {
		return
	}
	base := strings.TrimSpace(a.api.BaseURL)
	if a.updateCheckedServer == base {
		return
	}
	a.updateCheckedServer = base
	apiCopy := *a.api
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		apiCopy.Context = ctx
		res, err := updater.CheckUpdate(&apiCopy, core.CurrentVersion)
		cancel()
		if err != nil || !res.Available || res.Release == nil || (!res.UpdateNeeded && !res.Outdated) {
			return
		}
		a.ui(func() {
			if a.closing.Load() || a.updateDialogOpen {
				return
			}
			a.showUpdateDialog(&apiCopy, res)
		})
	}()
}

// handlePossibleVersionMismatch inspects err for *clientapi.VersionMismatchError.
// If matched, it queries the version-gate-exempt release endpoint and opens the
// one-click Update Modal automatically when a client update package is hosted.
func (a *desktop) handlePossibleVersionMismatch(err error, api *clientapi.Client) bool {
	if a == nil || err == nil || a.smokeMode {
		return false
	}
	var vmErr *clientapi.VersionMismatchError
	if !errors.As(err, &vmErr) {
		return false
	}
	targetAPI := api
	if targetAPI == nil {
		targetAPI = a.api
	}
	if targetAPI == nil || strings.TrimSpace(targetAPI.BaseURL) == "" {
		return true
	}
	apiCopy := *targetAPI
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		apiCopy.Context = ctx
		res, checkErr := updater.CheckUpdate(&apiCopy, core.CurrentVersion)
		cancel()
		if checkErr != nil || !res.Available || res.Release == nil {
			return
		}
		res.Outdated = true
		a.ui(func() {
			if a.closing.Load() || a.updateDialogOpen {
				return
			}
			a.showUpdateDialog(&apiCopy, res)
		})
	}()
	return true
}

func formatVersionTag(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "—"
	}
	if strings.HasPrefix(v, "v") || strings.HasPrefix(v, "V") {
		return "v" + v[1:]
	}
	return "v" + v
}

func localizedReleaseNotes(rel *core.ClientRelease) string {
	if rel == nil {
		return ""
	}
	zh := strings.TrimSpace(rel.NotesZH)
	en := strings.TrimSpace(rel.NotesEN)
	if currentLang() == langZH {
		if zh != "" {
			return zh
		}
		return en
	}
	if en != "" {
		return en
	}
	return zh
}

type updateDialogView struct {
	dlg           *walk.Dialog
	badge         *alertBadge
	titleBlock    *wrappedTextBlock
	subtitleBlock *wrappedTextBlock
	notesEdit     *walk.TextEdit
	progressRow   *walk.Composite
	progressLabel *walk.Label
	progressBar   *smoothProgressBar
	laterBtn      *walk.PushButton
	updateBtn     *walk.PushButton
}

func (a *desktop) buildUpdateDialog(owner walk.Form, api *clientapi.Client, res updater.UpdateCheckResult) (*updateDialogView, error) {
	if res.Release == nil {
		return nil, updater.ErrNoRelease
	}
	rel := *res.Release
	title := tr("发现新版本", "Update Available")
	subtitle := trf("服务器已发布 TLAN %s，可一键校验并完成更新。", "TLAN %s is available on your server for verified one-click update.", formatVersionTag(rel.Version))
	level := alertInfo
	if res.Outdated {
		title = tr("客户端版本过旧，需要更新", "Client Update Required")
		subtitle = trf("服务端版本为 %s，当前客户端 %s 需要更新后才能继续连接。", "Server requires %s. Update your %s client to reconnect.", formatVersionTag(res.ServerVersion), formatVersionTag(res.CurrentVersion))
		level = alertWarning
	}

	kindText := tr("安装程序 (.exe)", "Installer (.exe)")
	if rel.Kind == core.ReleaseKindExe {
		kindText = tr("便携绿色版 (TLAN.exe)", "Portable Binary (TLAN.exe)")
	}
	shaShort := rel.SHA256
	if len(shaShort) > 16 {
		shaShort = shaShort[:16] + "…"
	}
	notes := localizedReleaseNotes(&rel)
	if notes == "" {
		notes = tr("本次更新包含稳定性修复与功能改进。", "This release includes stability improvements and feature updates.")
	}

	view := &updateDialogView{}
	var dlMu sync.Mutex
	var dlCancel context.CancelFunc
	downloading := false

	cancelDownload := func() {
		dlMu.Lock()
		c := dlCancel
		dlMu.Unlock()
		if c != nil {
			c()
		}
	}

	startDownload := func() {
		if downloading {
			return
		}
		if api == nil || strings.TrimSpace(api.BaseURL) == "" {
			walk.MsgBox(view.dlg, tr("无法更新", "Cannot Update"), tr("缺少服务器地址，无法下载更新包。", "Server URL is missing."), walk.MsgBoxOK|walk.MsgBoxIconError)
			return
		}
		downloading = true
		setButtonEnabledIfChanged(view.updateBtn, false)
		setButtonTextIfChanged(view.laterBtn, tr("取消", "Cancel"))
		if view.progressRow != nil {
			view.progressRow.SetVisible(true)
			view.dlg.RequestLayout()
		}
		setLabelIfChanged(view.progressLabel, tr("正在连接服务器下载更新包…", "Downloading update package…"))
		if view.progressBar != nil {
			view.progressBar.SetProgress(0.03)
		}

		parent := a.ctx
		if parent == nil {
			parent = context.Background()
		}
		dlCtx, cancel := context.WithCancel(parent)
		dlMu.Lock()
		dlCancel = cancel
		dlMu.Unlock()

		apiCopy := *api
		go func() {
			defer func() {
				dlMu.Lock()
				dlCancel = nil
				dlMu.Unlock()
				cancel()
			}()
			var lastTick time.Time
			localPath, cleanup, err := updater.DownloadRelease(dlCtx, &apiCopy, rel, func(written, total int64) {
				now := time.Now()
				if now.Sub(lastTick) < 60*time.Millisecond && (total <= 0 || written < total) {
					return
				}
				lastTick = now
				ratio := 0.05
				if total > 0 {
					ratio = float64(written) / float64(total)
				}
				label := trf("正在下载 %s / %s (%.0f%%)…", "Downloading %s / %s (%.0f%%)…", formatTraffic(uint64(maxInt64(0, written))), formatTraffic(uint64(maxInt64(0, total))), ratio*100)
				if view.dlg != nil && !view.dlg.IsDisposed() {
					view.dlg.Synchronize(func() {
						setLabelIfChanged(view.progressLabel, label)
						if view.progressBar != nil {
							view.progressBar.SetProgress(ratio)
						}
					})
				}
			})
			if err != nil {
				if view.dlg != nil && !view.dlg.IsDisposed() {
					view.dlg.Synchronize(func() {
						downloading = false
						setButtonEnabledIfChanged(view.updateBtn, true)
						setButtonTextIfChanged(view.laterBtn, tr("稍后", "Later"))
						if errors.Is(err, context.Canceled) {
							setLabelIfChanged(view.progressLabel, tr("已取消下载。", "Download canceled."))
							if view.progressBar != nil {
								view.progressBar.SetProgress(0)
							}
							return
						}
						setLabelIfChanged(view.progressLabel, tr("下载或校验失败。", "Download or verification failed."))
						a.showAlertDialog(view.dlg, alertError, tr("下载客户端更新失败", "Client Update Download Failed"), clientui.ExplainLang(currentLang(), tr("下载更新", "Download update"), err).Message, err.Error())
					})
				}
				return
			}

			if view.dlg != nil && !view.dlg.IsDisposed() {
				view.dlg.Synchronize(func() {
					setLabelIfChanged(view.progressLabel, tr("校验通过，正在应用更新并重启…", "Verified. Applying update and restarting…"))
					if view.progressBar != nil {
						view.progressBar.SetProgress(1.0)
					}
					setButtonEnabledIfChanged(view.laterBtn, false)
				})
			}

			exePath, _ := os.Executable()
			applyErr := updater.ApplyUpdate(updater.ApplyOptions{
				Release:               rel,
				DownloadedPath:        localPath,
				CurrentExePath:        exePath,
				CurrentPID:            os.Getpid(),
				ShutdownApp:           a.shutdownForUpdate,
				ReleaseSingleInstance: a.releaseSingleInstance,
			})
			if applyErr != nil {
				if cleanup != nil {
					cleanup()
				}
				if view.dlg != nil && !view.dlg.IsDisposed() {
					view.dlg.Synchronize(func() {
						downloading = false
						setButtonEnabledIfChanged(view.updateBtn, true)
						setButtonEnabledIfChanged(view.laterBtn, true)
						setButtonTextIfChanged(view.laterBtn, tr("稍后", "Later"))
						setLabelIfChanged(view.progressLabel, tr("应用更新失败。", "Failed to apply update."))
						a.showAlertDialog(view.dlg, alertError, tr("应用客户端更新失败", "Apply Client Update Failed"), tr("未能启动更新程序，原有客户端已保留。", "Could not apply the update. Your existing client remains intact."), applyErr.Error())
					})
				}
				return
			}

			// Hand off cleanly so the waiting installer or restarted portable EXE takes over.
			if view.dlg != nil && !view.dlg.IsDisposed() {
				view.dlg.Synchronize(func() {
					a.explicitExit.Store(true)
					view.dlg.Accept()
					if a.window != nil && !a.window.IsDisposed() {
						_ = a.window.Close()
					}
				})
			}
			time.AfterFunc(800*time.Millisecond, func() {
				os.Exit(0)
			})
		}()
	}

	metaCard := roundView{
		Composite: Composite{
			Background: SolidColorBrush{Color: uiTableAlt},
			Layout:     VBox{Margins: Margins{Left: 14, Top: 10, Right: 14, Bottom: 10}, Spacing: 5},
			Children: []Widget{
				Composite{Background: SolidColorBrush{Color: uiTableAlt}, Layout: HBox{MarginsZero: true, Spacing: 10}, Children: []Widget{
					Label{Text: tr("当前版本", "Current"), TextColor: uiMuted, Font: uiFont(9, false), NoPrefix: true},
					Label{Text: formatVersionTag(res.CurrentVersion), TextColor: uiInk, Font: uiMonoFont(10, true), NoPrefix: true},
					Label{Text: "→", TextColor: uiMuted, Font: uiFont(10, true), NoPrefix: true},
					Label{Text: tr("目标版本", "New Version"), TextColor: uiMuted, Font: uiFont(9, false), NoPrefix: true},
					Label{Text: formatVersionTag(rel.Version), TextColor: uiBlue, Font: uiMonoFont(10, true), NoPrefix: true},
					HSpacer{},
				}},
				Composite{Background: SolidColorBrush{Color: uiTableAlt}, Layout: HBox{MarginsZero: true, Spacing: 12}, Children: []Widget{
					Label{Text: tr("更新包: ", "Package: ") + kindText, TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true},
					Label{Text: tr("大小: ", "Size: ") + formatTraffic(uint64(maxInt64(0, rel.Size))), TextColor: uiMuted, Font: uiFont(8, false), NoPrefix: true},
					Label{Text: "SHA-256: " + shaShort, TextColor: uiMuted, Font: uiMonoFont(8, false), NoPrefix: true, EllipsisMode: EllipsisEnd, StretchFactor: 1},
				}},
			},
		},
		fill:   uiTableAlt,
		radius: 10,
		border: borderColor(uiBorder),
		hud:    false,
	}

	err := (Dialog{
		AssignTo:      &view.dlg,
		Title:         title,
		Icon:          a.appIcon,
		Size:          Size{Width: 560, Height: 430},
		MinSize:       Size{Width: 500, Height: 380},
		Font:          uiFont(10, false),
		Background:    SolidColorBrush{Color: uiWhite},
		Layout:        VBox{MarginsZero: true, SpacingZero: true},
		CancelButton:  &view.laterBtn,
		DefaultButton: &view.updateBtn,
		Children: []Widget{
			Composite{
				StretchFactor: 1,
				Background:    SolidColorBrush{Color: uiWhite},
				Layout:        VBox{Margins: Margins{Left: 24, Top: 20, Right: 24, Bottom: 16}, Spacing: 12},
				Children: []Widget{
					Composite{Background: SolidColorBrush{Color: uiWhite}, Layout: HBox{MarginsZero: true, Spacing: 14, Alignment: AlignHNearVNear}, Children: []Widget{
						newAlertBadgeView(&view.badge, 40, level, func() walk.Color { return uiWhite }),
						Composite{StretchFactor: 1, Background: SolidColorBrush{Color: uiWhite}, Layout: VBox{MarginsZero: true, Spacing: 4}, Children: []Widget{
							newWrappedTextView(&view.titleBlock, title, uiFont(12, true), func() walk.Color { return uiInk }, func() walk.Color { return uiWhite }, 448, 2),
							newWrappedTextView(&view.subtitleBlock, subtitle, uiFont(9, false), func() walk.Color { return uiMuted }, func() walk.Color { return uiWhite }, 448, 3),
						}},
					}},
					metaCard,
					Label{Text: tr("更新说明", "Release Notes"), TextColor: uiMuted, Font: uiFont(9, true), NoPrefix: true},
					roundView{
						Composite: Composite{
							StretchFactor: 1,
							MinSize:       Size{Height: 110},
							Background:    SolidColorBrush{Color: uiTableAlt},
							Layout:        VBox{Margins: Margins{Left: 14, Top: 10, Right: 8, Bottom: 10}, SpacingZero: true},
							Children: []Widget{
								TextEdit{
									AssignTo:      &view.notesEdit,
									Text:          normalizeWinNewlines(notes),
									ReadOnly:      true,
									VScroll:       true,
									StretchFactor: 1,
									Font:          uiFont(9, false),
									TextColor:     uiInk,
									Background:    SolidColorBrush{Color: uiTableAlt},
								},
							},
						},
						fill:   uiTableAlt,
						radius: 10,
						border: borderColor(uiBorder),
					},
					Composite{
						AssignTo:   &view.progressRow,
						Visible:    false,
						Background: SolidColorBrush{Color: uiWhite},
						Layout:     VBox{MarginsZero: true, Spacing: 6},
						Children: []Widget{
							Label{AssignTo: &view.progressLabel, Text: "", TextColor: uiBlue, Font: uiFont(9, true), NoPrefix: true},
							newSmoothProgressBarView(&view.progressBar, 10, func() walk.Color { return uiWhite }),
						},
					},
				},
			},
			Composite{MinSize: Size{Height: 1}, MaxSize: Size{Height: 1}, Background: SolidColorBrush{Color: uiBorder}},
			Composite{
				MinSize:    Size{Height: 62},
				MaxSize:    Size{Height: 62},
				Background: SolidColorBrush{Color: uiSidebar},
				Layout:     HBox{Margins: Margins{Left: 24, Top: 14, Right: 24, Bottom: 14}, Spacing: 10},
				Children: []Widget{
					HSpacer{},
					actionButton(&view.laterBtn, tr("稍后", "Later"), false, 90, func() {
						if downloading {
							cancelDownload()
							return
						}
						view.dlg.Cancel()
					}),
					actionButton(&view.updateBtn, tr("立即下载并更新", "Download & Update Now"), true, 178, startDownload),
				},
			},
		},
	}).Create(owner)
	if err != nil {
		return nil, err
	}
	if view.notesEdit != nil {
		styleFramelessReadOnlyEdit(view.notesEdit)
	}
	view.dlg.Closing().Attach(func(canceled *bool, _ walk.CloseReason) {
		if downloading {
			cancelDownload()
		}
	})
	centerDialogOnStart(view.dlg, owner, 560, 440)
	view.dlg.Starting().Attach(func() {
		if view.dlg == nil || view.dlg.IsDisposed() {
			return
		}
		dpi := view.dlg.DPI()
		colW := view.dlg.ClientBoundsPixels().Width - walk.IntFrom96DPI(48+54, dpi)
		if colW > walk.IntFrom96DPI(240, dpi) {
			if view.titleBlock != nil {
				view.titleBlock.SyncHeightForWidth(colW)
			}
			if view.subtitleBlock != nil {
				view.subtitleBlock.SyncHeightForWidth(colW)
			}
			view.dlg.RequestLayout()
		}
		if view.notesEdit != nil && !view.notesEdit.IsDisposed() {
			view.notesEdit.SetTextSelection(0, 0)
		}
		if view.updateBtn != nil && !view.updateBtn.IsDisposed() {
			_ = view.updateBtn.SetFocus()
		}
	})
	return view, nil
}

func (a *desktop) showUpdateDialog(api *clientapi.Client, res updater.UpdateCheckResult) {
	if a == nil || a.window == nil || a.window.IsDisposed() || a.updateDialogOpen {
		return
	}
	a.updateDialogOpen = true
	defer func() { a.updateDialogOpen = false }()

	view, err := a.buildUpdateDialog(a.window, api, res)
	if err != nil {
		a.showError(tr("打开更新窗口", "Open update dialog"), err)
		return
	}
	defer view.dlg.Dispose()
	runThemedDialog(view.dlg)
}

func (a *desktop) shutdownForUpdate() {
	if a == nil {
		return
	}
	a.explicitExit.Store(true)
	a.shutdown()
	a.closePlugins()
	a.waitFRPClose()
	if a.engine != nil {
		_ = a.engine.Close()
		a.engine = nil
	}
	if a.membership.Network.ID != "" && a.api != nil && a.api.Token != "" {
		_ = a.announceOff()
	}
}
