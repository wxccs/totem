package ui

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/egoist/mygo"
	myui "github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/field"

	"github.com/wxccs/totem/internal/backup"
	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/vault"
	"github.com/wxccs/totem/internal/winauthimport"
)

// dataFlowKind distinguishes the import/export dialogs.
type dataFlowKind string

const (
	dataFlowWinAuth dataFlowKind = "winauth"
	dataFlowExport  dataFlowKind = "export"
	dataFlowImport  dataFlowKind = "import"
)

// dataFlowState is the shared password-prompt state of the import/export
// flows.
type dataFlowState struct {
	kind     dataFlowKind
	open     bool
	path     string
	password string
	confirm  string
	errorMsg string
	busy     bool
}

// viewDataFlowDialog renders the password dialog of a data flow.
func (a *App) viewDataFlowDialog(c *myui.Context) {
	if !a.dataFlow.open {
		return
	}
	flow := &a.dataFlow

	title := i18n.T("data.winAuth.title")
	hint := i18n.T("data.winAuth.hint")
	passwordLabel := i18n.T("data.winAuth.password")
	switch flow.kind {
	case dataFlowExport:
		title = i18n.T("data.export.title")
		hint = i18n.T("data.export.hint")
		passwordLabel = i18n.T("data.export.password")
	case dataFlowImport:
		title = i18n.T("data.import.title")
		hint = i18n.T("data.import.hint")
		passwordLabel = i18n.T("data.import.password")
	}

	feedback.Modal(c, &flow.open, feedback.ModalProps{
		Title: title, Width: 440, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			display.Text(c, hint, display.TextProps{
				Type: display.TextSecondary, FontSize: 12,
			})
			field.InputPassword(c, &flow.password, field.InputProps{Placeholder: passwordLabel}).
				OnSubmit(func() {
					if !flow.busy {
						a.submitDataFlow()
					}
				})
			if flow.kind == dataFlowExport {
				field.InputPassword(c, &flow.confirm, field.InputProps{
					Placeholder: i18n.T("data.export.confirm"),
				}).OnSubmit(func() {
					if !flow.busy {
						a.submitDataFlow()
					}
				})
			}
			if flow.errorMsg != "" {
				feedback.Alert(c, flow.errorMsg, feedback.AlertProps{Type: feedback.Error})
			}
			myui.Row(c).Gap(8).Justify(myui.End).Children(func() {
				if action.Button(c, i18n.T("common.cancel"), action.ButtonProps{}).Clicked() {
					flow.open = false
				}
				if action.Button(c, i18n.T("common.ok"), action.ButtonProps{Variant: action.Primary}).Clicked() && !flow.busy {
					a.submitDataFlow()
				}
			})
		})
	})
	if !flow.open {
		a.dataFlow = dataFlowState{}
	}
}

// submitDataFlow validates the password and starts the flow in the
// background.
func (a *App) submitDataFlow() {
	flow := &a.dataFlow
	flow.errorMsg = ""

	switch flow.kind {
	case dataFlowExport:
		if len([]rune(flow.password)) < 8 {
			flow.errorMsg = i18n.T("data.export.tooShort")
			return
		}
		if flow.password != flow.confirm {
			flow.errorMsg = i18n.T("data.export.mismatch")
			return
		}
	}

	flow.busy = true
	path := flow.path
	password := flow.password
	kind := flow.kind

	go func() {
		switch kind {
		case dataFlowWinAuth:
			result, err := winauthimport.ImportFile(path, winauthimport.Options{Password: password})
			a.bgResults <- func() {
				a.finishWinAuthImport(result, err)
			}
		case dataFlowExport:
			err := exportBackupFile(a.vaultPath, a.settingsPath, path, password)
			a.bgResults <- func() {
				a.dataFlow.busy = false
				if err != nil {
					a.dataFlow.errorMsg = i18n.Errorf(err)
					return
				}
				a.dataFlow = dataFlowState{}
				a.updateBanner = i18n.Format("data.export.done", map[string]string{
					"path": path,
				})
			}
		case dataFlowImport:
			archive, err := readBackupFile(path, password)
			a.bgResults <- func() {
				a.finishBackupImport(archive, err)
			}
		}
	}()
}

// finishWinAuthImport merges an imported WinAuth result on the main thread.
func (a *App) finishWinAuthImport(result *winauthimport.Result, err error) {
	flow := &a.dataFlow
	flow.busy = false
	if err != nil {
		switch {
		case errors.Is(err, winauthimport.ErrWrongPassword):
			flow.errorMsg = i18n.T("data.winAuth.wrongPassword")
		default:
			flow.errorMsg = i18n.Errorf(err)
		}
		return
	}
	if a.vault == nil {
		flow.errorMsg = i18n.Errorf(errors.New("vault is locked"))
		return
	}

	merged, added, renamed := winauthimport.MergeIntoVault(a.vault, result.Authenticators, time.Now())
	a.vault = merged
	a.saveVault()

	flow.open = false
	message := i18n.Format("data.winAuth.done", map[string]string{
		"added":   strconv.Itoa(added),
		"skipped": strconv.Itoa(len(result.Warnings)),
	})
	if renamed > 0 {
		message += " " + i18n.Format("data.winAuth.renamed", map[string]string{
			"renamed": strconv.Itoa(renamed),
		})
	}
	a.updateBanner = message
	a.dataFlow = dataFlowState{}
}

// finishBackupImport replaces the vault and settings from an archive.
func (a *App) finishBackupImport(archive *backup.Archive, err error) {
	flow := &a.dataFlow
	flow.busy = false
	if err != nil {
		flow.errorMsg = i18n.Errorf(err)
		return
	}
	if applyErr := a.applyBackupArchive(archive); applyErr != nil {
		flow.errorMsg = i18n.Errorf(applyErr)
		return
	}
	a.dataFlow = dataFlowState{}
	a.updateBanner = i18n.T("data.import.done")
}

// startWinAuthImport asks for a WinAuth XML file.
func (a *App) startWinAuthImport() {
	a.settingsOpen = false
	a.chooseOpenFile("WinAuth export", []string{"xml"}, func(path string) {
		a.dataFlow = dataFlowState{kind: dataFlowWinAuth, open: true, path: path}
	})
}

// startBackupExport asks where to write the backup.
func (a *App) startBackupExport() {
	a.settingsOpen = false
	a.chooseSaveFile("totem-backup.zip", []mygo.FileFilter{
		{Name: "totem backup", Extensions: []string{"zip"}},
	}, func(path string) {
		if filepath.Ext(path) == "" {
			path += ".zip"
		}
		a.dataFlow = dataFlowState{kind: dataFlowExport, open: true, path: path}
	})
}

// startBackupImport asks for a backup archive.
func (a *App) startBackupImport() {
	a.settingsOpen = false
	a.chooseOpenFile("totem backup", []string{"zip"}, func(path string) {
		a.dataFlow = dataFlowState{kind: dataFlowImport, open: true, path: path}
	})
}

// chooseOpenFile opens a native file picker off the main thread.
func (a *App) chooseOpenFile(title string, extensions []string, then func(path string)) {
	go func() {
		paths, err := mygo.Dialog.Open(mygo.OpenDialogOptions{
			Title: title,
			Filters: []mygo.FileFilter{
				{Name: title, Extensions: extensions},
			},
		})
		a.bgResults <- func() {
			if err != nil {
				a.errorBanner = i18n.Errorf(err)
				return
			}
			if len(paths) == 0 {
				return
			}
			then(paths[0])
		}
	}()
}

// chooseSaveFile opens a native save dialog off the main thread.
func (a *App) chooseSaveFile(defaultName string, filters []mygo.FileFilter, then func(path string)) {
	go func() {
		path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Title:       i18n.T("data.export.title"),
			DefaultPath: defaultName,
			Filters:     filters,
		})
		a.bgResults <- func() {
			if err != nil {
				a.errorBanner = i18n.Errorf(err)
				return
			}
			if path == "" {
				return
			}
			then(path)
		}
	}()
}

// exportBackupFile writes the current vault and settings into an encrypted
// archive.
func exportBackupFile(vaultPath, settingsPath, outPath, password string) error {
	vaultData, err := os.ReadFile(vaultPath)
	if err != nil {
		return err
	}
	settingsData, err := os.ReadFile(settingsPath)
	if err != nil {
		return err
	}

	var buffer bytes.Buffer
	if err := backup.Export(&buffer, vaultData, settingsData, password, time.Now()); err != nil {
		return err
	}
	tempPath := outPath + ".tmp"
	if err := os.WriteFile(tempPath, buffer.Bytes(), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tempPath, outPath); err != nil {
		_ = os.Remove(tempPath)
		return err
	}
	return nil
}

// readBackupFile decodes an archive from disk.
func readBackupFile(path, password string) (*backup.Archive, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	return backup.Import(file, info.Size(), password)
}

// applyBackupArchive replaces the vault and settings, keeping safety copies
// of the previous files, then locks the app until the imported vault is
// unlocked with its own password.
func (a *App) applyBackupArchive(archive *backup.Archive) error {
	stamp := time.Now().UTC().Format("20060102-150405")
	if data, err := os.ReadFile(a.vaultPath); err == nil {
		_ = os.WriteFile(a.vaultPath+".pre-import-"+stamp, data, 0o600)
	}
	if data, err := os.ReadFile(a.settingsPath); err == nil {
		_ = os.WriteFile(a.settingsPath+".pre-import-"+stamp, data, 0o600)
	}

	if err := vault.SaveAtomic(a.vaultPath, archive.Vault); err != nil {
		return err
	}
	if err := os.WriteFile(a.settingsPath, archive.Settings, 0o600); err != nil {
		return err
	}
	loaded, err := settings.Load(a.settingsPath)
	if err != nil {
		return err
	}

	a.settings = *loaded
	applyLanguage(a.settings.Language)
	if !a.headless {
		applyThemeSource(a.settings.Theme)
		applyAppLocale(a.settings.Language)
		a.refreshTray()
		if a.window != nil {
			a.window.SetAlwaysOnTop(a.settings.AlwaysOnTop)
		}
	}

	a.vault = nil
	a.vaultPassword = ""
	a.model = nil
	a.phase = phaseLocked
	a.startupOpen = true
	a.startupPassword = ""
	a.startupConfirm = ""
	a.startupError = ""
	return nil
}
