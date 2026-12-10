// Package ui assembles the Lobe MyGo interface for totem.
package ui

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/egoist/mygo"
	myui "github.com/egoist/mygo/ui"
	"github.com/lobehub/lobe-mygo/pkg/action"
	"github.com/lobehub/lobe-mygo/pkg/display"
	"github.com/lobehub/lobe-mygo/pkg/feedback"
	"github.com/lobehub/lobe-mygo/pkg/field"
	"github.com/lobehub/lobe-mygo/pkg/layout"
	"github.com/lobehub/lobe-mygo/pkg/lucide"
	"github.com/lobehub/lobe-mygo/pkg/overlay"
	"github.com/lobehub/lobe-mygo/pkg/theme"

	"github.com/wxccs/totem/assets"
	"github.com/wxccs/totem/internal/crypto"
	"github.com/wxccs/totem/internal/i18n"
	"github.com/wxccs/totem/internal/logging"
	"github.com/wxccs/totem/internal/platform/autostart"
	platformhotkey "github.com/wxccs/totem/internal/platform/hotkey"
	"github.com/wxccs/totem/internal/platform/singleinstance"
	"github.com/wxccs/totem/internal/secret"
	"github.com/wxccs/totem/internal/settings"
	"github.com/wxccs/totem/internal/steam"
	"github.com/wxccs/totem/internal/ui/listrow"
	"github.com/wxccs/totem/internal/vault"
)

const (
	phaseLocked = iota
	phaseCreate
	phaseReady
)

// Config carries the startup options for the native UI.
type Config struct {
	Logger     *slog.Logger
	ConfigPath string
	Minimize   bool
	Version    string
	Commit     string
	BuildTime  string
	BuildEnv   string
}

// trayIcon is the subset of mygo.Tray the app drives, so tests can stand
// in for the native icon.
type trayIcon interface {
	Destroy()
	SetMenu(*mygo.Menu)
	OnClick(func()) func()
}

// App holds the UI state that lives between frames.
type App struct {
	logger       *slog.Logger
	settingsPath string
	vaultPath    string
	settings     settings.Settings

	vault         *vault.Vault
	vaultPassword string
	model         *listrow.Model

	phase                                         int
	startupOpen                                   bool
	startupPassword, startupConfirm, startupError string

	query     string
	modeIndex int

	wizard        wizardState
	settingsOpen  bool
	settingsDraft settings.Settings

	secretOpen bool
	secretAuth *vault.Authenticator

	lockOpen      bool
	lockAuth      *vault.Authenticator
	lockUnlocking bool
	lockCopyAfter bool
	lockPassword  string
	lockError     string

	editOpen   bool
	editAuth   *vault.Authenticator
	editName   string
	editIssuer string
	editIcon   string
	editCustom string
	editError  string

	deleteOpen bool
	deleteAuth *vault.Authenticator

	infoOpen bool
	infoAuth *vault.Authenticator

	window      *mygo.Window
	windowState settings.Window
	tray        trayIcon
	hotkeys     *platformhotkey.Manager

	dataFlow     dataFlowState
	dataMenuOpen bool
	addMenuOpen  bool

	otpLinkOpen  bool
	otpLink      string
	otpLinkError string

	enroll steamEnrollState

	// steamClientFactory lets tests replace the Steam client the
	// enrollment flow talks to.
	steamClientFactory func() *steam.Client

	otpAuthExportOpen  bool
	otpAuthExportPath  string
	otpAuthExportError string

	steamDlg      steamDialogState
	steamClient   *steam.Client
	bgResults     chan func()
	steamPollers  map[string]*steam.Poller
	steamPollStop chan struct{}

	hotkeyOpen   bool
	hotkeyAuth   *vault.Authenticator
	hotkeyValue  string
	hotkeyAction string
	hotkeyError  string

	version   string
	commit    string
	buildTime string
	buildEnv  string
	aboutOpen bool

	now            time.Time
	lastAutoCode   map[string]string
	lockedPayloads map[string]*vault.LockedPayload
	errorBanner    string
	updateBanner   string

	// headless skips side effects that need the running MyGo app loop
	// (theme, tray, autostart, application locale) in unit tests.
	headless bool
}

// Run opens the totem window and runs the application loop.
func Run(cfg Config) error {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	const fn = "internal.ui.Run"
	log := logging.WithFn(logger, fn)

	settingsPath, vaultPath, err := settings.ResolvePaths(cfg.ConfigPath)
	if err != nil {
		return err
	}

	loaded, err := settings.Load(settingsPath)
	if err != nil {
		return err
	}
	// The system languages are read once the app loop runs; "system" starts
	// in English and switches in WhenReady.
	applyLanguage(startupLanguage(loaded.Language))
	applyThemeSource(loaded.Theme)

	app := &App{
		logger:         logger,
		settingsPath:   settingsPath,
		vaultPath:      vaultPath,
		settings:       *loaded,
		phase:          phaseCreate,
		lastAutoCode:   map[string]string{},
		lockedPayloads: map[string]*vault.LockedPayload{},
		bgResults:      make(chan func(), 32),
		version:        defaultString(cfg.Version, "dev"),
		commit:         defaultString(cfg.Commit, "unknown"),
		buildTime:      defaultString(cfg.BuildTime, "unknown"),
		buildEnv:       defaultString(cfg.BuildEnv, "unknown"),
		steamPollers:   map[string]*steam.Poller{},
		steamPollStop:  make(chan struct{}),
	}
	if _, err := os.Stat(vaultPath); err == nil {
		app.phase = phaseLocked
	}
	app.startupOpen = true

	// The window geometry is machine-local: settings.window holds one
	// entry per machine, keyed by the operating system's machine id.
	app.windowState = app.settings.Windows[settings.MachineID()]

	if loaded.UpdateCheck.Enabled && cfg.Version != "" && cfg.Version != "dev" {
		go app.checkUpdates(cfg.Version)
	}

	configDir := filepath.Dir(settingsPath)
	instance, running, instanceErr := singleinstance.Acquire(configDir)
	if instanceErr != nil {
		log.Warn("single-instance lock unavailable", "error", instanceErr)
	} else if running {
		log.Info("another totem instance is running; show request sent")
		return nil
	}
	if loaded.Autostart {
		if executable, err := os.Executable(); err == nil {
			if err := autostart.SetEnabled(true, executable); err != nil {
				log.Warn("applying autostart failed", "error", err)
			}
		}
	}

	registerUIFonts(logger)

	width, height, maximized := initialWindowSize(app.windowState)
	position := initialWindowPosition(app.windowState)

	mygo.App.WhenReady(func() {
		applyLanguage(app.resolvedLanguage())
		applyAppLocale(app.settings.Language)
		window := mygo.NewWindow(mygo.WindowOptions{
			Title:     windowTitle(app.version),
			Width:     width,
			Height:    height,
			MinWidth:  minWindowWidth,
			MinHeight: minWindowHeight,
			Maximized: maximized,
			Position:  position,
			Content:   myui.View(app.view),
		})
		app.window = window
		if icon := assets.AppIcon(); len(icon) > 0 {
			if err := window.SetIcon(icon); err != nil {
				log.Warn("applying the window icon failed", "error", err)
			}
		}
		app.hotkeys = platformhotkey.NewManager()
		window.SetAlwaysOnTop(app.settings.AlwaysOnTop)
		app.trackWindowSize(window)
		window.OnClose(func(event *mygo.CloseEvent) {
			app.persistWindowSize(window)
			if app.settings.TrayEnabled && app.settings.CloseToTray {
				event.PreventDefault()
				window.Hide()
			}
		})
		mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) {
			app.persistWindowSize(window)
		})
		if instance != nil {
			go func() {
				for range instance.ShowRequests() {
					window.Show()
					window.Focus()
				}
			}()
		}
		app.refreshTray()
		go app.clock(window)
	})

	log.Info("starting totem UI", "settings", settingsPath, "vault", vaultPath)
	err = mygo.App.Run()
	if instance != nil {
		_ = instance.Close()
	}
	return err
}

// clock invalidates the window twice per second so codes and countdowns
// stay current.
func (a *App) clock(window *mygo.Window) {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
		window.Invalidate()
	}
}

// windowTitle names the main window with the build version.
func windowTitle(version string) string {
	return "Totem " + version
}

// startupLanguage picks the translation catalog to load before the app
// loop can read the system languages; "system" starts in English and
// resolves in WhenReady.
func startupLanguage(language string) string {
	if language == "system" {
		return "en"
	}
	return language
}

// resolvedLanguage maps the "system" setting to the catalog that matches
// the operating system's preferred languages. It needs the running app
// loop, so headless tests keep English.
func (a *App) resolvedLanguage() string {
	if a.settings.Language != "system" {
		return a.settings.Language
	}
	if a.headless {
		return i18n.ResolvePreferred(nil)
	}
	return i18n.ResolvePreferred(mygo.App.PreferredLanguages())
}

// applyLanguage switches the active translation catalog.
func applyLanguage(language string) {
	i18n.SetLanguage(language)
}

// applyAppLocale tells MyGo the interface language so it lays native UI out
// in the language's direction (right to left for Arabic and Urdu), and
// which language its own controls and menus use. "system" lets MyGo follow
// the system languages. It must run on the running app's main thread, never
// in headless tests.
func applyAppLocale(language string) {
	if language == "system" {
		mygo.App.SetLocale("")
		return
	}
	mygo.App.SetLocale(language)
}

// applyThemeSource applies the persisted theme preference.
func applyThemeSource(value string) {
	switch value {
	case "light":
		mygo.Theme.SetSource(mygo.ThemeLight)
	case "dark":
		mygo.Theme.SetSource(mygo.ThemeDark)
	default:
		mygo.Theme.SetSource(mygo.ThemeSystem)
	}
}

// view builds one frame of the interface.
func (a *App) view(c *myui.Context) {
	theme.Apply(c)
	applyUIFont(c)
	a.now = time.Now()
	if a.phase == phaseReady {
		a.tick()
	}

	tk := theme.TokensOf(c)
	root := myui.Column(c).Fill().Background(tk.BgLayout)
	root.OnShortcut(0, myui.KeyEscape, func() {
		a.query = ""
		if a.model != nil {
			a.model.ClearSearch()
		}
	})

	if a.phase != phaseReady {
		root.Children(func() { a.viewStartup(c) })
		return
	}

	root.Children(func() {
		a.viewTopBar(c)
		if a.errorBanner != "" {
			closed := false
			feedback.Alert(c, a.errorBanner, feedback.AlertProps{
				Type: feedback.Error, Closed: &closed,
			})
			if closed {
				a.errorBanner = ""
			}
		}
		if a.updateBanner != "" {
			closed := false
			feedback.Alert(c, a.updateBanner, feedback.AlertProps{
				Type: feedback.Info, Closed: &closed,
			})
			if closed {
				a.updateBanner = ""
			}
		}
		layout.ScrollArea(c, layout.ScrollAreaProps{Fade: true}, func() {
			myui.Column(c).FillWidth().Padding(16).Gap(8).Children(func() {
				if len(a.vault.Authenticators) == 0 {
					a.viewEmpty(c)
					return
				}
				a.viewRows(c)
			})
		}).FillWidth().Grow(1)
		a.viewBottomBar(c)
	})

	a.viewWizard(c)
	a.viewSettings(c)
	a.viewSecretDialog(c)
	a.viewLockDialog(c)
	a.viewEditDialog(c)
	a.viewDeleteDialog(c)
	a.viewInfoDialog(c)
	a.viewHotkeyDialog(c)
	a.viewSteamDialog(c)
	a.viewSteamEnroll(c)
	a.viewOtpAuthLink(c)
	a.viewDataFlowDialog(c)
	a.viewOtpAuthExportDialog(c)
	a.viewAbout(c)
}

// viewStartup renders the vault unlock or creation modal.
func (a *App) viewStartup(c *myui.Context) {
	title := i18n.T("vault.unlock.title")
	submit := i18n.T("vault.unlock.submit")
	passwordLabel := i18n.T("vault.unlock.password")
	if a.phase == phaseCreate {
		title = i18n.T("vault.create.title")
		submit = i18n.T("vault.create.submit")
		passwordLabel = i18n.T("vault.create.password")
	}

	feedback.Modal(c, &a.startupOpen, feedback.ModalProps{
		Title: title, Width: 420, NoFooter: true,
	}, func() {
		myui.Column(c).Gap(12).Children(func() {
			field.InputPassword(c, &a.startupPassword, field.InputProps{Placeholder: passwordLabel}).
				OnSubmit(a.submitStartup)
			if a.phase == phaseCreate {
				field.InputPassword(c, &a.startupConfirm, field.InputProps{
					Placeholder: i18n.T("vault.create.confirm"),
				}).OnSubmit(a.submitStartup)
			}
			if a.startupError != "" {
				feedback.Alert(c, a.startupError, feedback.AlertProps{Type: feedback.Error})
			}
			if action.Button(c, submit, action.ButtonProps{Variant: action.Primary}).Clicked() {
				a.submitStartup()
			}
		})
	})

	if !a.startupOpen && a.phase != phaseReady {
		mygo.App.Quit()
	}
}

// submitStartup unlocks or creates the vault.
func (a *App) submitStartup() {
	a.startupError = ""
	if a.phase == phaseLocked {
		loaded, err := vault.LoadFile(a.vaultPath, a.startupPassword)
		if err != nil {
			a.startupError = i18n.T("vault.unlock.wrong")
			return
		}
		a.vault = loaded
		a.vaultPassword = a.startupPassword
		a.enterReady()
		return
	}

	if a.startupPassword == "" {
		a.startupError = i18n.T("vault.create.empty")
		return
	}
	if a.startupPassword != a.startupConfirm {
		a.startupError = i18n.T("vault.create.mismatch")
		return
	}

	fresh := &vault.Vault{
		Version: 1, UpdatedAt: time.Now().UTC(), Authenticators: []*vault.Authenticator{},
	}
	if err := vault.SaveFile(a.vaultPath, fresh, a.startupPassword, crypto.DefaultArgon2Params()); err != nil {
		a.startupError = i18n.Errorf(err)
		return
	}
	a.vault = fresh
	a.vaultPassword = a.startupPassword
	a.enterReady()
}

// enterReady switches to the main interface and builds the list model.
func (a *App) enterReady() {
	a.phase = phaseReady
	a.startupOpen = false
	a.startupPassword = ""
	a.startupConfirm = ""
	a.startupError = ""

	collapsed := map[secret.Type]bool{}
	for _, name := range a.settings.CollapsedTypes {
		collapsed[secret.Type(name)] = true
	}
	mode := listrow.ViewFlat
	if a.settings.ViewMode == "grouped" {
		mode = listrow.ViewGrouped
		a.modeIndex = 1
	}
	a.model = listrow.New(a.vault.Authenticators, mode, collapsed)
	a.query = ""
	a.applyHotkeys()
	// The tray icon is created before the vault password is entered, so its
	// menu must be rebuilt now that it can list the authenticators.
	a.refreshTray()
}

// viewTopBar renders the title, search and view switch.
func (a *App) viewTopBar(c *myui.Context) {
	tk := theme.TokensOf(c)
	myui.Row(c).PaddingX(chromePaddingX).PaddingY(12).Gap(6).AlignItems(myui.Center).
		BorderColor(tk.Border).BorderStyle(myui.BorderSolid).BorderWidth(0, 0, 1, 0).
		Children(func() {
			display.Text(c, i18n.T("app.title"), display.TextProps{FontSize: 22, Strong: true})
			field.SearchBar(c, &a.query, field.SearchBarProps{
				Placeholder: i18n.T("search.placeholder"),
				ShortKey:    "mod+f",
				Size:        theme.Middle,
			}).MinWidth(searchBarWidth).MaxWidth(searchBarMaxWidth).Grow(1)
			a.model.SetQuery(a.query)

			contentWidth, _ := c.Size()
			labelMax := (contentWidth*chromeViewSwitchMaxFraction - chromeViewSwitchOverhead) / 2
			segmentedFont := myui.Font{Size: 12, Weight: 500}

			myui.Spacer(c)

			action.Segmented(c, &a.modeIndex,
				[]string{
					fitLabel(i18n.T("view.flat"), segmentedFont, labelMax),
					fitLabel(i18n.T("view.grouped"), segmentedFont, labelMax),
				},
				action.SegmentedProps{Size: theme.Small})

			mode := listrow.ViewFlat
			if a.modeIndex == 1 {
				mode = listrow.ViewGrouped
			}
			if a.model.Mode() != mode {
				a.model.SetMode(mode)
				if mode == listrow.ViewGrouped {
					a.settings.ViewMode = "grouped"
				} else {
					a.settings.ViewMode = "flat"
				}
				a.saveSettings()
			}
		})
}

// viewBottomBar renders the add and data actions with the about and
// settings actions in the bottom right corner.
func (a *App) viewBottomBar(c *myui.Context) {
	tk := theme.TokensOf(c)
	myui.Row(c).PaddingX(chromePaddingX).PaddingY(12).Gap(6).AlignItems(myui.Center).
		BorderColor(tk.Border).BorderStyle(myui.BorderSolid).BorderWidth(1, 0, 0, 0).
		Children(func() {
			if key := overlay.DropdownMenu(c, &a.addMenuOpen, overlay.DropdownMenuProps{Items: []overlay.MenuItem{
				{Key: "wizard", Label: i18n.T("add.menu.wizard"), Icon: lucide.Plus()},
				{Key: "otpauth-link", Label: i18n.T("add.menu.otpAuthLink"), Icon: lucide.Link()},
				{Key: "steam", Label: i18n.T("add.menu.steam"), Icon: lucide.Gamepad2()},
			}}, func(t myui.Element) {
				action.StyleButton(c, t, i18n.T("app.add"), action.ButtonProps{Variant: action.Primary})
			}); key != "" {
				switch key {
				case "wizard":
					a.openWizard()
				case "otpauth-link":
					a.openOtpAuthLink()
				case "steam":
					a.openSteamEnrollment()
				}
			}
			if key := overlay.DropdownMenu(c, &a.dataMenuOpen, overlay.DropdownMenuProps{Items: []overlay.MenuItem{
				{Key: "winauth", Label: i18n.T("data.importWinAuth"), Icon: lucide.Import()},
				{Key: "import-otpauth", Label: i18n.T("data.importOtpAuth"), Icon: lucide.Download()},
				{Key: "export-otpauth", Label: i18n.T("data.exportOtpAuth"), Icon: lucide.Upload()},
				{Divider: true},
				{Key: "export", Label: i18n.T("data.exportBackup"), Icon: lucide.Upload()},
				{Key: "import", Label: i18n.T("data.importBackup"), Icon: lucide.Download()},
			}}, func(t myui.Element) {
				contentWidth, _ := c.Size()
				labelMax := contentWidth*chromeDataButtonMaxFraction - chromeDataButtonChrome
				action.StyleButton(c, t, fitLabel(i18n.T("data.menu"), myui.Font{Size: 13, Weight: 500}, labelMax),
					action.ButtonProps{})
			}); key != "" {
				switch key {
				case "winauth":
					a.startWinAuthImport()
				case "import-otpauth":
					a.startOtpAuthImport()
				case "export-otpauth":
					a.startOtpAuthExport()
				case "export":
					a.startBackupExport()
				case "import":
					a.startBackupImport()
				}
			}

			myui.Spacer(c)

			if action.ActionIcon(c, lucide.Info(), action.ActionIconProps{
				Title: i18n.T("about.title"),
			}).Clicked() {
				a.aboutOpen = true
			}
			if action.ActionIcon(c, lucide.Settings(), action.ActionIconProps{
				Title: i18n.T("app.settings"),
			}).Clicked() {
				a.openSettings()
			}
		})
}

// viewEmpty renders the empty state with an add action and a WinAuth hint.
func (a *App) viewEmpty(c *myui.Context) {
	myui.Column(c).FillWidth().Padding(40).Gap(16).AlignItems(myui.Center).Children(func() {
		display.Empty(c, display.EmptyProps{
			Icon:        lucide.KeyRound(),
			Title:       i18n.T("app.empty.title"),
			Description: i18n.T("app.empty.description"),
			Action: func() {
				if action.Button(c, i18n.T("app.empty.add"), action.ButtonProps{Variant: action.Primary}).Clicked() {
					a.openWizard()
				}
			},
		})
		layout.GuideCard(c, layout.GuideCardProps{
			Title: i18n.T("app.guide.title"), Desc: i18n.T("wizard.compat"), NoClose: true,
		})
	})
}

// viewRows renders either the flat/search list or the grouped accordion.
func (a *App) viewRows(c *myui.Context) {
	if a.model.SearchActive() {
		for _, auth := range a.model.Visible() {
			a.viewRow(c, auth)
		}
		return
	}
	if a.model.Mode() == listrow.ViewFlat {
		a.viewSortableRows(c, a.model.Visible())
		return
	}

	groups := a.model.Groups()
	open := map[string]bool{}
	items := make([]display.AccordionItem, 0, len(groups))
	for _, group := range groups {
		key := string(group.Type)
		open[key] = !a.model.IsCollapsed(group.Type)
		items = append(items, display.AccordionItem{
			Key:   key,
			Title: fmt.Sprintf("%s (%d)", typeLabel(group.Type), len(group.Items)),
		})
	}

	display.Accordion(c, open, display.AccordionProps{Items: items, Gap: 8}, func(key string) {
		for _, group := range groups {
			if string(group.Type) == key {
				a.viewSortableRows(c, group.Items)
			}
		}
	})

	for _, group := range groups {
		collapsed := !open[string(group.Type)]
		if a.model.IsCollapsed(group.Type) != collapsed {
			a.model.SetCollapsed(group.Type, collapsed)
			a.persistCollapsed()
		}
	}
}

// viewSortableRows renders rows with drag-to-reorder and persists the new
// order values.
func (a *App) viewSortableRows(c *myui.Context, items []*vault.Authenticator) {
	ordered := append([]*vault.Authenticator(nil), items...)

	layout.SortableList(c, &ordered,
		func(auth *vault.Authenticator) string { return auth.ID },
		layout.SortableListProps{Gap: 8},
		func(auth *vault.Authenticator, handle func()) {
			a.viewRowWithHandle(c, auth, handle)
		})

	if !sameOrder(ordered, items) {
		slots := make([]int, len(items))
		for index, auth := range items {
			slots[index] = auth.Order
		}
		sort.Ints(slots)
		for index, auth := range ordered {
			auth.Order = slots[index]
			auth.UpdatedAt = a.now
		}
		a.saveVault()
	}
}

// sameOrder reports whether two slices contain the same authenticator
// pointers in the same sequence.
func sameOrder(left, right []*vault.Authenticator) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// persistCollapsed stores the collapsed groups in settings.
func (a *App) persistCollapsed() {
	types := a.model.CollapsedTypes()
	names := make([]string, 0, len(types))
	for _, typ := range types {
		names = append(names, string(typ))
	}
	a.settings.CollapsedTypes = names
	a.saveSettings()
}

// saveSettings writes settings.json. This machine's window entry is
// overlaid on the entries other machines saved, so concurrent saves from a
// shared portable folder do not roll each other back.
func (a *App) saveSettings() {
	machine := settings.MachineID()
	a.settings.Windows[machine] = a.windowState
	persisted := a.settings
	persisted.Windows = settings.MergeWindowStates(a.settingsPath, a.settings.Windows, machine)
	if err := settings.Save(a.settingsPath, &persisted); err != nil {
		a.errorBanner = i18n.Errorf(err)
	}
}

// openSettings copies the settings for editing in the modal.
func (a *App) openSettings() {
	a.settingsDraft = a.settings
	a.settingsOpen = true
}

// saveVault persists the vault, re-locking any currently open unlock
// windows so plaintext secrets never reach disk.
func (a *App) saveVault() {
	if a.vault == nil {
		return
	}
	for _, auth := range a.vault.Authenticators {
		payload, ok := a.lockedPayloads[auth.ID]
		if !ok {
			continue
		}
		auth.Secret = nil
		auth.Extras = vault.Extras{}
		auth.Locked = true
		auth.LockedPayload = payload
		delete(a.lockedPayloads, auth.ID)
	}
	if a.model != nil {
		a.model.SetItems(a.vault.Authenticators)
	}

	if err := vault.SaveFile(a.vaultPath, a.vault, a.vaultPassword, crypto.DefaultArgon2Params()); err != nil {
		a.errorBanner = i18n.Errorf(err)
	}
	if a.tray != nil {
		a.tray.SetMenu(a.trayMenu())
	}
	a.applyHotkeys()
}

// tick advances time-dependent state: applies background Steam results,
// re-locks expired authenticators and copies new codes for authenticators
// with Copy on New Code enabled.
func (a *App) tick() {
	if a.bgResults != nil {
	drain:
		for {
			select {
			case apply := <-a.bgResults:
				apply()
			default:
				break drain
			}
		}
	}
	for _, auth := range a.model.Expire(a.now) {
		payload, ok := a.lockedPayloads[auth.ID]
		if !ok {
			continue
		}
		auth.Secret = nil
		auth.Extras = vault.Extras{}
		auth.Locked = true
		auth.LockedPayload = payload
		delete(a.lockedPayloads, auth.ID)
		a.saveVault()
	}

	a.steamPollTick()

	for _, auth := range a.vault.Authenticators {
		if auth.Locked || auth.Pending || !auth.AutoRefresh || !auth.CopyOnCode || auth.Type != secret.TypeTOTP {
			continue
		}
		code, err := a.codeFor(auth, a.now)
		if err != nil {
			continue
		}
		if previous, ok := a.lastAutoCode[auth.ID]; ok && previous != code {
			mygo.Clipboard.WriteText(code)
		}
		a.lastAutoCode[auth.ID] = code
	}
}
