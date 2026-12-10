# Architecture Decision Records

Decisions that are locked, plus choices made where the master prompt was
silent. New entries append to the "Resolved decisions" section.

## 1. Locked product decisions (no further discussion)

| Decision point | Conclusion |
|---|---|
| Configuration storage | **New vault format** (`vault.md`) + **one-shot WinAuth importer** (`winauth-import.md`); the original format is never read or written |
| Tray | A license-safe library: prefer `fyne.io/systray` (BSD-3, standalone module, does not pull in all of Fyne); fallback `getlantern/systray` (MIT). **Verify the license before importing**; if neither fits the allow-list, report to the user |
| Global hotkeys | **Only two actions**: copy to clipboard, system notification. No keyboard injection, no advanced scripting |
| Online enrollment | **No server-side registration of any kind** (Battle.net enroll/restore, Steam enroll, Trion enroll are all excluded). Local generation + import of existing data only |
| Steam trade confirmations | **Full replication**: login, session keep-alive, confirmation list, accept/deny individually, polling, auto-confirm (`steam.md`) |
| UI style | Completely redrawn with **Lobe MyGo design language**, not imitating Metro looks; interaction semantics preserved from WinAuth's mature design (`ui.md`) |
| i18n | en (baseline) + zh-CN + top 10 most-spoken languages (Ethnologue basis, excluding en/zh): **es, hi, ar, fr, bn, pt, ru, ur, id, de** — 12 locales total (`i18n.md`) |
| Zero-difference type merges | Microsoft / Guild Wars 2 / Okta Verify use exactly the Google Authenticator algorithm, so **no separate types**: generic TOTP + issuer presets in the add wizard + compatibility documentation (`otp.md`) |
| Project name | **totem** |
| AGENTS/CLAUDE | The repository root must contain AGENTS.md (full mandatory constraints) and CLAUDE.md (reference to AGENTS.md only), per appendices A/B of the master prompt |
| **New UI requirement** | The interface must support **search** and **grouping/collapsing by type** (`ui.md`) |

## 2. Dependency allow-list (verify every license before import)

| Purpose | Preferred library | Expected license (must be verified) |
|---|---|---|
| CLI | spf13/cobra | Apache-2.0 |
| Application settings | spf13/viper | MIT |
| Argon2id / Blowfish / PBKDF2 | golang.org/x/crypto | BSD-3 |
| Tray | fyne.io/systray (fallback getlantern/systray) | BSD-3 / MIT |
| System notifications | gen2brain/beeep | MIT |
| Global hotkeys | golang.design/x/hotkey | MIT |
| Platform keyring | zalando/go-keyring | MIT |
| QR generation | skip2/go-qrcode | MIT |
| QR decoding (images) | makiuchi-d/gozxing | MIT |
| Encrypted zip import | yeka/zip | MIT |
| NTP (optional time source) | beevik/ntp | MIT |
| UUID | google/uuid | BSD-3 |
| GUI framework and components | MyGo + lobehub/lobe-mygo | **Verify before import**; if either is outside the allow-list → stop and report to the user |
| YubiKey (M4 optional) | sstallion/go-hid (hidapi binding) | Verify hidapi BSD-3 and the binding library license; do not port ykcore |
| PGP export (M5 optional) | ProtonMail/go-crypto | MIT (verify) |

Workflow: before `go get`, verify with `go-licenses csv <pkg>` or inspect
the repository LICENSE; record the conclusion in this file; CI enforces
the allow-list as the final gate.

## 3. Resolved decisions

- **2026-12-09 — Specs language.** The master prompt says `docs/specs/*`
  should copy the corresponding sections of the prompt, which is written
  in Chinese; hard rule 1.4 requires every document to be English. The
  docs were therefore translated faithfully into English. Content is
  unchanged; only the language differs.
- **2026-12-09 — Module path.** `github.com/wxccs/totem` is used as
  provided in the initial `go.mod`; `wxccs` is treated as a placeholder
  owner and README notes that imports must be updated if the canonical
  owner changes.
- **2026-12-09 — Commit signature verification.** CI imports the public
  keys matching `scripts/trusted-keys.txt` from
  `keys.openpgp.org`/`keyserver.ubuntu.com`, then verifies every
  non-merge commit in the PR range with `git verify-commit --raw` and
  checks the `VALIDSIG` fingerprint against the trusted list. This
  avoids depending on GitHub account key binding (the API approach
  remains permitted by the spec).
- **2026-12-09 — Build matrix strategy.** GitHub-hosted runners have no
  windows-arm64 image, so the 3-OS × 2-arch matrix cross-compiles with
  `CGO_ENABLED=0` on `ubuntu-latest`. If a later milestone introduces
  cgo-dependent GUI/platform code that cannot cross-compile, native
  runners will be added per platform and this decision updated.
- **2026-12-09 — Toolchain pinning.** Go version comes from `go.mod`
  (`go-version-file`). CI pins current releases: actions/checkout v7.0.1,
  actions/setup-go v7.1.0, golangci-lint-action v9.3.0, golangci-lint
  v2.15.0, go-licenses v2.0.1. These were the latest available releases
  when pinned and should be refreshed together.
- **2026-12-09 — Window size and bundled fonts.** The main window now
  opens at 720×640 (was 960×720) with a minimum of 720×480. The minimum
  width was first taken to half the old value (360), then raised on
  feedback until the hidden-code placeholder ("- - - - - -") stays on
  one line and the whole top bar (search, view switch, settings) fits;
  720 is the width at which the fixed top bar no longer clips. The code
  and placeholder texts are also single-line with ellipsis. Row logos and text descriptions are
  edited together from the row context menu ("Edit…"), which replaced
  the separate Rename and Change Icon entries. The window opens at the
  minimum width on first launch; subsequent launches restore the last
  normal position, width and height from `settings.window`, including
  the maximized state. The position is tracked on window move events
  and together with the size written when the window closes and when
  the app quits; while maximized, the last normal geometry is kept. A
  saved (0,0) position counts as unset so the window stays centered. JetBrains Mono (OFL-1.1)
  draws digits and Latin text and Source Han Sans SC (思源黑体, OFL-1.1)
  supplies Chinese glyphs through a font fallback list. Both fonts are
  embedded assets under `assets/fonts/` with their OFL texts; OFL-1.1 is
  accepted for bundled font assets at the user's request while the Go
  dependency allow-list stays unchanged.
- **2026-12-09 — About dialog.** An About dialog, opened from the top
  bar's info action and the tray menu, shows the Totem logo, product
  name and tagline, version, short commit hash (seven characters), build
  time, Go version, build environment, the MIT license and the
  copyright line. The build metadata is injected by `-ldflags` and
  passed from `cmd/totem` through `ui.Config` so the dialog and
  `totem -v` agree.
- **2026-12-09 — Release automation.** Pushing a `vX.Y.Z` tag runs
  `.github/workflows/release.yml`, which builds Linux/amd64, macOS/arm64
  and Windows/amd64 and publishes one GitHub release with:
  `Totem-X.Y.Z-linux-amd64.tar.gz` (binary, LICENSE, README),
  `Totem-X.Y.Z-darwin-arm64.zip` (`Totem.app` with `Info.plist`,
  `Contents/MacOS/totem` and an `AppIcon.icns` built with `iconutil`,
  ad-hoc signed, not notarized; the app is built on the macos-13
  x86_64 runner with a darwin/arm64 cross-compile because the account
  cannot acquire macos-14 arm64 runners) and
  `Totem-X.Y.Z-windows-amd64.zip` (`totem.exe` with the icon embedded
  via `github.com/akavel/rsrc` (MIT) from `assets/icons/totem.ico`, built
  with `-H windowsgui` so no console window appears). The GUI subsystem
  means Windows CLI subcommands print nothing when launched from a
  terminal; that trade-off follows the user's requirement. The Windows
  icon, the 1024 px logo source and the ICO file are generated by
  `scripts/branding` so they stay reproducible.
- **2026-12-09 — Totem logo and product-name capitalization.** The
  project logo (a blue rounded square with a white keyhole standing on a
  crossbar) is generated reproducibly by `scripts/branding`. The same
  script renders a circular variant (gradient circle, transparent
  outside) as the 256 px preset icon, because the logo library shows
  icons inside circular avatars where the rounded-square corners looked
  out of place, and the monochrome tray glyph. The logo
  is added to the preset icon library (`totem`) and to the README; the
  tray icon now uses the brand glyph. User-facing product names use
  "Totem" (window title, tray labels, UI strings, README and the
  diagnostics header). Technical identifiers stay lowercase: the binary
  and CLI command name `totem`, the module path `github.com/wxccs/totem`,
  file names and the `totem -v` output name.
- **2026-12-09 — Preset logos and custom icons.** The preset brand logos
  under `assets/icons/presets/` are copied from WinAuth's
  `WinAuth/Resources` at the user's explicit request (provenance and
  mapping in `assets/icons/presets/NOTICE.md`); they are used only to
  identify services and remain trademarks of their owners. The icon
  picker offers those presets plus a custom image: the file (PNG or JPEG,
  at most 512 KB) is validated, Base64-encoded and stored in the vault's
  `icon{kind:"embedded"}` field, as the original prompt specified.
  WinAuth skin names are normalized to the preset names so imported
  authenticators show their brand logos.
- **2026-12-09 — WinAuth password-layer variants.** A real WinAuth 3.6
  export showed that the `<data>` SHA-1 attribute is the SHA-1 of the raw
  ciphertext bytes, and the written spec's `SHA256(salt ‖ 明文hex)`
  hashes the hex text of the inner payload, not its raw bytes. The
  importer now tries the documented layout alternatives and accepts only
  an integrity match: with or without the per-layer salt prefix, and with
  the SHA-256 hash covering the raw payload or its upper-/lower-case hex
  text. New fixtures (`winauth_hexhash.xml`, `winauth_seqsalt.xml`) pin
  these layouts. The original fixture (raw-byte hash) still imports.
- **2026-12-09 — Enter submits password dialogs.** Every password field
  in the data import/export dialogs, the vault unlock/create dialogs and
  the per-authenticator lock dialog now submits on Enter through the
  framework's OnSubmit hook.
- **2026-12-09 — UI import/export and totem backup.** The native UI now
  exposes data flows: an "Import / Export…" menu in the bottom bar and a
  Data section in Settings. WinAuth XML import picks a file, asks for its
  password (empty for plaintext exports), imports in the background and
  merges into the vault with the existing conflict rules. The totem
  backup format (`internal/backup`) is a password-protected AES-256 zip
  containing `manifest.json`, `vault.bin` and `settings.json`; export
  requires a password of at least eight characters; import writes
  `.pre-import-<timestamp>` safety copies of the current files, replaces
  both, reloads the settings and locks the app so the imported vault is
  unlocked with its own password. The original WinAuth file and current
  data are never modified in place.
- **2026-12-09 — Upstream proxy setting.** `settings.json` gains
  `proxy: {mode: "system"|"none"|"manual", url}` (default `system`,
  preserving the previous environment-proxy behavior). A shared
  `internal/netconfig` builds the HTTP clients for Steam, the update
  check, QR image URLs and the CLI `update-check`, so all upstream
  requests follow one choice: no proxy, the system proxy, or a manual
  address (http/https/socks5). Invalid manual addresses are refused at
  Apply/OK time with a banner, and the running app falls back to the
  system proxy for that request. This extends the settings list beyond
  the original prompt, as requested by the user.
- **2026-12-09 — Steam enrollment scope change (user decision).** The
  master prompt lists Steam AddAuthenticator/FinalizeAddAuthenticator as
  out of scope; the user explicitly requested registration support, so
  the Steam client now implements Logon/Logoff, phone check,
  AddAuthenticator, the finalize state machine (SMS activation code,
  per-attempt +30s time drift, up to 30 attempts, status 89 as a hard
  rejection) and SendEmail. These paths are verified against an
  in-process stub server only. A live enrollment must never run with
  existing credentials without separate explicit approval, because it
  replaces the account's current authenticator.
- **2026-12-09 — Steam live API test results.** Against real Steam
  through the local proxy, QueryTime and getrsakey succeed. dologin
  first returned `requires_twofactor=true` for codes in the -30s/0/+30s
  windows, then empty/null bodies (risk control). Code generation was
  cross-checked against an independent Python implementation and
  matches exactly. A manual browser login through the same proxy then
  succeeded: the sign-in page accepted the username and password, and
  the Steam Guard code generated from the file's shared secret was
  accepted, reaching the account's profile page. The credentials and
  the shared secret are therefore valid, and the mobile `dologin`
  rejection is Steam risk control on the API path from this network,
  not a stale secret. The client maps opaque null/empty responses to
  `ErrSteamRejected` with a guiding UI message. No enrollment was run
  against the real account.
- **2026-12-09 — Steam protocol implementation.** The Steam client is
  implemented from the written spec with configurable base URLs so the
  full login, session, time-sync, confirmation list, accept/deny and
  polling paths run against an in-process stub server in tests. The
  trade-confirmation HTML is parsed with `golang.org/x/net/html`
  (BSD-3-Clause). Polling applies the 1000ms + 0–500ms throttle and
  notifies only once per streak of three consecutive failures.
- **2026-12-09 — Steam UI scope.** The UI provides login, the pending
  confirmation list with per-item accept/deny, accept/deny all with
  throttling, polling settings and remember-me sessions stored in
  `extras.steam.sessionData`. A background poller runs for the first
  Steam authenticator with a remembered session.
- **2026-12-09 — Update check and diagnostics.** `totem update-check`
  and a startup banner check the GitHub latest-release endpoint (check
  and prompt only, never download). `totem diagnostics` exports a
  redacted report: versions, settings summary and vault statistics,
  never secret material.
- **2026-12-09 — RTL.** Right-to-left layout for `ar` and `ur` follows
  MyGo's locale handling: the UI forwards the selected language with
  `mygo.App.SetLocale`, and MyGo lays native UI out in the language's
  direction.
- **2026-12-09 — Native integrations.** MyGo already provides tray
  icons, notifications, global shortcuts, clipboard access and native
  file dialogs (all MIT, no additional dependencies and no cgo). The UI
  therefore uses these native APIs instead of the stand-alone libraries
  listed as preferences in the master prompt (fyne.io/systray,
  gen2brain/beeep, golang.design/x/hotkey); the license and behavior
  requirements are unchanged.
- **2026-12-09 — Single instance.** One process per configuration
  directory is enforced with `gofrs/flock` (BSD-3-Clause). On Unix the
  first instance listens on a Unix socket in the configuration
  directory; on Windows it listens on a loopback TCP port recorded in
  the configuration directory. A second launch sends `show` to the
  first instance and exits.
- **2026-12-09 — Import/export entry points.** otpauth text and
  AES-256 zip import/export are implemented as CLI subcommands
  (`totem export`, `totem import-otpauth`) and covered by round-trip
  tests. The native UI provides the QR display and QR image decoding;
  file-dialog wiring for text/zip can reuse the same core without new
  logic.
- **2026-12-09 — GUI framework licenses.** MyGo
  (`github.com/egoist/mygo`) and Lobe MyGo
  (`github.com/lobehub/lobe-mygo`) are both MIT, verified through the
  GitHub API before introducing them, satisfying the section 5 gate.
- **2026-12-09 — go-text/typesetting dual license.** MyGo's text stack
  depends on `github.com/go-text/typesetting`, whose LICENSE grants
  "Unlicense OR BSD-3-Clause". The project elects BSD-3-Clause, which is
  on the allow-list; because go-licenses reports only "Unlicense",
  `scripts/license-exceptions.txt` records this per-module choice. The
  global allow-list is unchanged.
- **2026-12-09 — Native UI QA.** On macOS the live window renders the
  vault unlock dialog, single-instance activation works, and every main
  state (flat list, grouped sections, search filtering, add wizard,
  settings, secret dialog with QR, hotkey editor, RTL layout) was
  captured through MyGo's renderer via
  `internal/ui/screenshot_capture_test.go` (run with `TOTEM_SHOTS=<dir>`
  `go test ./internal/ui -run TestCaptureUIScreenshots`). Windows/Linux
  manual QA remains pending on the user's hardware.
  Known deviation: the secret dialog renders the Base32 key as
  selectable text rather than a self-drawn masked control, so a screen
  spy could read it while the dialog is open.
- **2026-12-09 — Vault keyring scope.** The vault format supports
  `keySource=keyring` and raw 32-byte-key sealing, but the platform
  keyring wiring (zalando/go-keyring) lands with the M4 platform
  integration layer. The M2 CLI uses password protection.
- **2026-12-09 — Steam extras field.** The master prompt's vault field
  list omits the Steam server-time offset even though Steam
  authenticators carry `serverTimeDiff`; it is stored as
  `extras.steam.serverTimeDiffMs`.
- **2026-12-09 — Per-authenticator skip behavior.** When an
  independently encrypted authenticator has no supplied password, the
  importer skips it with a warning instead of failing the whole import;
  the M3 wizard will prompt per entry.
- **2026-12-09 — Fixture passwords.** WinAuth fixture passwords are
  clearly labeled synthetic throwaways that protect fake data only; they
  exist so the importer tests can exercise password-protected files.
- **2026-12-09 — WINAUTH3 salt layout.** Per the written spec, each
  password-layer payload carries its own 8-byte salt prefix, while the
  sequence salt covers the SHA-256 integrity hash. If a real WinAuth 3.x
  export proves otherwise, revisit this in a follow-up.
- **2026-12-09 — RFC 6238 vector count.** The master prompt asks for
  "8 timestamps × 3 algorithms", but RFC 6238 Appendix B defines six
  timestamps (59, 1111111109, 1111111111, 1234567890, 2000000000,
  20000000000). The implementation pins all six official timestamps for
  SHA-1, SHA-256 and SHA-512; the prompt's count is an overcount.
- **2026-12-09 — Repository object format.** The GitHub repository
  `wxccs/totem` uses the SHA-256 object format, so the local repository
  was re-initialized with `git init --object-format=sha256`. CI must use
  current action releases (checkout v7, setup-go v7,
  golangci-lint-action v9); `actions/checkout@v4` cannot fetch SHA-256
  commits and fails with "couldn't find remote ref".
- **2026-12-09 — Batch otpauth import/export, metadata and duplicates.**
  The native UI's Import / Export menu and Settings data section gain
  "Import otpauth file…" and "Export otpauth file…" entries for plain
  text files with one URI per line; the CLI subcommands keep the same
  behavior. Query parameters that the otpauth format does not define
  (`secret`, `issuer`, `digits`, `period`, `algorithm`, `counter`,
  `icon`, `serial`, `deviceid`, `data`) are stored on the vault entry as
  `metadata` and written back as individual query parameters on export,
  in both the UI and the CLI. Unknown fields survive a round trip without
  changing URIs understood by other authenticator apps. A newly added or
  imported entry is a duplicate when its `type` and `secret` both match
  an existing entry (or an earlier entry in the same batch). Duplicates
  are skipped and counted; matching entries whose names collide with
  other secrets still receive the existing ` (2)` suffix rule. Locked
  entries cannot be compared and are never skipped as duplicates. The
  UI export requires a plaintext warning confirmation and skips locked
  and Trion entries, reporting both counts; the CLI continues to unlock
  locked entries interactively before exporting.
- **2026-12-09 — Portable local settings and vault.** Path resolution
  (`settings.ResolvePaths`) gives an explicit `--config` path the highest
  priority and keeps `vault.bin` beside it. Without `--config`, the first
  candidate directory holding both `settings.json` and `vault.bin` wins:
  the current working directory, the executable's directory, then the
  folder containing a macOS `.app` bundle. Otherwise the OS user-config
  directory is used and created when missing. Both files must exist in
  the same directory; a lone local file never splits state. Finder and
  Explorer launches do not reliably set the working directory to the
  app's folder, hence the executable-based candidates. macOS runs
  quarantined apps from App Translocation: `internal/platform/apppath`
  calls `SecTranslocateCreateOriginalPathForURL` through purego to recover
  the original executable path and falls back to the translocated path
  when the SPI is unavailable. Settings still hold no secrets and the
  vault stays encrypted and password-protected, but launching from an
  untrusted directory can supply settings (for example a manual proxy) and
  an attacker-known vault; users should only rely on local files they
  control.
- **2026-12-09 — Startup and runtime file logging.** The GUI build has no
  visible console on Windows and Finder launches discard stderr, so the
  logger now also writes `totem.log` (append, rotated to `.old` at 1 MiB)
  in the resolved config directory, falling back to the executable
  directory, the OS user-config directory and the system temporary
  directory; `TOTEM_LOG` overrides the location. The first lines record
  the version, executable path, current working directory and the
  resolved settings/vault paths, which makes GUI launch failures
  diagnosable. The console writer is best-effort: a missing or invalid
  stderr on the Windows GUI build never suppresses the log file. Fatal
  startup errors and panics additionally write `totem-fatal.log` and, on
  the Windows GUI build, appear in a message box. Logs contain paths,
  versions, platform and errors only, never vault secrets.
- **2026-12-09 — macOS release runner and v1.0.0 re-release.** The
  `macos-13` hosted runner no longer assigned jobs (a macOS build stayed
  queued for hours), so `.github/workflows/release.yml` uses
  `macos-latest` and keeps the explicit `GOOS=darwin GOARCH=arm64`
  cross-compile, which needs no cgo. The first release is re-issued as
  v1.0.0 from the current `main` commit rather than introducing a
  separate 1.1.0 tag: no v1.0.0 release had been published, the tag was
  re-signed and force-updated, and the v1.1.0 tag was removed. The publish
  job now deletes an existing release for the same tag before recreating
  it, so force-updating a released tag replaces the release and its
  assets while keeping the tag.
- **2026-12-10 — Tray menu rebuilt when the vault unlocks.** The tray
  icon is created before the vault password is entered, so its
  authenticator submenu stayed "No authenticators" on both macOS and
  Windows after unlocking until an unrelated save happened. `enterReady`
  now rebuilds the menu once the vault is ready, `refreshTray` can
  update an existing menu without a window, and importing a backup
  archive resets the vault to the locked state before rebuilding, so
  the menu does not keep the replaced vault.
- **2026-12-10 — Steam login moved to IAuthenticationService.** The
  failure was reported on both macOS and Windows; live testing against
  Steam from macOS through the local proxy showed the legacy
  `mobilelogin/dologin` no longer returns an `oauth` token: it answers
  `success=true, login_complete=true` and nothing else, which made the
  client fail with "decoding oauth payload: unexpected end of JSON
  input" after Steam had already accepted the password and Steam Guard
  code. Login now uses the unified `IAuthenticationService` Web API
  (`GetPasswordRSAPublicKey`, `BeginAuthSessionViaCredentials`,
  `UpdateAuthSessionWithSteamGuardCode`, `PollAuthSessionStatus`,
  `GenerateAccessTokenForApp`) with `input_json` and snake_case field
  names, matching current SteamKit-based clients. The ~24 hour JWT
  access token plus long-lived refresh token are both persisted in
  `sessionData`; session refresh renews the access token when
  `GetWGToken` fails. A Steam Guard code typed into the login form now
  overrides the locally generated one, and pressing Enter in any field
  submits the form (the username field is focused when the dialog
  opens).
- **2026-12-10 — Release notes gate.** Starting with the release after
  v1.0.1, every tag must ship hand-written English notes in
  `docs/releases/<tag>.md`, committed before the tag is created. The
  release workflow checks the file exists at the tagged commit and
  refuses to publish without it, and uses it as the release body instead
  of the generated commit list. v1.0.1 predates the gate and keeps its
  generated notes.
- **2026-12-10 — Steam protocol refresh.** Live probing showed the
  legacy `GET /mobileconf/conf` list endpoint now answers 404; Steam's
  current clients use `GET /mobileconf/getlist` returning JSON
  (`{success, needauth, message, conf[]}`), authenticate with the
  access-token `steamLoginSecure` cookie instead of `GetWGToken`, send
  `m=react` and the current Android user agent, and load details from
  `/mobileconf/details/{id}`. The client now follows that model: the
  session is checked by the access token's JWT `exp` claim and renewed
  through `GenerateAccessTokenForApp`, confirmation requests carry the
  mobile cookies, and mutations sign with `accept`/`reject` tags as
  current SteamAuth clients do (the official web view passes the op
  name, which Steam also accepts). Listing and a dummy mutation were
  verified live; accepting a real pending confirmation still needs a
  live confirmation to exercise. Enrollment was moved from the retired
  `Logon`/`phoneajax`/`Logoff` endpoints to `IPhoneService`
  (`SetAccountPhoneNumber`,
  `IsAccountWaitingForEmailConfirmation`, `SendPhoneVerificationCode`,
  `VerifyAccountPhoneWithCode`; a missing phone is reported by
  `AddAuthenticator` status 2, as the current API has no phone-status
  method) and current `ITwoFactorService` parameters (`sms_phone_id=1`,
  `version=2`, `validate_sms_code=1`, `authenticator_time` in seconds,
  statuses 2/29/88/89), with stub tests only: a live enrollment is
  destructive and waits for the user's throwaway account. The Steamworks partner documentation covers the
  public Web API but not these internal mobile services; the protocol
  facts come from live probing, the MIT SteamAuth library, SteamKit,
  and Steam's own mobile web client.
- **2026-12-10 — Window title and language setting.** The window title
  now includes the build version (`Totem 1.0.1`). Settings gain a
  "follow system language" option, off by default (the saved default
  stays `en`): when chosen, the catalog follows the operating system's
  preferred languages (matched by primary language, Chinese to
  Simplified Chinese) and MyGo follows them too; headless tests keep
  English. Language options are shown with their endonyms (English,
  简体中文, Deutsch, …), and the missing `steam.refresh` label was added
  to every catalog.
- **2026-12-10 — Per-machine window state.** Window geometry used to live
  as one flat object in the shared settings.json, so a portable folder
  shared through SynologyDrive made Windows and macOS overwrite each
  other's position. Geometry now persists in the settings `window`
  object keyed by the operating system's unique machine id
  (IOPlatformUUID on macOS, MachineGuid on Windows, machine-id on Linux;
  the sanitized host name only when the system exposes none) — not by
  host name as the key and with no extra configuration file. On the
  first run after upgrading, a flat legacy `window` object is migrated
  under this machine's id and written as the program opens; a machine
  without its own entry uses the default geometry. After that each
  machine keeps its own size, position and maximized flag, and saves
  merge the entries other machines wrote instead of rolling them back.
- **2026-12-10 — Steam enrollment persistence (user decision).** In the
  app's new Steam Guard creation flow, the secrets returned by
  `AddAuthenticator` are written to the encrypted vault immediately as a
  pending entry and promoted to a finished authenticator after
  `FinalizeAddAuthenticator`, so a crash or a failed activation can never
  lose the shared and identity secrets (the failure observed while
  validating the protocol with a throwaway account). The login session
  (steamid, access token, refresh token) is saved with the authenticator
  as well, so trade confirmations work right after enrollment without a
  second login.
- **2026-12-10 — Steam Guard creation and otpauth link import.** The Add
  button is now a menu: the existing wizard, "Add from otpauth link"
  (parses one pasted otpauth URI through the same importer as text file
  imports, so WinAuth Steam export lines work) and "Create Steam Guard
  authenticator". The create flow is a single stepped modal backed by a
  new interactive login session API (BeginLogin/SubmitCode/Poll); the
  entry is written to the vault as `pending` with its secrets and login
  session right after AddAuthenticator, promoted after
  FinalizeAddAuthenticator, and can be resumed from the row if the app
  closes mid-flow. Pending entries show a tag and no codes and are
  skipped by the tray menu, hotkeys, auto-copy and exports.
- **2026-12-11 — Narrower window, bottom-right actions and responsive
  search box (user decision).** The About and Settings icons moved from
  the top bar to the bottom right corner, and the minimum window width
  was lowered to 427, two-thirds of the previous 640. The search field
  is no longer fixed at 260: it grows from a 70 minimum to a 220
  maximum, so it shortens in a narrow window and stays moderate in a
  wide one; the top and bottom bars use 12-DIP horizontal padding and
  6-DIP gaps. This supersedes the 2026-12-09 "720 is the width at which
  the fixed top bar no longer clips" conclusion. The chrome fit test
  now renders every locale at the minimum width and at the client area
  inside the frame, checking the top-bar view switch and the
  bottom-right actions; the longest translations (the Indonesian
  "Dikelompokkan" view switch in particular) set the real bound. Long
  chrome labels are measured with the active system fonts and truncated
  with an ellipsis, so the view switch and the import/export button
  cannot overflow the window even when a translation or a platform's
  fonts measure wider.
- **2026-12-11 — Tray authenticator menu lists every entry (user
  decision).** The tray authenticator submenu previously truncated the
  list to 30 entries, so authenticators beyond that were unreachable,
  and pending entries consumed slots before being skipped. The submenu
  now lists every non-pending authenticator in `order`; the native
  menus draw their own up/down triangle indicators and handle the mouse
  wheel when a menu is taller than the screen, so no in-app pagination
  is added.
- **2026-12-10 — Canonical repository owner.** `wxccs` is the real
  owner of the repository, not a placeholder; the README no longer
  describes it as one and the canonical module path stays
  `github.com/wxccs/totem`. The 2026-12-09 module-path entry is kept as
  history and is superseded on this point.
