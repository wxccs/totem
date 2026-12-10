# UI Specification (M3) — Lobe MyGo Redesign

Translated from section 9 of the totem master prompt (decision date
2026-12-09).

## 1. Overall

- Single main window, Lobe design language (`Tokens` light/dark themes,
  follows the system or manual switching); per-monitor DPI aware.
- Layout: compact top area (title + responsive search box + view
  switch), authenticator list in the center (`ScrollArea`), bottom action
  bar (Add menu, import/export menu, and the About and Settings actions
  in the bottom-right corner). The search box is 70–220 DIP wide and the
  minimum window width is 427 DIP; long localized labels ellipsize at
  that width. The window title includes the build version.
- Empty state: `Empty` + `GuideCard` guiding add/import.
- Window close behavior follows settings: quit outright or stay in the
  tray (M4 takes over the tray).

## 2. Authenticator list rows (`listrow` custom drawing, state-driven)

Each row: `Avatar`/`Icon` (48 DIP) · name `Text` · issuer `Tag` · large
monospace code `Text` (a space is inserted mid-code when longer than 5
digits; hidden state shows `- - - - - -`) · circular countdown
(`Progress` circle variant, 30s progress) · hover-only `ActionIconGroup`
(show code / copy `CopyButton`).

Interaction semantics (preserving WinAuth's mature design):

- **Two refresh modes**: `autoRefresh=true` → automatic refresh plus
  circular countdown; `false` (default) → hidden; clicking shows the code
  for a fixed **10 seconds** then hides it again (if the independent lock
  is enabled, it re-locks immediately).
- **Single click** shows the code; **double click** copies it to the
  clipboard (whitespace-stripped original code); `copyOnCode` copies the
  new code automatically.
- **Right click** opens a `ContextMenu` trimmed by type: Show Code / Copy
  Code / Rename / Change Icon / Auto Refresh (non-hotp) / Copy on New
  Code / Shortcut Key… / Lock… (independent lock) / Show Secret Key…
  (totp, hotp) / Show Serial & Restore Code… (battlenet) / Show
  SteamGuard & Recovery Code… (steam) / Confirmations… (steam) / Delete
  (`Modal` confirmation, danger).
- **Ordering**: `SortableList` drag-and-drop adjusts the `order` field;
  inside group mode, dragging reorders within the group.
- **HOTP rows**: show a `Badge` counter, no automatic refresh.

## 3. Search and collapse by type (this requirement is a new hard rule)

**Search**:

- Top `SearchBar` (with a clear button and a window-level shortcut label
  **Ctrl/Cmd + F** to focus).
- Match scope: `name` + `issuer` + localized type name; case-insensitive
  substring matching.
- While search is active: **temporarily switch to a flat result list**
  (ignoring grouping), hide non-matching rows, and highlight matching
  fragments with `Tag`. Clearing the search or pressing Esc → restore the
  previous viewMode and each group's collapsed state.
- Empty results: `Empty` hint.

**Collapse by type**:

- Top `Segmented` view switch: `Flat | Grouped`, state persisted in
  `settings.viewMode`.
- Grouped mode: one `Accordion` group per type (type order: totp → hotp →
  steam → battlenet → trion); group header = type icon + localized type
  name + `Badge` (count).
- Each group's collapsed state is remembered independently and persisted
  in `settings.collapsedTypes` (all expanded by default).
- Groups are a **presentation layer**: `order` remains globally unique;
  `SortableList` drag-and-drop inside a group only reorders within that
  group.
- Search (temporary flat) and grouping (persistent view) never overwrite
  each other's state.

## 4. Add wizard (`Modal` + `Steps`)

Steps: (1) choose template (Segmented tiles: Generic TOTP / HOTP / Steam /
Battle.net / Trion + issuer presets: Google / Microsoft / Guild Wars 2 /
Okta Verify / more) → (2) input (manual Base32 / paste an `otpauth://`
URI / **QR image**: local file path, `data:image/…;base64`, http(s) URL,
decoded with `gozxing`) → (3) **two-phase confirmation**: display the
first generated code, require the user to compare it with the phone and
tick "codes match" before Finish becomes clickable (prevents wrong secrets
from entering the vault) → (4) name + icon selection (preset grid + upload
a custom PNG) → finish.

- HOTP accepts an initial counter and digits/period/algorithm
  (`InputNumber`/`Segmented`).
- URI parsing rules: `otpauth://(totp|hotp)/(label)?…`; when the label
  contains `:`, the first half is the issuer; parameters
  `secret/digits/period/algorithm/counter/issuer/icon`; secret sanitizing
  follows the Base32 rules in `otp.md`.
- The wizard embeds the compatibility copy (see `otp.md`).
- The wizard's steam/battlenet/trion templates **only accept imported
  existing data**. Steam Guard creation is a separate flow (section 4.1)
  reached from the Add menu.

## 4.1 Add menu, otpauth link and Steam Guard creation

The Add button opens a dropdown:

- **Add authenticator** — the wizard in section 4.
- **Add from otpauth link** — a modal with one input; the pasted
  `otpauth://` URI is parsed locally with the same importer as text file
  imports (WinAuth Steam export lines included) and merged with duplicate
  detection; a banner reports added/skipped counts.
- **Create Steam Guard authenticator** — one modal with steps:
  credentials → Steam Guard login code (email or device, as Steam asks)
  → activation code (SMS or email, from `next_step`) → done. The entry is
  written to the encrypted vault as `pending` together with its secrets
  and login session as soon as Steam returns them, promoted to a normal
  authenticator after activation, and resumable by clicking the pending
  row. Pending rows show a "pending" tag and an activation hint instead of
  codes and are skipped by the tray menu, hotkeys, auto-copy and exports.

## 5. Other dialogs

- **Secret key display** (totp/hotp): `Modal` with the Base32 shown in
  groups (self-drawn with masking against screenshot spies: the plaintext
  never lands in enumerable control attributes) + `CopyButton` +
  **`QRCode`** (content = otpauth URI) + "do not screenshot and share"
  warning.
- **Battle.net serial and restore code**: serial (copyable without
  hyphens) + restore code (local derivation: `SHA1(UTF8(uppercased
  hyphen-stripped serial) ‖ secret)` take the **last 10 bytes**, each
  byte `&0x1f` maps into the 32-character set = `0-9` plus uppercase
  letters excluding `I L O S`, yielding 10 characters); warn when the
  restore code has not been verified.
- **Steam info**: deviceId, revocation code, session state.
- **Settings** (`Form`): protection mode (none/keyring/password; changing
  protection verifies the old passphrase then re-encrypts everything),
  language (instant switch), theme, tray, autostart, always on top,
  default action, time source, Steam polling, update checks.
- **Lock and unlock** (independent lock): `InputPassword`; after unlocking,
  a 10-second window before automatic re-lock.
- All dangerous operations (delete, remove protection, export plaintext)
  use a `Modal` second confirmation with a danger button.

## 6. Component mapping cheat sheet

`List` (row container) · `SortableList` (ordering) · `Accordion`
(grouping) · `SearchBar` (search) · `Segmented` (view switch/params) ·
`ContextMenu` (right click) · `DropdownMenu` (Add menu) · `Modal`+`Steps`
(wizard) · `InputOTP` (SMS/email code entry while adding, Steam scenarios)
· `InputPassword` · `QRCode` · `CopyButton` · `Snippet` (secret row) ·
`Badge` (counts/HOTP) · `Tag` (issuer/highlight) · `Progress` circle
(countdown) · `Toast` (in-app notification) · `Alert` (error banner) ·
`Result` (import summary) · `Spin` (loading) · `Empty`+`GuideCard`
(empty state) · `HotkeyInput` (hotkey capture) · `Form`+`Switch`+`Select`
(settings) · `Avatar`/`Icon` (icons) · `Tokens` (theme).

## 7. Testability of the state machine

The main clock (500ms ticker goroutine) + row state machine
(hidden/showing/auto-refresh/locked) + search/group view model are all
**pure state structures with no UI dependency**, unit-tested under
`internal/ui` (10-second display expiry, new-code copy, re-lock timing,
search filtering, group collapsing).
