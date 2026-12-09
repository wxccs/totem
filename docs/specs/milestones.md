# Milestones and Acceptance Criteria

Translated from sections 6 and 13 of the totem master prompt (decision
date 2026-12-09).

## Milestone overview

| Milestone | Content |
|---|---|
| M0 | Repository scaffold, AGENTS/CLAUDE, CI, cobra, slog |
| M1 | OTP core: engine, Base32, variant encodings, SecretData codec (pure functions pinned by TDD) |
| M2 | Storage: vault format, settings, **one-shot WinAuth importer** (including WINAUTH3 decryption), CLI `import` |
| M3 | UI shell: main window, list rows, **search + collapse by type**, add wizard, secret display |
| M4 | System integration: tray/notifications/hotkeys/autostart/single instance/clipboard + import/export (txt/zip/QR) |
| M5 | Steam trade confirmations + 12 i18n locales + diagnostics + update checks + polish |

Each milestone is committed as an independent group; complete one before
starting the next; at the end of each milestone print the acceptance
checklist results.

## Definition of Done

Execute and report every item at the end of each milestone.

**Universal gates (every commit)**: `go test ./... -race` green ·
`golangci-lint run` zero warnings · `gofmt` clean · `go-licenses` all
within the allow-list · **commit is GPG-signed (`git verify-commit HEAD`
passes)** · no TODOs without an issue reference.

| Milestone | Acceptance criteria |
|---|---|
| M0 | CI green on three platforms × two architectures; **signature verification job works** (failure path validated with a deliberately unsigned test commit, then removed); `totem -v` prints name/version/Go version/build environment/git hash/build time; AGENTS.md and CLAUDE.md in place |
| M1 | All RFC 4226/6238 vectors green; Steam/Battle.net/Trion golden fixtures green; SecretData historical-format cases green; `internal/otp` coverage ≥ 95% |
| M2 | Password-protected winauth.xml fixture imports successfully (including all types + per-auth password + legacy v2 format); wrong password → clear error; u/m/a/b flags → guiding error; vault encryption round-trip + atomic write/fallback tests; CLI `totem import` usable |
| M3 | List rows display codes and countdowns correctly for all five types; 10-second hide/re-lock; search (Ctrl/Cmd+F, highlighting, Esc restore) and group collapsing (Segmented switch, Accordion, persisted state) all cases green; add wizard two-phase confirmation effective; state-machine unit tests green; manual QA passed on macOS + at least one of Windows/Linux |
| M4 | Tray menu/notifications/hotkeys (copy+notify)/autostart/single-instance activation fully working; otpauth txt and encrypted zip import/export round-trip; QR display and image decoding; per-authenticator independent lock end-to-end; clipboard occupancy retry |
| M5 | Steam login (including 2FA code), session, confirmation list/accept/deny end-to-end against a real or stub server; polling/auto-confirm/storm-prevention behavior per `steam.md`; 12 locale switching instant, ar/ur RTL; diagnostics export (redacted) usable |

**Work loop**: read AGENTS.md → follow the milestone order → write a test
first for every task → every commit passes the universal gates → at the
end of a milestone print the DoD checklist and stop for user confirmation
before starting the next milestone.
