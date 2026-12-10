# AGENTS.md

Agent working rules for the **totem** repository. This file is the single
source of truth for mandatory constraints. CLAUDE.md references this file;
never duplicate rules there — edit this file only.

## 1. Project identity

- **totem** — cross-platform two-factor authenticator desktop app
  (Go + MyGo UI). Behavior reference: WinAuth 3.6 (GPL-3.0), captured as
  written specs in `docs/specs/`. See §2.2 before doing anything related.

## 2. Hard constraints (MUST)

2.1 **License** — this project is MIT. Every dependency, direct or
    transitive, must be MIT / BSD-2-Clause / BSD-3-Clause / ISC /
    Apache-2.0. GPL / AGPL / LGPL / MPL / SSPL are FORBIDDEN. Verify before
    import; CI enforces `go-licenses` against `scripts/license-allowlist.txt`.

2.2 **Clean-room** — WinAuth is GPL-3.0. Do NOT copy, translate, or
    mechanically port its source code into this repository, including its
    bundled GPL ykcore C library. Implement only from the written specs in
    `docs/specs/` and public RFC/protocol documentation. Behavioral
    compatibility is required; code derivation is prohibited.

2.3 **English only** — code, comments, identifiers, commit messages,
    issues, README and docs are English. The only exception is
    `locales/*.json` UI strings, which are native-language by definition.

2.4 **TDD** — no production code without a failing test written first.
    Pin all OTP algorithms with RFC 4226 Appendix D and RFC 6238
    Appendix B vectors plus the golden fixtures in `testdata/`.

2.5 **Formatting** — run `gofmt` on all changed files before and after
    every change; `golangci-lint run` must report zero issues.

2.6 **Logging** — `log/slog` only. Every function that logs attaches a
    locator field `fn` with the dotted path from the repository root to the
    package directory plus the function name, e.g.
    `internal.otp.GenerateCode`. Provide Error/Warn/Info/Debug levels at
    sensible points; at Trace level also log upstream HTTP request and
    response details with sensitive headers redacted (see 2.7).

2.7 **Secret safety** — NEVER write secrets, keys, tokens, passwords or OTP
    seeds to logs, comments, error messages or committed fixtures. Test
    data uses RFC public vectors or runtime-generated throwaway keys only.

2.8 **Commits** — Conventional Commits in English, format
    `type(scope): description`. **All commits must be GPG-signed.** Enable
    local signing after cloning with `git config commit.gpgsign true`.
    Never use `--no-verify`. CI verifies the signature of every commit in
    a PR (GitHub verification status or `git verify-commit` against
    `scripts/trusted-keys.txt`); unsigned or unverifiable commits fail the
    build. One logical change per commit; tests land with the code they
    cover.

2.9 **Security-sensitive changes** — before modifying anything under
    `internal/crypto`, `internal/vault`, `internal/steam` or the
    authentication flows, state the security impact in the commit/PR
    description.

2.10 **Scope discipline** — features listed as out-of-scope in
     `docs/specs/scope.md` stay out. If a task seems to require one, stop
     and ask the user.

## 3. Conventions

- Layout: `cmd/totem` holds the single main package; everything else under
  `internal/`. No `pkg/` — nothing is exported as a library.
- CLI: spf13/cobra. `-v/--version` prints name, semantic version, Go
  version, build environment, git commit hash and build time, injected
  via `-ldflags`.
- Settings: spf13/viper over `settings.json` in the OS user-config dir.
  Secrets NEVER go into settings — secrets live only in the encrypted
  vault.
- UI state (view mode, collapsed groups) persists via settings; window
  geometry persists per machine in the settings `window` object, keyed by
  the operating system's unique machine id, so a portable folder shared
  between machines keeps each machine's geometry. Ordering and
  authenticator data persist via the vault.
- i18n: `go:embed` + `locales/<lang>.json`; `en` is the source of truth;
  missing keys fall back to `en`. No hardcoded UI strings in code.
- Every exported symbol gets an English godoc comment.

## 4. Definition of done (every change)

1. `go test ./... -race` green
2. `golangci-lint run` green
3. `go-licenses csv ./...` — all licenses within the allow-list
4. `gofmt` clean; no TODOs without an issue reference
5. The commit is GPG-signed: `git verify-commit HEAD` succeeds
6. Milestone acceptance criteria in `docs/specs/milestones.md` still hold
7. **Release gate** — a release (tag push) carries hand-written release
   notes in `docs/releases/<tag>.md`, committed before the tag is
   created: English, covering the summary, user-visible changes,
   security impact, upgrade notes and known issues. The release
   workflow refuses to publish a tag whose notes file is missing and
   uses the file as the release body; generated commit lists are never
   the only notes.
