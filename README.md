# Totem

<p align="center">
  <img src="assets/icons/totem-logo.png" alt="Totem logo" width="160">
</p>

**Totem** is a cross-platform (Windows / macOS / Linux) open-source two-factor
authenticator written in Go. It is the modern successor of WinAuth: it generates
RFC 6238 / RFC 4226 codes, imports existing WinAuth and Steam authenticators,
and manages Steam trade confirmations.

The project is built test-first and milestones are tracked in
[`docs/specs/milestones.md`](docs/specs/milestones.md).

## Features

| Area | Details |
|---|---|
| OTP engine | TOTP (RFC 6238) and HOTP (RFC 4226) with SHA-1 / SHA-256 / SHA-512, 6–8 digits |
| Output variants | Steam 5-character codes, Battle.net 8-digit codes, Trion 6-digit codes |
| Secret container | Exact SecretData encoding compatible with existing WinAuth exports |
| Storage | Password-protected vault (Argon2id + AES-256-GCM), per-authenticator locks, atomic writes |
| Import / export | WinAuth `winauth.xml` exports, otpauth text files, a pasted otpauth link, and encrypted zip exports (CLI) |
| Interface | Lobe MyGo components; search (Ctrl/Cmd + F), per-type collapsible groups, version in the window title |
| System integration | Tray, notifications, per-authenticator global hotkeys, autostart, single instance |
| Steam | Steam Guard codes, in-app Steam Guard authenticator creation, trade confirmation login, session keep-alive, accept/deny and polling |
| Settings | Per-machine window geometry, portable or user-config data files |
| Internationalization | 12 locales (en source of truth; zh-CN, es, hi, ar, fr, bn, pt, ru, ur, id, de), optionally following the system language |

## Building

Requirements: Go 1.27 or newer, GNU Make, a C toolchain where a platform
dependency requires one.

```sh
make tools     # install developer tools such as go-licenses
make build     # builds ./bin/totem with version metadata injected via -ldflags
./bin/totem -v # prints name, version, Go version, build environment, commit and build time
```

Common targets:

| Target | Purpose |
|---|---|
| `make fmt` | Format all Go files with gofmt |
| `make lint` | Run go vet and golangci-lint |
| `make test` | Run the unit tests |
| `make test-race` | Run the unit tests with the race detector |
| `make licenses` | Enforce the dependency license allow-list |
| `make verify-commits` | Verify that HEAD is GPG-signed by a trusted key |
| `make build` | Build the binary into `./bin` |
| `make run` | Build and run the binary |

After cloning, run `scripts/bootstrap.sh` once. It enables mandatory commit
signing (`git config commit.gpgsign true`) and checks that `user.signingkey`
is configured. All commits must be GPG-signed; CI rejects unsigned commits.

## Portable settings

Without `--config`, totem looks for a `settings.json` and `vault.bin` pair in
the current directory, then in the executable's directory, and then in the
folder containing `Totem.app` on macOS. When both files exist in one of those
places, totem runs from there. Otherwise it uses the OS user-config directory
and creates it when missing. An explicit `--config` path always wins and keeps
`vault.bin` beside it. Downloaded macOS apps are resolved back from Apple's
App Translocation temporary location, so portable files next to the original
`Totem.app` are still found.

Runtime logs are written to `totem.log` in the resolved config directory
(rotated at 1 MiB), falling back to the executable directory, the OS
user-config directory and the system temporary directory. Set `TOTEM_LOG`
to a file path to choose the location explicitly. The log records the
executable path, working directory and resolved settings/vault paths, which
helps diagnose launches from Finder or Explorer.

## Releases

Pushing a `vX.Y.Z` tag publishes a GitHub release built by
[`.github/workflows/release.yml`](.github/workflows/release.yml). Every tag
must ship hand-written notes in `docs/releases/vX.Y.Z.md`, which become the
release body; the workflow refuses to publish without them:

| Asset | Contents |
|---|---|
| `Totem-X.Y.Z-linux-amd64.tar.gz` | `totem` binary, `LICENSE`, `README.md` |
| `Totem-X.Y.Z-darwin-arm64.zip` | `Totem.app` bundle (ad-hoc signed, not notarized) |
| `Totem-X.Y.Z-windows-amd64.zip` | `totem.exe` with the Totem icon embedded, `LICENSE`, `README.md` |

The Windows executable is built for the GUI subsystem, so it opens without
a terminal window; CLI subcommands produce no console output there. The
macOS app is ad-hoc signed only: if Gatekeeper blocks the first launch,
right-click `Totem.app` and choose Open.

## Repository

The canonical repository is `github.com/wxccs/totem`; the Go module path and
all import paths use that owner. Releases are published from tags on this
repository.

## WinAuth compatibility

Totem is behaviorally compatible with WinAuth but is implemented as a
clean-room project: WinAuth is GPL-3.0, so no WinAuth or ykcore source code is
copied, translated, or mechanically ported here. All behavior is implemented
from the written specifications in [`docs/specs/`](docs/specs/) and public
RFC/protocol documentation.

Microsoft, Guild Wars 2 and Okta Verify authenticators use the same RFC 6238
algorithm as Google Authenticator — add them via the generic TOTP template.

## License

MIT — see [LICENSE](LICENSE). All dependencies must be limited to the
MIT / BSD-2-Clause / BSD-3-Clause / ISC / Apache-2.0 allow-list, enforced by
`make licenses`.
