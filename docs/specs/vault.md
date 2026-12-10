# Storage Layer Specification (M2)

Translated from sections 8.1 and 8.2 of the totem master prompt
(decision date 2026-12-09).

## 1. New totem vault format

File: `os.UserConfigDir()/totem/vault.bin` (Windows `%APPDATA%\totem`,
macOS `~/Library/Application Support/totem`, Linux
`$XDG_CONFIG_HOME/totem`).

```
magic   : "TOTEMVAULT"            (10 bytes ASCII)
version : uint16 big-endian       (=1)
hdrLen  : uint32 big-endian
header  : JSON (UTF-8), fields:
           kdf        : "argon2id"
           argon2     : { "memoryKiB": 65536, "iterations": 3, "parallelism": 1 }
           salt       : base64(16B random)
           cipher     : "aes-256-gcm"
           nonce      : base64(12B random)
           keySource  : "password" | "keyring"
           created    : RFC3339
ciphertext: AES-256-GCM(key, nonce, plaintext=vault JSON, aad = magic||version||hdrLen||header)
```

- **keySource=password**: Argon2id(password, salt, m=64MiB, t=3, p=1,
  32B).
- **keySource=keyring** (no password protection): a random 32B key is
  stored in the platform keyring (service `totem`, account `vault-key`,
  zalando/go-keyring) and used to encrypt the vault; if the keyring is
  unavailable, degrade with a prompt.
- **Vault JSON**: `{ version, updatedAt, nextOrder, authenticators: [...] }`;
  each entry:
  `{ id(UUID), order(int), name, issuer, type, secret(b64), digits, period, algorithm, counter(hotp), autoRefresh, copyOnCode, icon{kind:"preset"|"embedded", value}, hotkey{key, mods, action}|null, createdAt, updatedAt, extras{ battlenet{serial, restoreCodeVerified}, steam{deviceId, steamData, sessionData}, trion{serial, deviceId} }, metadata{string: string}|null, locked(bool), lockedPayload{kdf…same as vault header}|null }`.
  `metadata` preserves otpauth query parameters that totem does not
  interpret; it is written back when the entry is exported as an otpauth
  URI.
- **Per-authenticator lock**: when `locked=true`, `secret` and `extras`
  are cleared and stored in `lockedPayload` (same AEAD scheme, independent
  salt/nonce, independent passphrase); after showing a code the entry
  re-locks automatically after 10 seconds (plaintext is not kept in
  memory).
- **Atomic write**: write `vault.bin.tmp` → fsync → move the old file to
  `vault.bin.bak` → rename; on load, an empty or corrupt file falls back
  to `.bak` automatically.
- Keys never appear in settings.json, logs, or command-line arguments.

## 2. settings.json (viper)

`os.UserConfigDir()/totem/settings.json`:

`language, theme(auto|light|dark), trayEnabled, closeToTray, autostart, alwaysOnTop, defaultAction(notify|copy), timeSource, viewMode(flat|grouped), collapsedTypes([]string), window{machineId{x,y,w,h,maximized}}, steam{pollMinutes, pollAction(notify|autoconfirm|silent)}, updateCheck{enabled, frequency}`

No secrets of any kind. ViewMode and collapsedTypes support UI state
restoration. Window geometry is machine-local: the `window` object holds
one entry per machine, keyed by the operating system's unique machine id
(macOS IOPlatformUUID, Windows MachineGuid, Linux machine-id; the
sanitized host name when the system exposes none), so a settings file
shared between machines keeps each machine's position, size and
maximized flag. Older settings.json files with a flat `window` geometry
are migrated as the program opens: the geometry is written as this
machine's entry, and machines without their own entry use the default
geometry. Saves merge the entries other machines wrote instead of
overwriting them.
