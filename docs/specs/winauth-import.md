# WinAuth One-Shot Importer Specification (M2)

Translated from section 8.3 of the totem master prompt
(decision date 2026-12-09).

**Input**: `winauth.xml` (exported or copied by the user from the original
Windows machine). Imported once and merged into the vault; the original
file is **never written back**.

## 1. XML structure (v3.2+)

```
<WinAuth version="3.x">
  <data encrypted="y?u?m?a?b?" sha1="HEX">HEX ciphertext</data>   ← encrypted config
  …or, when plaintext, the <WinAuthAuthenticator> nodes inline…
</WinAuth>
```

Each `<WinAuthAuthenticator id="GUID" type="WinAuth.XxxAuthenticator">`
contains: `name, created(unix ms), autorefresh, allowcopy, copyoncode,
hideserial, skin, hotkey{modifiers,key(hex),action}` and an
`<authenticatordata>` element (a plaintext subtree, or ciphertext hex when
`encrypted="y"`). The plaintext subtree is `servertimediff,
lastservertime, secretdata` (plus `restorecodeverified` for Battle.net).

**Type mapping**:
`WinAuth.GoogleAuthenticator|MicrosoftAuthenticator|GuildWarsAuthenticator|OktaVerifyAuthenticator → totp`
(issuer presets Google/Microsoft/Guild Wars 2/Okta Verify respectively);
`HOTPAuthenticator → hotp`; `BattleNetAuthenticator → battlenet`;
`SteamAuthenticator → steam`; `TrionAuthenticator → trion`.

## 2. Ciphertext decryption (WINAUTH3 layout, implemented literally)

The whole ciphertext is a hex string:

```
hex("WINAUTH3") ‖ salt(16 hex chars = 8B) ‖ hash(64 hex chars = 32B) ‖ layered ciphertext(hex)
```

1. Strip the header, take salt/hash; hand the remainder to layered
   decryption.
2. **Layered decryption order: Machine(DPAPI) → User(DPAPI) → Password →
   YubiKey** (encryption runs in reverse). Each layer's payload is a hex
   string.
   - **DPAPI layers (u/m)**: `ProtectedData.Unprotect(raw(data),
     entropy=null, scope)` — not decryptable cross-platform. When the
     importer detects `u/m` flags it must error and instruct: "On the
     original Windows machine, use Change Protection in WinAuth to switch
     to password-only protection and copy the file again, or export
     otpauth text and import that."
   - **Password layer (y)**: first 16 hex chars are the salt, the rest is
     ciphertext; `key = PBKDF2(HMAC-SHA1, password=UTF8, salt=8B,
     iterations=2000, outputLen=256B)`; decrypt with
     **Blowfish/ECB/ISO10126-2 padding** (padding bytes random, only the
     last byte carries the length 1..8, which is stripped after
     decryption). Go: `x/crypto/blowfish`'s `ExpandKey` consumes the 256-byte
     key in the same order (wrap-around) as the reference implementation;
     verify compatibility with golden fixtures.
   - **YubiKey layers (a/b)**: first 16 hex chars are the seed, key =
     HMAC-SHA1(hardware challenge-response, 20B). **Not supported in M2**:
     detect and error with guidance (unlock this path in M4 if YubiKey is
     implemented).
3. Decryption yields an inner hex string → hex decode → **inner XML**
   (root `<config>` containing the authenticator nodes).
4. **Integrity check**: `SHA256(saltBytes ‖ plaintextBytes)` where
   plaintext = the decoded inner XML original bytes; compare with the
   `hash` field; mismatch means wrong password.
5. Legacy format: v2 ciphertext without the WINAUTH3 header → key
   derivation is `MD5(salt‖password)`, salt is the first 16 hex chars of
   the ciphertext (the importer also supports the v2 whole-file encryption
   layout: `<WinAuth encrypted="...">ciphertext</WinAuth>`).
6. v3.0–3.1: whole-root encryption (same layout as v2) but with the
   WINAUTH3 header.

## 3. SecretData parsing

Format: `hex(secret) \t digits \t HMACName \t period [| extension segments…]`
— **split on `|` first, then split the first segment on `\t`**. Extension
segments:

| Type | Extension segment |
|---|---|
| hotp | `\|counter(decimal)` |
| battlenet | `\|hex(serial)`; also parse three historical formats: (1) 2.0 bare string without `\|` = first 40 hex chars are the secret, the rest is hex serial; (2) 3.0.6 three segments `secret\|script\|serial` (ignore the script segment); (3) two segments `secret\|serial` |
| steam | `\|hex(serial)\|hex(deviceId)\|hex(steamData JSON)\|hex(sessionData JSON)`; an old plain-text revocation code is wrapped automatically as `{"revocation_code":"…"}` |
| trion | `\|hex(serial)\|hex(deviceId)`; compatible with 3.0.2 (plaintext serial with `-` in the first segment) and the 3.0.6 four-segment format |

The `restorecodeverified` tag maps to battlenet extras. Skin: resource
name → preset icon name; `base64:` prefix → embedded icon.

## 4. Import interaction

Wizard-style (UI from M3; M2 first provides the CLI `totem import
winauth.xml`): select file → detect encryption type → password entry
(retry 3 times, then offer to skip encrypted entries with a warning) →
preview list (type/name/icon) → merge into vault (conflicting names get a
`(2)` suffix) → summary report (success/skipped/failed details).

## 5. Fixture verification

`scripts/fixtures/`: an **independent Python implementation**
(`hashlib.pbkdf2_hmac` + pycryptodome Blowfish + hand-written
ISO10126/multi-layer wrapping) generates golden `winauth.xml` files
(password-protected, containing every authenticator type) into
`testdata/`; if the user can provide a real password-protected
`winauth.xml`, that real file takes precedence. Importer tests assert the
full flow against fixtures.
