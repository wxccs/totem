# OTP Engine Specification (M1)

Translated from section 7 of the totem master prompt (decision date 2026-12-09).

## 1. Unified OTP engine

Inputs: `secret []byte`, `periodSec`, `digits`, `hashAlgo` (SHA1|SHA256|SHA512),
`serverTimeDiffMs`.

```
counter = floor((unixMs + serverTimeDiffMs) / (periodSec * 1000))
mac     = HMAC(hashAlgo, secret, BigEndianUint64(counter))
offset  = mac[len(mac)-1] & 0x0f
full    = BigEndianUint32(mac[offset : offset+4])   // Trion variant skips the &0x7fffffff mask, see section 3
```

- **TOTP (RFC 6238)**: `code = full % 10^digits`, zero-padded. Defaults:
  `digits=6`, `period=30`, SHA1.
- **HOTP (RFC 4226)**: the message is the Counter as an 8-byte big-endian
  value; `Counter++` happens BEFORE computing. The counter is persisted in
  the vault. The UI consumes one count each time it displays a code (no
  automatic refresh).
- HMAC variable-length keys and big-endian conversions use
  `binary.BigEndian` throughout.

## 2. Base32 (RFC 4648)

- Alphabet: `ABCDEFGHIJKLMNOPQRSTUVWXYZ234567`; `Encode` appends no padding.
- `Decode`: (1) strip all whitespace and `-` with a regular expression;
  (2) strip trailing `=`; (3) uppercase (lowercase input is valid);
  (4) streaming 5-bit decode, discarding trailing residual bits shorter
  than 8 bits; illegal characters are an error.
- Go implementation uses
  `base32.StdEncoding.WithPadding(base32.NoPadding)` plus an input
  sanitizing wrapper.

## 3. Output encoding variants

One engine, different output encoding only.

| Variant | Rule |
|---|---|
| **Steam** (5 characters) | Alphabet `23456789BCDFGHJKMNPQRTVWXY` (26 characters, no 0/1/vowels/S/Z); `full` is the engine result (including `&0x7fffffff`); 5 rounds: `code += CHARS[full % 26]; full /= 26` |
| **Battle.net** (8 digits) | Standard `full % 10^8`, zero-padded |
| **Trion** (6 digits) | **Two intentional behaviors**: (1) no `&0x7fffffff` mask (uses the full 32 bits); (2) generate 8 digits and **take the first 6**. The secret is used literally as ASCII text bytes as the HMAC key (no Base32 decoding) |

## 4. Type model (including zero-difference merges)

The vault stores only five authenticator `type` values: `totp`, `hotp`,
`steam`, `battlenet`, `trion`.

- **Issuer presets**: `Google`, `Microsoft`, `Guild Wars 2`, `Okta Verify`,
  `Dropbox`, `GitHub`, etc. are merely `totp` preset templates (prefilled
  issuer name plus a default icon) shown as a template list in the wizard.
- **Compatibility copy** (README and inline wizard hint, verbatim):
  *"Microsoft, Guild Wars 2 and Okta Verify authenticators use the same
  RFC 6238 algorithm as Google Authenticator — add them via the generic
  TOTP template."*
- `issuer` is an independent field; the display name defaults to
  `issuer (label)`.

## 5. Time source strategy

- Default: **system clock** (no offset correction; modern systems run NTP).
- Optional global setting `timeSource: system|ntp` (NTP uses
  `pool.ntp.org`, storing the measured offset).
- **Steam exception**: the trade confirmation protocol must use Steam
  server time (QueryTime API, see `steam.md`); Steam authenticators carry
  their own `serverTimeDiffMs`.

## 6. Test requirements (pinned by TDD)

1. All RFC 4226 Appendix D vectors (HOTP-SHA1, secret
   `12345678901234567890`).
2. All RFC 6238 Appendix B vectors (SHA1/SHA256/SHA512, 8 timestamps ×
   3 algorithms).
3. Base32: self-authored boundary cases (lowercase, whitespace/hyphens,
   trailing residual bits, illegal characters).
4. Steam / Battle.net / Trion variants: `scripts/fixtures/gen_fixtures.py`
   (Python, independent implementation such as pycryptodome plus a
   hand-written ISO10126 and Steam encoder) generates
   `(secret, time, expectedCode)` golden fixtures stored in `testdata/`.
   **Never implement the fixture generator as a mirror of the Go code
   under test** (prevents self-confirmation).
5. SecretData codec: positive and negative cases per type plus full
   coverage of the historical formats (see `winauth-import.md`).
6. `go test ./... -race` green; `internal/otp` line coverage ≥ 95%.
