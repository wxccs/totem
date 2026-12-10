# Steam Trade Confirmation Specification (M5, full replication)

Translated from section 11 of the totem master prompt (decision date
2026-12-09).

## 1. Login (for an already imported Steam authenticator)

Steam retired the legacy OAuth response of `mobilelogin/dologin`: the
endpoint now answers `success=true, login_complete=true` without an
`oauth` field (verified against live Steam on 2026-12-10), so login
uses the unified `IAuthenticationService` Web API that the official
mobile app and SteamKit-based tools use.

1. Calls go to
   `https://api.steampowered.com/IAuthenticationService/<Method>/v1/`
   (`<Method>` is the method below, without the service prefix). GET
   methods take named query parameters; POST methods take the request
   message as JSON in the `input_json` form field with **snake_case**
   field names. Every response is `{"response": {...}}` and its status
   is the `x-eresult` header: 1 OK, 5 invalid password, 65/71
   invalid/expired Steam Guard code, 84/87 rate limited, 85 two-factor
   required, 15/27 rejected/expired. Empty or `null` bodies are Steam
   risk control.
2. `GET GetPasswordRSAPublicKey/v1/?account_name=` → response
   `publickey_mod` (hex), `publickey_exp` (hex), `timestamp`.
3. Encrypt the password with **RSA PKCS#1 v1.5** → Base64.
4. `POST BeginAuthSessionViaCredentials/v1/` with fields:
   `device_friendly_name="Totem"`, `account_name`,
   `encrypted_password`, `encryption_timestamp` (step 2's timestamp),
   `remember_login=true`, `platform_type=3` (MobileApp),
   `persistence=1` (persistent), `website_id="Mobile"`,
   `device_details {device_friendly_name="Totem", platform_type=3,
   os_type=-500 (Android 9), gaming_device_type=1}`, `language=0`,
   `qos_level=2`. Response: `client_id` (uint64), `request_id` (base64
   bytes), `interval` (seconds), `steamid`, `allowed_confirmations[]
   {confirmation_type}`.
5. For a confirmation with `confirmation_type=3` (DeviceCode) or 2
   (EmailCode), submit the current Steam Guard code with `POST
   UpdateAuthSessionWithSteamGuardCode/v1/` (`client_id`, `steamid`,
   `code`, `code_type`). A code typed into the login form overrides the
   locally generated one. Device/email confirmations (4/5) are approved
   outside this app and need no code.
6. `POST PollAuthSessionStatus/v1/` (`client_id`, `request_id`) every
   `interval` seconds until an `access_token` and/or `refresh_token`
   arrives. An access token is a JWT valid about 24 hours; when Steam
   returns only a refresh token, `POST GenerateAccessTokenForApp/v1/`
   (`refresh_token`, `steamid`, `renewal_type=0`, current access token
   as the `access_token` query parameter) fetches the access token.
7. Login failure/risk control → clear error copy + retry; degrade
   gracefully and prompt when Steam's risk control intervenes.

## 2. Session keep-alive

Steam's current mobile clients authenticate community requests with the
access token itself: the `steamLoginSecure` cookie holds
`{steamid}%7C%7C{access_token}` (a JWT), beside a random 32-hex
`sessionid`, `mobileClient=android` and
`mobileClientVersion=777777 3.6.4`. The legacy `GetWGToken` exchange is
no longer used. Refresh only at startup and on error: read the JWT
`exp` claim and, when the token is missing or within a minute of
expiry, renew it through `GenerateAccessTokenForApp` with the stored
refresh token. No fixed heartbeat. Single-account serial requests
(mutual exclusion).

## 3. Confirmation operations

- **timehash**: `base64( HMAC-SHA1( key=Base64Decode(identity_secret),
  data=BigEndianUint64(servertime) ‖ UTF8(tag) ) )`; servertime = (local
  time + serverTimeDiff)/1000.
- **Requests**: send the cookies of section 2, the current Android
  app's user agent (`Dalvik/2.1.0 (Linux; U; Android 9; Valve Steam App
  Version/3)`) and `m=react`.
- **List**: `GET /mobileconf/getlist?p={deviceId}&a={steamid}&k={timehash}&t={servertime}&m=react&tag=conf`
  → JSON `{success, needauth, message, conf[]}`; each entry is
  `{id, nonce, creator_id, type, headline, summary[], accept, cancel,
  icon}`. `needauth` means the session must be renewed; no pagination.
- **Details**: `GET /mobileconf/details/{confid}?{list parameters with
  tag=details}` → JSON `{success, html}`.
- **Accept/deny**: `GET
  /mobileconf/ajaxop?op=allow|cancel&p&a&k&t&m=react&tag=accept|reject&cid={confid}&ck={key}`
  — **deny is `cancel`**; mutations sign with the `accept`/`reject`
  tags as current SteamAuth clients do (the official web view passes
  the op name, which Steam also accepts). Success = JSON
  `success==true`.

## 4. Time synchronization

`POST https://api.steampowered.com/ITwoFactorService/QueryTime/v1/`
(empty body) → `response.server_time` (seconds) × 1000 → serverTimeDiff;
the response also reports `skew_tolerance_seconds`. On failure keep the
old value and do not retry for 60 minutes.

## 5. Polling and storm prevention

- Interval in minutes (settings `steam.pollMinutes`); actions: `notify`
  (notify on new confirmations) / `autoconfirm` (accept automatically +
  notify, with a red UI warning) / `silent` (silently accept).
- After processing each confirmation, delay 1000ms + rand(500)ms;
  accepting/denying all executes each item in reverse order with the same
  throttling and supports cancellation.
- On error → RefreshSession first then retry; a `needauth` answer
  forces `RenewSession` before the retry. **Only 3 consecutive failures
  trigger a single error notification**, then sleep normally (prevents
  notification storms during outages).
- New-confirmation notification (beeep/in-app Toast) click → open the
  confirmation window.
- **Remember login**: username/password are never stored; `sessionData`
  stores `{steamid, oauthtoken, refresh_token, conf_action,
  conf_minutes}` in vault extras.steam.sessionData; logout = clear the
  stored session and tokens (the legacy `Logon`/`Logoff` endpoints are
  no longer used).

## 6. Enrollment (adding a new Steam Guard authenticator)

Enrollment replaces the account's current authenticator, so it must only
be tested with a throwaway account after explicit approval.

1. An access token and steamid are required. The current API has no
   phone-status method: `AddAuthenticator` answers status 2 when no
   verified phone is linked. The caller then registers one:
   `SetAccountPhoneNumber/v1` (`phone_number`, `phone_country_code`) →
   `confirmation_email_address` + `phone_number_formatted`, the user
   clicks the emailed link; poll
   `IsAccountWaitingForEmailConfirmation/v1` →
   `awaiting_email_confirmation` + `seconds_to_wait`; then
   `SendPhoneVerificationCode/v1`; finally
   `VerifyAccountPhoneWithCode/v1` (`code`).
2. Generate a device identifier `android:<UUID>` and `POST
   /ITwoFactorService/AddAuthenticator/v1/?access_token=` with
   `steamid`, `authenticator_type=1`, `device_identifier`,
   `sms_phone_id=1`, `version=2`, `authenticator_time` (server seconds).
   Status: 1 OK (returns `shared_secret`, `identity_secret`,
   `serial_number`, `revocation_code`, `token_gid`, `uri`, `server_time`,
   `secret_1`, `status`, `next_step`), 2 phone required, 29 an
   authenticator is already linked.
3. `next_step` (ETwoFactorNextStep) decides the activation step: 2
   asks for an SMS code, 3 for an email code ("Add Authenticator
   Request" email, valid for a short while), other values need no code.
   Accounts without a phone number get 3. Persist the returned secrets
   **immediately** after step 2, before requesting any activation code,
   or a later failure loses them forever.
4. `POST /ITwoFactorService/FinalizeAddAuthenticator/v1/?access_token=`
   with `steamid`, `authenticator_code` (the Steam Guard code for
   `authenticator_time`), `authenticator_time` (Steam server time in
   **seconds**), `activation_code` (the SMS or email code), and
   `validate_sms_code=1` only for an SMS code (0 for an email code).
   Retry with `authenticator_time` advanced 30 seconds while `want_more`
   or status 88 (code mismatch), up to 30 attempts. Status 89 rejects
   the activation code; `success && !want_more` completes.
5. `POST /ITwoFactorService/SendEmail/v1/?access_token=` (`email_type=2`)
   sends the "authenticator added" email.
6. Persist the returned secrets in the encrypted vault only and never
   log them.

## 7. UI

`Modal`/`Drawer`: confirmation list (`List` rows: avatar + description +
`ActionIconGroup` accept/deny) + detail view + accept/deny all (danger) +
polling settings (`Form`) + Remember me (`Checkbox`).

The Add button opens a menu with "Add authenticator" (the wizard), "Add
from otpauth link" and "Create Steam Guard authenticator".

The create flow is one modal with steps: credentials → Steam Guard login
code (email or device, as Steam asks) → activation code (SMS or email,
per `next_step`) → done. The login uses the interactive session API
(`BeginLogin`, `SubmitCode`, `Poll`). As soon as `AddAuthenticator`
returns, the entry is written to the encrypted vault with `pending:
true` and its enrollment step, and the login session is stored with it;
`FinalizeAddAuthenticator` promotes it to a finished authenticator. A
pending entry shows a "pending" tag and no codes, is skipped by the tray
menu, hotkeys, auto-copy and exports, and clicking it resumes the
activation step from the stored secrets.
