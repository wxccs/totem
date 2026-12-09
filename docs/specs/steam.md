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
4. `POST BeginAuthSessionViaCredentials/v1/` with fields: `account_name`,
   `encrypted_password`, `encryption_timestamp` (step 2's timestamp),
   `remember_login=true`, `platform_type=3` (MobileApp),
   `persistence=1` (persistent), `website_id="Mobile"`,
   `device_details {device_friendly_name, platform_type=3,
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

`POST https://api.steampowered.com/IMobileAuthService/GetWGToken/v0001`
(`access_token`) → `steamLogin = "{steamid}||{token}"`,
`steamLoginSecure = "{steamid}||{token_secure}"` written as cookies;
refresh only at startup and on error, no fixed heartbeat. If the call
fails and a refresh token is stored, renew the access token through
`GenerateAccessTokenForApp` and retry once. Single-account serial
requests (mutual exclusion).

## 3. Confirmation operations

- **timehash**: `base64( HMAC-SHA1( key=Base64Decode(identity_secret),
  data=BigEndianUint64(servertime) ‖ UTF8(tag) ) )`; servertime = (local
  time + serverTimeDiff)/1000.
- **List**: `GET https://steamcommunity.com/mobileconf/conf?p={deviceId}&a={steamid}&k={timehash}&t={servertime}&m=android&tag=conf`;
  parse the HTML fields: `data-confid`, `data-key`, item icon URL, three
  description blocks (details/traded items/time); no pagination.
- **Details**: `GET /mobileconf/details/{confid}?{same list parameters}`
  → JSON `html` field.
- **Accept/deny**: `GET
  /mobileconf/ajaxop?op=allow|cancel&p&a&k&t&m&tag=conf&cid={confid}&ck={key}`
  — **deny is `cancel`**; success = JSON `success==true`.

## 4. Time synchronization

`POST https://api.steampowered.com/ITwoFactorService/QueryTime/v0001`
(empty body) → `response.server_time` (seconds) × 1000 → serverTimeDiff;
on failure keep the old value and do not retry for 60 minutes.

## 5. Polling and storm prevention

- Interval in minutes (settings `steam.pollMinutes`); actions: `notify`
  (notify on new confirmations) / `autoconfirm` (accept automatically +
  notify, with a red UI warning) / `silent` (silently accept).
- After processing each confirmation, delay 1000ms + rand(500)ms;
  accepting/denying all executes each item in reverse order with the same
  throttling and supports cancellation.
- On error → RefreshSession first then retry; **only 3 consecutive
  failures trigger a single error notification**, then sleep normally
  (prevents notification storms during outages).
- New-confirmation notification (beeep/in-app Toast) click → open the
  confirmation window.
- **Remember login**: username/password are never stored; `sessionData`
  stores `{steamid, oauthtoken, refresh_token, conf_action,
  conf_minutes}` in vault extras.steam.sessionData; logout = clear
  everything + `ISteamWebUserPresenceOAuth/Logoff/v0001`.

## 6. UI

`Modal`/`Drawer`: confirmation list (`List` rows: avatar + description +
`ActionIconGroup` accept/deny) + detail view + accept/deny all (danger) +
polling settings (`Form`) + Remember me (`Checkbox`).
