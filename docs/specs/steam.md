# Steam Trade Confirmation Specification (M5, full replication)

Translated from section 11 of the totem master prompt (decision date
2026-12-09).

## 1. Login (for an already imported Steam authenticator)

1. Preset cookies: `mobileClientVersion=3067969+(2.1.3)`,
   `mobileClient=android`, `Steam_Language=english`; UA = the Android
   Nexus 4 string; Header `X-Requested-With:
   com.valvesoftware.android.steam.community`.
2. `POST https://steamcommunity.com/mobilelogin/getrsakey` (body:
   `username=`) → JSON `publickey_mod` (hex), `publickey_exp` (hex),
   `timestamp`.
3. Encrypt the password with **RSA PKCS#1 v1.5** → Base64.
4. `POST https://steamcommunity.com/mobilelogin/dologin/` with fields:
   `password, username, twofactorcode(= code computed now by this
   authenticator), emailauth, captchagid, captcha_text, emailsteamid,
   rsatimestamp, remember_login=false, oauth_client_id=DE45CD61,
   oauth_scope=read_profile write_profile read_client write_client,
   donotache(=epoch milliseconds)` (the field name `donotache` is copied
   literally).
5. Branches: `captcha_needed` (image
   `https://steamcommunity.com/public/captcha.php?gid=`) /
   `emailauth_needed` / `requires_twofactor` / `login_complete` + `oauth`
   (a **JSON-embedded string**; extract `oauth_token` and `steamid`).
6. Login failure/risk control → clear error copy + retry; implement per
   spec, degrade gracefully and prompt when Steam's modern risk control
   intervenes.

## 2. Session keep-alive

`POST https://api.steampowered.com/IMobileAuthService/GetWGToken/v0001`
(`access_token`) → `steamLogin = "{steamid}||{token}"`,
`steamLoginSecure = "{steamid}||{token_secure}"` written as cookies;
refresh only at startup and on error, no fixed heartbeat. Single-account
serial requests (mutual exclusion).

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
  stores `{steamid, cookies(string), oauthtoken, confs{duration, action,
  ids}}` in vault extras.steam.sessionData; logout = clear everything +
  `ISteamWebUserPresenceOAuth/Logoff/v0001`.

## 6. UI

`Modal`/`Drawer`: confirmation list (`List` rows: avatar + description +
`ActionIconGroup` accept/deny) + detail view + accept/deny all (danger) +
polling settings (`Form`) + Remember me (`Checkbox`).
