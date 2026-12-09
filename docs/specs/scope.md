# Out of Scope (Scope Discipline)

Translated from section 14 of the totem master prompt (decision date
2026-12-09). Features listed here stay out; if a task seems to require
one, stop and ask the user.

1. Server-side registration/restore: Battle.net
   enroll/initiatePaperRestore/validatePaperRestore and Trion
   create-device-key/retrieve-device-key remain out of scope.
   **Steam AddAuthenticator/FinalizeAddAuthenticator were moved into scope
   on 2026-12-09 at the user's explicit request** (see `decisions.md`);
   enrollment never runs against credentials unless the user explicitly
   authorizes it for a specific account.
2. Keyboard injection (Inject), advanced hotkey scripting,
   HotKeySequence.
3. Windows DPAPI protection mode, registry-based settings storage,
   registry PGP backup, WinAuth v2 registry migration.
4. Authenticator Plus import (removed upstream); live camera QR scanning
   (only image files/URLs/data URIs).
5. Automatic binary download/replacement (updates only check and prompt).
6. Microsoft/GuildWars/Okta as independent types (merged into generic
   TOTP + presets).
7. No imitation of the Metro visual style (Lobe MyGo language only).
8. No translation/copying of any WinAuth or ykcore source code.
