#!/usr/bin/env python3
"""Generate golden WinAuth XML fixtures for the one-shot importer.

The encryption is implemented independently from the Go importer: PBKDF2,
MD5, ISO10126-2 padding and a pure-Python Blowfish with WinAuth's
variable-length key schedule.

Fixture passwords are synthetic throwaways and protect fake data only.

Usage: /path/to/venv/bin/python scripts/fixtures/gen_winauth.py
"""

import hashlib
import random
import sys
from pathlib import Path
from xml.sax.saxutils import escape, quoteattr

sys.path.insert(0, str(Path(__file__).resolve().parent))
from blowfish_ref import encrypt_ecb_iso10126

REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT_DIR = REPO_ROOT / "testdata"

WINAUTH3_MAGIC_HEX = "57494e4155544833"

# Synthetic fixture passwords; they protect fake fixture data only.
CONFIG_PASSWORD = "totem-fixture-password-do-not-use"
PER_AUTH_PASSWORD = "totem-auth-fixture-password-do-not-use"

RNG = random.Random(20261209)
NOW_MS = 1_767_225_600_000

RFC_SECRET_HEX = "3132333435363738393031323334353637383930"  # ASCII "12345678901234567890"

GOOGLE_ID = "00000000-0000-4000-8000-000000000001"
MICROSOFT_ID = "00000000-0000-4000-8000-000000000002"
GUILDWARS_ID = "00000000-0000-4000-8000-000000000003"
OKTA_ID = "00000000-0000-4000-8000-000000000004"
HOTP_ID = "00000000-0000-4000-8000-000000000005"
STEAM_ID = "00000000-0000-4000-8000-000000000006"
BATTLENET_ID = "00000000-0000-4000-8000-000000000007"
TRION_ID = "00000000-0000-4000-8000-000000000008"

STEAM_SERIAL = "FAKE-SERIAL-0001"
STEAM_DEVICE = "android:00112233-4455-6677-8899-aabbccddeeff"
STEAM_DATA = '{"revocation_code":"FAKE-REV-001","serial_number":"FAKE-SERIAL-0001"}'
SESSION_DATA = '{"steamid":"76561190000000000"}'
BATTLENET_SERIAL = "US-1234-5678-9012"
TRION_SECRET = "FAKE-TRION-SECRET-0099"
TRION_SERIAL = "ABCD1234"
TRION_DEVICE = "1234567890ABCDE"


def xor_hex(text: str) -> str:
    return hashlib.sha1(text.encode()).hexdigest()


def encrypt_winauth3(
    xml_bytes: bytes,
    password: str,
    rng: random.Random,
    *,
    layer_salt_included: bool = True,
    hash_style: str = "raw",
    payload_hex_upper: bool = False,
) -> str:
    """Encrypt XML bytes in a WinAuth password-layer layout.

    hash_style selects what the SHA-256 integrity hash covers: the raw XML
    bytes ("raw"), or the hex text of the XML in upper or lower case, as
    WinAuth's Convert.ToHexString writes it.
    """
    header_salt = bytes(rng.randrange(256) for _ in range(8))
    layer_salt = bytes(rng.randrange(256) for _ in range(8))
    key_salt = layer_salt if layer_salt_included else header_salt
    key = hashlib.pbkdf2_hmac(
        "sha1", password.encode("utf-8"), key_salt, 2000, dklen=256
    )
    hex_text = xml_bytes.hex().upper() if payload_hex_upper else xml_bytes.hex()
    plaintext_hex = hex_text.encode("ascii")
    ciphertext = encrypt_ecb_iso10126(key, plaintext_hex, rng)

    if hash_style == "raw":
        hashed = xml_bytes
    elif hash_style == "hex_upper":
        hashed = xml_bytes.hex().upper().encode("ascii")
    elif hash_style == "hex_lower":
        hashed = xml_bytes.hex().lower().encode("ascii")
    else:
        raise ValueError(f"unknown hash style {hash_style}")

    digest = hashlib.sha256(header_salt + hashed).hexdigest()
    layer = (layer_salt.hex() if layer_salt_included else "")
    layer += ciphertext.hex()
    return WINAUTH3_MAGIC_HEX + header_salt.hex() + digest + layer


def encrypt_v2(xml_bytes: bytes, password: str, rng: random.Random) -> str:
    """Encrypt XML bytes in the legacy v2 (MD5-derived key) format."""
    salt = bytes(rng.randrange(256) for _ in range(8))
    key = hashlib.md5(salt + password.encode("utf-8")).digest()
    plaintext_hex = xml_bytes.hex().encode("ascii")
    ciphertext = encrypt_ecb_iso10126(key, plaintext_hex, rng)
    return salt.hex() + ciphertext.hex()


def secretdata(
    secret_hex: str, digits: int, hmac_name: str, period: int, extras: list[str]
) -> str:
    base = f"{secret_hex}\t{digits}\t{hmac_name}\t{period}"
    if extras:
        base += "|" + "|".join(extras)
    return base


def authenticator_data(
    secret_data: str,
    *,
    server_time_diff: int = 0,
    last_server_time: int = 0,
    restore_code_verified: bool = False,
) -> str:
    restore = ""
    if restore_code_verified:
        restore = "<restorecodeverified>true</restorecodeverified>"
    return (
        "<authenticatordata>"
        f"<servertimediff>{server_time_diff}</servertimediff>"
        f"<lastservertime>{last_server_time}</lastservertime>"
        f"<secretdata>{escape(secret_data)}</secretdata>"
        f"{restore}"
        "</authenticatordata>"
    )


def auth_node(
    auth_id: str,
    auth_type: str,
    name: str,
    body: str,
    *,
    autorefresh: bool = False,
    allowcopy: bool = True,
    copyoncode: bool = False,
    hideserial: bool = False,
    skin: str = "",
    hotkey: str = "",
) -> str:
    def boolean(value: bool) -> str:
        return "true" if value else "false"

    return (
        f"<WinAuthAuthenticator id={quoteattr(auth_id)} "
        f"type={quoteattr('WinAuth.' + auth_type)}>"
        f"<name>{escape(name)}</name>"
        f"<created>{NOW_MS}</created>"
        f"<autorefresh>{boolean(autorefresh)}</autorefresh>"
        f"<allowcopy>{boolean(allowcopy)}</allowcopy>"
        f"<copyoncode>{boolean(copyoncode)}</copyoncode>"
        f"<hideserial>{boolean(hideserial)}</hideserial>"
        f"<skin>{escape(skin)}</skin>"
        f"{hotkey}"
        f"{body}"
        "</WinAuthAuthenticator>"
    )


def build_authenticators(*, per_auth_encrypted: bool) -> list[str]:
    hotkey = (
        "<hotkey>"
        "<modifiers>6</modifiers>"
        "<key>0x4B</key>"
        "<action>copy</action>"
        "</hotkey>"
    )

    google_data = authenticator_data(secretdata(RFC_SECRET_HEX, 6, "HMAC-SHA1", 30, []))
    microsoft_data = authenticator_data(
        secretdata(RFC_SECRET_HEX, 6, "HMAC-SHA1", 30, [])
    )
    guildwars_data = authenticator_data(
        secretdata(RFC_SECRET_HEX, 6, "HMAC-SHA1", 30, [])
    )
    okta_data = authenticator_data(secretdata(RFC_SECRET_HEX, 6, "HMAC-SHA1", 30, []))
    hotp_data = authenticator_data(
        secretdata(RFC_SECRET_HEX, 6, "HMAC-SHA1", 30, ["7"])
    )
    steam_data = authenticator_data(
        secretdata(
            RFC_SECRET_HEX,
            5,
            "HMAC-SHA1",
            30,
            [
                bytes(STEAM_SERIAL, "utf-8").hex(),
                bytes(STEAM_DEVICE, "utf-8").hex(),
                bytes(STEAM_DATA, "utf-8").hex(),
                bytes(SESSION_DATA, "utf-8").hex(),
            ],
        ),
        server_time_diff=1500,
    )
    battlenet_data = authenticator_data(
        secretdata(
            RFC_SECRET_HEX,
            8,
            "HMAC-SHA1",
            30,
            [bytes(BATTLENET_SERIAL, "utf-8").hex()],
        ),
        restore_code_verified=True,
    )
    trion_data = authenticator_data(
        secretdata(
            bytes(TRION_SECRET, "utf-8").hex(),
            6,
            "HMAC-SHA1",
            30,
            [bytes(TRION_SERIAL, "utf-8").hex(), bytes(TRION_DEVICE, "utf-8").hex()],
        )
    )

    if per_auth_encrypted:
        hotp_data = (
            "<authenticatordata encrypted=\"y\">"
            + encrypt_winauth3(hotp_data.encode("utf-8"), PER_AUTH_PASSWORD, RNG)
            + "</authenticatordata>"
        )

    return [
        auth_node(
            GOOGLE_ID,
            "GoogleAuthenticator",
            "Google Account",
            google_data,
            autorefresh=True,
            skin="google",
            hotkey=hotkey,
        ),
        auth_node(MICROSOFT_ID, "MicrosoftAuthenticator", "Microsoft Account", microsoft_data, skin="microsoft"),
        auth_node(GUILDWARS_ID, "GuildWarsAuthenticator", "Guild Wars 2 Account", guildwars_data, skin="guildwars"),
        auth_node(OKTA_ID, "OktaVerifyAuthenticator", "Okta Verify Account", okta_data, skin="okta"),
        auth_node(HOTP_ID, "HOTPAuthenticator", "HOTP Account", hotp_data, skin="hotp"),
        auth_node(STEAM_ID, "SteamAuthenticator", "Steam Account", steam_data, skin="steam"),
        auth_node(
            BATTLENET_ID,
            "BattleNetAuthenticator",
            "Battle.net Account",
            battlenet_data,
            skin="battlenet",
            hideserial=True,
        ),
        auth_node(TRION_ID, "TrionAuthenticator", "Trion Account", trion_data, skin="trion"),
    ]


def inner_config(*, per_auth_encrypted: bool) -> str:
    nodes = build_authenticators(per_auth_encrypted=per_auth_encrypted)
    body = "\n  ".join(nodes)
    return f'<config version="3.6">\n  {body}\n</config>'


def main() -> None:
    OUTPUT_DIR.mkdir(exist_ok=True)

    config = inner_config(per_auth_encrypted=True)
    config_bytes = config.encode("utf-8")
    encrypted = encrypt_winauth3(config_bytes, CONFIG_PASSWORD, RNG)
    outer = (
        '<WinAuth version="3.6">\n  '
        f'<data encrypted="y" sha1="{xor_hex(config)}">{encrypted}</data>\n'
        "</WinAuth>\n"
    )
    (OUTPUT_DIR / "winauth_password.xml").write_text(outer, encoding="utf-8")

    plain_config = inner_config(per_auth_encrypted=False)
    plain_root = plain_config.replace('<config version="3.6">', '<WinAuth version="3.6">', 1)
    plain_root = plain_root.replace("</config>", "</WinAuth>", 1)
    (OUTPUT_DIR / "winauth_plain.xml").write_text(plain_root + "\n", encoding="utf-8")

    plain_bytes = plain_config.encode("utf-8")
    v2_ciphertext = encrypt_v2(plain_bytes, CONFIG_PASSWORD, RNG)
    v2 = (
        '<WinAuth version="2.0" encrypted="y">'
        f"{v2_ciphertext}"
        "</WinAuth>\n"
    )
    (OUTPUT_DIR / "winauth_v2.xml").write_text(v2, encoding="utf-8")

    # Real WinAuth 3.x hashes the uppercase hex text of the XML (as
    # Convert.ToHexString writes it) and keeps a per-layer salt.
    hexhash = encrypt_winauth3(
        config_bytes,
        CONFIG_PASSWORD,
        RNG,
        hash_style="hex_upper",
        payload_hex_upper=True,
    )
    (OUTPUT_DIR / "winauth_hexhash.xml").write_text(
        '<WinAuth version="3.6">\n  '
        f'<data encrypted="y" sha1="{xor_hex(config)}">{hexhash}</data>\n'
        "</WinAuth>\n",
        encoding="utf-8",
    )

    # A layout variant without the per-layer salt prefix.
    seqsalt = encrypt_winauth3(
        config_bytes, CONFIG_PASSWORD, RNG, layer_salt_included=False
    )
    (OUTPUT_DIR / "winauth_seqsalt.xml").write_text(
        '<WinAuth version="3.6">\n  '
        f'<data encrypted="y" sha1="{xor_hex(config)}">{seqsalt}</data>\n'
        "</WinAuth>\n",
        encoding="utf-8",
    )

    v3_ciphertext = encrypt_winauth3(plain_bytes, CONFIG_PASSWORD, RNG)
    v3_root = (
        '<WinAuth version="3.0" encrypted="y">'
        f"{v3_ciphertext}"
        "</WinAuth>\n"
    )
    (OUTPUT_DIR / "winauth_v3root.xml").write_text(v3_root, encoding="utf-8")

    print("wrote winauth_password.xml, winauth_hexhash.xml, winauth_seqsalt.xml,")
    print("      winauth_plain.xml, winauth_v2.xml, winauth_v3root.xml")


if __name__ == "__main__":
    main()
