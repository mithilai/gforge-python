"""Detection-engine tests, ported from the upstream Node test suite.

Fixtures here deliberately contain secret-shaped strings (example provider
tokens, a sample DB password). They are fake; see ``.gforgeignore``.
"""

from __future__ import annotations

import random
import re
import string
import time
from typing import List

from gforge.scanner import (
    GENERIC_SECRET_RULE_ID,
    decode_blob,
    entropy_candidates,
    format_report,
    is_env_template,
    looks_like_dotenv_secret,
    match_filename_rule,
    parse_allowlist,
    reads_as_words,
    scan_staged,
    scan_text,
    shannon_entropy,
)

# Canonical AWS example key: 40 base64 chars with two "/" separators.
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
# 43 chars, where "-" and "_" are alphabet characters.
B64URL_TOKEN = "kM8Yq-3xZv7TbN2wRp5LsJ4hGf9dCe1aUiOoPqXyZmA"


def rule_ids(path: str, text: str, **kwargs: bool) -> List[str]:
    return [finding.rule_id for finding in scan_text(path, text, **kwargs)]


# --- generic credential assignments -----------------------------------------


def test_detects_a_generic_keyword_value_secret():
    assert GENERIC_SECRET_RULE_ID in rule_ids("config.txt", "DB_PASS=psspl@443e")
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.yml", 'password: "hunter2longvalue"')
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.js", "const api_key = 'abcd1234efgh'")


def test_detects_a_variety_of_hardcoded_credential_assignments():
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.js", 'const password = "s3cr3tValue!"')
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.py", "PASSWORD = 'hunter2value'")
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.json", '"client_secret": "abcd1234efgh5678"')
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.ini", "connection_string=Server=db;Pwd=abcd1234;")
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.txt", "Authorization: Bearer abcdef2345token")
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.env", "SESSION_KEY=9f8e7d6c5b4a3210")


def test_does_not_flag_credential_keys_wired_to_env_vars():
    """Well-written config that reads secrets from the environment must pass."""
    assert rule_ids("config/db.js", "password: process.env.DB_PASSWORD,") == []
    assert rule_ids("config/db.js", "password: config.get('db.password'),") == []
    assert rule_ids("config/db.js", "password: getSecret('db'),") == []
    assert rule_ids("config/db.js", "password: `${DB_PASSWORD}`,") == []
    assert rule_ids("app.py", "password = os.environ['DB_PASSWORD']") == []
    assert rule_ids("settings.py", 'PASSWORD = os.getenv("DB_PASSWORD")') == []
    assert rule_ids("app.sh", "PASSWORD=$DB_PASSWORD") == []
    assert rule_ids("config.json", '"password": "DB_PASSWORD"') == []  # env-name placeholder
    assert rule_ids(".env.example", "DB_PASSWORD=changeme") == []


def test_still_flags_hardcoded_credentials_in_config_files():
    assert GENERIC_SECRET_RULE_ID in rule_ids("config/config.json", '"password": "MyS3cretDbPass"')
    assert GENERIC_SECRET_RULE_ID in rule_ids("config/db.js", "password: 'MyS3cretDbPass',")


def test_in_code_an_unquoted_bare_identifier_is_a_reference():
    assert rule_ids("auth.js", "user.password = hashedPassword") == []
    assert rule_ids("auth.ts", "const password = hashedValue;") == []
    assert rule_ids("login.py", "password = user_input") == []
    # But a quoted literal in code is still a hardcoded secret.
    assert GENERIC_SECRET_RULE_ID in rule_ids("auth.js", 'const password = "hunter2secret";')


def test_in_config_files_an_unquoted_bare_word_is_a_literal():
    assert GENERIC_SECRET_RULE_ID in rule_ids(".env", "PASSWORD=hunter2secret")
    assert GENERIC_SECRET_RULE_ID in rule_ids("app.yml", "password: hunter2secret")
    assert GENERIC_SECRET_RULE_ID in rule_ids("db.properties", "db.password=hunter2secret")


# --- provider rules ----------------------------------------------------------


def test_detects_provider_tokens_and_private_keys():
    assert "github-pat" in rule_ids("a", "ghp_" + "a" * 36)
    assert "aws-access-key-id" in rule_ids("a", "AKIAIOSFODNN7EXAMPLE")
    assert "stripe-secret-key" in rule_ids("a", "sk_live_" + "a" * 24)
    assert "google-api-key" in rule_ids("a", "AIza" + "A1b2" * 8 + "xyz")
    assert "private-key" in rule_ids("a", "-----BEGIN RSA PRIVATE KEY-----")


def test_detects_credentials_embedded_in_a_url():
    assert "basic-auth-url" in rule_ids("a", "postgres://user:supersecret@db:5432/app")


def test_detects_a_pypi_upload_token():
    token = "pypi-AgEIcHlwaS" + "Ab3Cd4Ef5G" * 6
    assert "pypi-token" in rule_ids("a", f"password = {token}")


# --- entropy -----------------------------------------------------------------


def test_detects_unnamed_high_entropy_strings():
    assert "high-entropy-string" in rule_ids("a", 'x = "Zx9Kq2mVbN7pLwR4tYaSdFgHjKlPoIuY"')


def test_does_not_flag_bare_references_or_ordinary_code():
    assert rule_ids("a", "const t = process.env.GITHUB_TOKEN") == []
    assert rule_ids("a", "token: ${{ secrets.GITHUB_TOKEN }}") == []
    assert rule_ids("a", "the quick brown fox jumps over the lazy dog") == []
    assert rule_ids("a", "password=") == []


def test_entropy_ignores_shas_uuids_and_lockfiles():
    assert "high-entropy-string" not in rule_ids(
        "a", "rev 9e3c1f2a5b7d8e0a1c2b3d4e5f60718293a4b5c6"
    )
    assert "high-entropy-string" not in rule_ids("a", "id=123e4567-e89b-12d3-a456-426614174000")
    assert "high-entropy-string" not in rule_ids(
        "package-lock.json", '"integrity":"sha512-' + "Zx9Kq2mV" * 6 + '"'
    )
    assert "high-entropy-string" not in rule_ids("uv.lock", '"' + "Zx9Kq2mV" * 6 + '"')


def test_entropy_does_not_flag_ordinary_long_identifiers():
    for identifier in (
        "buildBookingMatchWhereClause",
        "ManagerDashboardUpcomingAnalyticsCard",
        "UpdateLocationSummaryEmailPreferencesDto",
        "fetchRawAudioFromPBX",
    ):
        assert "high-entropy-string" not in rule_ids(
            "service.ts", f"  async {identifier}(input) {{"
        ), identifier

    # An identifier-shaped string that is actually random (vowel-sparse) is caught.
    assert "high-entropy-string" in rule_ids("a.ts", 'const k = "Zx9Kq2mVbN7pLwR4tYaSdFgHjKlPoIuY"')


def test_entropy_scores_path_segments_not_the_whole_path():
    import_line = (
        "import GlobalFilterSummaryTrigger from "
        "'src/components/GlobalFilterSidebar/GlobalFilterSummaryTrigger'"
    )
    assert rule_ids("Layout.tsx", import_line) == []
    assert rule_ids("x.tsx", "from 'src/components/agent-dashboard/AgentCallVolumeChart'") == []
    assert rule_ids("x.ts", " * documents/modules/webhook-implementation/bug-fix/).") == []
    assert rule_ids("x.js", "// node_modules/.vite/deps/chunk-QWERTYUIOP") == []
    assert rule_ids("x.ts", "from 'client/src/api/v2/endpoints/CustomerBookingEndpoints'") == []
    assert rule_ids("x.ts", "from 'src/modules/oauth2/strategies/GoogleOAuth2Strategy'") == []
    assert rule_ids("x.ts", "from 'src/aws/s3/S3StorageAdapterFactory'") == []


def test_entropy_leaves_ordinary_path_shaped_prose_alone():
    assert rule_ids("README.md", "See [the guide](documents/modules/webhook-impl/setup/).") == []
    assert (
        rule_ids("index.html", '<script src="https://cdn.example.com/static/js/main-chunk">') == []
    )
    assert (
        rule_ids("x.ts", "import { thing } from '@babel/plugin-transform-runtime/lib/help'") == []
    )
    assert (
        rule_ids("x.ts", "from '../../../shared/infrastructure/persistence/RepositoryFactory'")
        == []
    )
    assert rule_ids("Makefile", "OUT := build/artifacts/linux-amd64/release-bundle") == []
    # Python-flavoured equivalents of the same shapes.
    assert rule_ids("x.py", "from application.infrastructure.persistence import Repository") == []
    assert rule_ids("x.py", "PATH = 'src/application/services/notification_dispatcher.py'") == []


def test_path_splitting_does_not_hide_base64_secrets_containing_a_slash():
    assert "high-entropy-string" in rule_ids("a.ts", f'const k = "{AWS_SECRET_KEY}"')
    assert "high-entropy-string" in rule_ids("a.env", f"AWS_SECRET_ACCESS_KEY={AWS_SECRET_KEY}")
    assert "high-entropy-string" in rule_ids("a.ts", f"sig = '{B64URL_TOKEN}'")
    assert "high-entropy-string" in rule_ids("a.ts", f"url = '/auth/reset/{B64URL_TOKEN}'")
    assert "high-entropy-string" in rule_ids("a.ts", f"url = '/api/v1/token/{B64URL_TOKEN}'")
    assert "high-entropy-string" in rule_ids(
        "a.ts", 'blob = "Zm9vL2Jhci9iYXo/cXV4Kzk4NzY1NDMyMTBhYmNkZWY="'
    )


def test_a_high_entropy_segment_inside_a_path_is_still_flagged():
    assert "high-entropy-string" in rule_ids(
        "index.html", 'href="/assets/vendor-apexcharts-BlCFUAhW.js"'
    )
    assert "high-entropy-string" in rule_ids("a.ts", f"const u = 'src/components/{AWS_SECRET_KEY}'")


def test_a_path_and_a_secret_on_the_same_line_still_yields_a_finding():
    line = (
        "import x from 'src/components/agent-dashboard/AgentCallVolumeChart'; "
        f'const k = "{AWS_SECRET_KEY}";'
    )
    assert "high-entropy-string" in rule_ids("x.ts", line)


def test_entropy_candidates_decomposes_paths_and_leaves_opaque_tokens_whole():
    assert entropy_candidates("src/components/GlobalFilterSidebar/GlobalFilterSummaryTrigger") == [
        "src",
        "components",
        "GlobalFilterSidebar",
        "GlobalFilterSummaryTrigger",
    ]
    # Leading and trailing separators must not produce empty candidates.
    assert entropy_candidates("/documents/modules/webhook-implementation/") == [
        "documents",
        "modules",
        "webhook-implementation",
    ]
    # Not paths: no separator, a single segment, base64 padding, or a long random
    # segment are all scored whole.
    assert entropy_candidates(AWS_SECRET_KEY) == [AWS_SECRET_KEY]
    assert entropy_candidates(B64URL_TOKEN) == [B64URL_TOKEN]
    assert entropy_candidates("Zx9Kq2mVbN7pLwR4tYaSdFgHjKlPoIuY") == [
        "Zx9Kq2mVbN7pLwR4tYaSdFgHjKlPoIuY"
    ]
    assert entropy_candidates("/onlyonesegmentislongenough") == ["/onlyonesegmentislongenough"]
    assert entropy_candidates("aGVsbG8=/d29ybGQ=") == ["aGVsbG8=/d29ybGQ="]
    # SCREAMING_SNAKE_CASE segments are const/env names, not base64.
    assert entropy_candidates("SRC/COMPONENTS/GLOBALFILTERSUMMARYTRIGGER") == [
        "SRC",
        "COMPONENTS",
        "GLOBALFILTERSUMMARYTRIGGER",
    ]


def test_interpolated_strings_and_screaming_snake_path_segments_are_not_secrets():
    assert rule_ids("voice_changer.py", '    headers = {"Authorization": f"Bearer {token}"}') == []
    assert rule_ids("a.py", 'auth = f"Bearer {access_token}"') == []
    assert rule_ids("a.cs", 'password = $"{dbPassword}"') == []
    assert "high-entropy-string" not in rule_ids(
        "setup.sh", '  python -m pip install -r "$BACKEND_DIR/requirements.txt"'
    )
    assert len(entropy_candidates("BACKEND_DIR/requirements")) == 2
    # But real hardcoded secrets are still caught.
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.py", 'password = "MyR3alHardcodedValue"')
    assert "high-entropy-string" in rule_ids("a.ts", f'const k = "{AWS_SECRET_KEY}"')


# --- log statements, labels, route templates --------------------------------


def test_the_generic_rule_does_not_mine_values_out_of_log_statements():
    assert rule_ids("sw.ts", "console.error('[AuthManager] Failed to clear auth:', error);") == []
    assert rule_ids("sw.ts", "console.error('[SERVICE_WORKER] Failed to clear token:', e);") == []
    assert (
        rule_ids(
            "conn.ts",
            "console.log('[Connection] Using auth token:', authState.token ? 'Yes' : 'No');",
        )
        == []
    )
    assert rule_ids("log.ts", "logger.info('auth token: ' + t)") == []
    assert rule_ids("log.py", "logger.info('failed to refresh token:', exc_info=True)") == []


def test_labels_auth_schemes_and_route_templates_are_not_credentials():
    assert rule_ids("routes.ts", 'export const AUTH = "auth";') == []
    assert rule_ids("consts.ts", 'BEARER: "Bearer"') == []
    assert rule_ids("README.md", '-H "Authorization: Bearer YOUR_JWT_TOKEN"') == []
    assert rule_ids("routes.ts", 'export const CHANGE_PASSWORD = "changepassword/:uuid";') == []
    assert (
        rule_ids(
            "keys.ts",
            "export const CALL_HISTORY_SKIP_DEFAULT_FILTERS_SESSION_KEY = "
            '"call-history-skip-default-filters";',
        )
        == []
    )


def test_the_same_shapes_carrying_a_real_credential_are_still_blocked():
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.txt", "Authorization: Bearer abcdef2345token")
    assert GENERIC_SECRET_RULE_ID in rule_ids(
        "a.sh", 'curl -H "Authorization: Basic YWRtaW46czNjcjN0"'
    )
    assert GENERIC_SECRET_RULE_ID in rule_ids("c.ts", 'BEARER: "Bearer aX9kQm2pLw8vRt4z"')
    assert GENERIC_SECRET_RULE_ID in rule_ids("c.ts", 'const AUTH = "s3cr3tAuthValue123";')
    # A route prefix does not launder a token appended to it.
    assert GENERIC_SECRET_RULE_ID in rule_ids(
        "r.ts", 'export const TOKEN = "changepassword/:uuid/aX9kQm2pLw8vRt4zNc";'
    )
    assert GENERIC_SECRET_RULE_ID in rule_ids(
        "r.ts", 'const token = "changepassword/:uuid/a3f9b2c8d1e4f7a2b9c3d8e1f4a7b2c9";'
    )
    assert GENERIC_SECRET_RULE_ID in rule_ids(
        "r.ts", 'const token = "changepassword/:uuid/qwrtypsdfghjklzxcvbnmqwe";'
    )
    # A descriptive key name does not launder a real value.
    assert GENERIC_SECRET_RULE_ID in rule_ids(
        "keys.ts", 'export const CALL_HISTORY_SESSION_KEY = "aX9kQm2pLw8vRt4zNc";'
    )
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.sh", 'PASSWORD="it\'s-a-s3cr3t"')
    assert GENERIC_SECRET_RULE_ID in rule_ids("a.js", 'const token = "abc123def456" // user\'s key')


# --- allowlists and file rules ----------------------------------------------


def test_inline_gforge_allow_suppresses_a_line():
    assert rule_ids("a", "DB_PASS=psspl@443e # gforge:allow") == []
    assert rule_ids("a", "DB_PASS=psspl@443e // gitleaks:allow") == []


def test_filename_rules_block_secret_files_but_allow_templates():
    env_rule = match_filename_rule(".env")
    assert env_rule is not None and env_rule.id == "secret-file-env"
    prod_rule = match_filename_rule("app/.env.production")
    assert prod_rule is not None and prod_rule.id == "secret-file-env"
    assert match_filename_rule(".env.example") is None
    key_rule = match_filename_rule("deploy/id_rsa")
    assert key_rule is not None and key_rule.id == "secret-file"
    p12_rule = match_filename_rule("cert.p12")
    assert p12_rule is not None and p12_rule.id == "secret-file"
    assert match_filename_rule("src/app.py") is None
    # Windows-style separators resolve to the same basename.
    win_rule = match_filename_rule("deploy\\id_rsa")
    assert win_rule is not None and win_rule.id == "secret-file"


def test_env_templates_skip_generic_rules_but_still_catch_real_tokens():
    assert is_env_template(".env.example")
    assert not is_env_template(".env")

    allowed = scan_staged(
        allowlist=[],
        files=[".env.example"],
        dotenv_secrets=[],
        read=lambda _: "SECRET=your-value-here",
        use_gitleaks=False,
    )
    assert allowed.findings == []

    real = scan_staged(
        allowlist=[],
        files=[".env.example"],
        dotenv_secrets=[],
        read=lambda _: "GITHUB_TOKEN=ghp_" + "a" * 36,
        use_gitleaks=False,
    )
    assert any(finding.rule_id == "github-pat" for finding in real.findings)


def test_allowlist_skips_matching_paths():
    allowlist = parse_allowlist("config.txt\n# comment\n^secrets/")

    blocked = scan_staged(
        allowlist=allowlist,
        files=["other.txt"],
        dotenv_secrets=[],
        read=lambda _: "DB_PASS=psspl@443e",
        use_gitleaks=False,
    )
    assert blocked.findings

    for path in ("config.txt", "secrets/prod.txt"):
        allowed = scan_staged(
            allowlist=allowlist,
            files=[path],
            dotenv_secrets=[],
            read=lambda _: "DB_PASS=psspl@443e",
            use_gitleaks=False,
        )
        assert allowed.findings == [], path


def test_an_invalid_regex_in_the_allowlist_falls_back_to_a_substring_match():
    allowlist = parse_allowlist("test/fixtures[\n")
    assert len(allowlist) == 1
    assert allowlist[0]("test/fixtures[/creds.txt")
    assert not allowlist[0]("src/app.py")


# --- reporting ---------------------------------------------------------------


def test_report_never_contains_the_matched_secret_value():
    result = scan_staged(
        allowlist=[],
        files=["config.txt"],
        dotenv_secrets=[],
        read=lambda _: "DB_PASS=psspl@443e",
        use_gitleaks=False,
    )
    report = format_report(result)
    assert "psspl@443e" not in report
    assert "config.txt" in report
    assert "generic-secret-assignment" in report


def test_report_falls_back_to_ascii_glyphs_when_unicode_is_unavailable():
    result = scan_staged(
        allowlist=[],
        files=["config.txt"],
        dotenv_secrets=[],
        read=lambda _: "DB_PASS=psspl@443e",
        use_gitleaks=False,
    )
    ascii_report = format_report(result, unicode_ok=False)
    ascii_report.encode("ascii")  # must not raise
    assert "⚒" not in ascii_report


# --- Twilio / .env cross-reference ------------------------------------------


def test_detects_a_bare_twilio_auth_token_only_in_a_twilio_context():
    token = "0123456789abcdef0123456789abcdef"  # 32 hex, no keyword
    assert "twilio-auth-token" in rule_ids("app.js", f"const c = twilio(sid, '{token}');")
    assert "twilio-auth-token" in rule_ids(
        "app.js", "const sid='AC" + "a" * 32 + f"';\nconst t='{token}';"
    )
    # No Twilio context: a bare 32-hex string (etag/md5) must NOT be flagged.
    assert "twilio-auth-token" not in rule_ids("hash.js", f"const etag = '{token}';")
    # A 40-hex git SHA must not match the 32-hex rule even with context.
    assert "twilio-auth-token" not in rule_ids(
        "app.js", "# twilio\nsha='9e3c1f2a5b7d8e0a1c2b3d4e5f60718293a4b5c6'"
    )


def test_cross_references_staged_code_against_dotenv_secret_values():
    token = "0123456789abcdef0123456789abcdef"

    leak = scan_staged(
        allowlist=[],
        dotenv_secrets=[token],
        files=["src/twilio_client.py"],
        read=lambda _: f'client = Client(sid, "{token}")',
        use_gitleaks=False,
    )
    assert any(finding.rule_id == "hardcoded-dotenv-secret" for finding in leak.findings)
    assert not re.search(token, format_report(leak))

    clean = scan_staged(
        allowlist=[],
        dotenv_secrets=[token],
        files=["clean.py"],
        read=lambda _: "answer = 42",
        use_gitleaks=False,
    )
    assert clean.findings == []


# --- encoding ----------------------------------------------------------------


def test_decodes_utf16_and_bom_blobs():
    secret = "password=SuperSecretValue123"
    utf16le = b"\xff\xfe" + (secret + "\n").encode("utf-16-le")
    assert secret in decode_blob(utf16le)
    assert any(
        finding.rule_id == GENERIC_SECRET_RULE_ID
        for finding in scan_text("config.txt", decode_blob(utf16le))
    )

    assert decode_blob(b"\xef\xbb\xbf" + secret.encode("utf-8")) == secret
    assert decode_blob(secret.encode("utf-8")) == secret
    assert decode_blob(b"\xfe\xff" + secret.encode("utf-16-be")) == secret
    assert decode_blob(b"") == ""
    assert decode_blob(None) == ""


def test_decodes_utf8_text_without_a_bom():
    text = "# comentário: sem segredos aqui\n"
    assert decode_blob(text.encode("utf-8")) == text


# --- misc --------------------------------------------------------------------


def test_does_not_flag_trivial_non_secret_values():
    assert rule_ids("config.txt", "PASS=123") == []
    assert rule_ids("config.txt", "PORT=3000") == []
    assert rule_ids("config.txt", "DEBUG=true") == []


def test_shannon_entropy_scores_random_strings_above_plain_text():
    assert shannon_entropy("Zx9Kq2mVbN7pLwR4tYaSdFgHjKl") > 4.2
    assert shannon_entropy("a" * 20) < 1
    assert shannon_entropy("") == 0


# --- false positives reported from real projects ----------------------------


def dotenv_lines(text: str, *secrets: str) -> List[int]:
    result = scan_staged(
        allowlist=[],
        files=["notes.md"],
        dotenv_secrets=list(secrets),
        read=lambda _: text,
        use_gitleaks=False,
    )
    return [f.line for f in result.findings if f.rule_id == "hardcoded-dotenv-secret"]


def test_inline_allow_also_applies_to_the_dotenv_cross_reference():
    assert dotenv_lines("host mail-relay-77x <!-- gforge:allow -->", "mail-relay-77x") == []
    # Allowing one line does not allow the same value on another.
    text = "a mail-relay-77x # gforge:allow\nb mail-relay-77x"
    assert dotenv_lines(text, "mail-relay-77x") == [2]


def test_the_dotenv_cross_reference_reports_every_matching_line():
    text = "a Zx9Kq2mVbN\nb\nc pLwR4tYaSd Zx9Kq2mVbN\nd Zx9Kq2mVbN"
    assert dotenv_lines(text, "Zx9Kq2mVbN", "pLwR4tYaSd") == [1, 3, 4]


def test_a_word_like_dotenv_value_must_match_as_a_whole_word():
    assert dotenv_lines("engine: postgresql", "postgres") == []
    assert dotenv_lines("password is postgres.", "postgres") == [1]
    assert dotenv_lines(r'print("user\npostgres")', "postgres") == [1]
    assert dotenv_lines("mysql -uroot -ppostgres app", "postgres") == [1]
    assert dotenv_lines("url?k%3Dpostgres", "postgres") == [1]
    # A long or random value cannot occur by accident, so it matches anywhere.
    assert dotenv_lines("xSunflowerfieldx", "Sunflowerfield") == [1]
    assert dotenv_lines("url?k%3DZx9Kq2mVbNtail", "Zx9Kq2mVbN") == [1]


def test_public_dotenv_values_are_not_secrets():
    for key, value in (
        ("MAIL_SERVER", "smtp.office365.com"),
        ("MODEL_NAME", "openai/gpt-oss-20b"),
        ("API_BASE_URL", "https://api.example.com/v1"),
        ("KEY_VAULT_URL", "https://contoso.vault.azure.net/"),
    ):
        assert not looks_like_dotenv_secret(key, value), key
    for key, value in (
        ("DB_PASSWORD", "correct-horse-battery-9"),
        ("DB_PW", "Summer-Breeze-2024"),
        ("HOOK_URL", "https://hooks.example.com/hooks/catch/1234567/bq7xk2m/"),
        ("NTFY_TOKEN_URL", "https://ntfy.example/acme-alerts-production-Kq7xZ2"),
        ("API_AUTH", "aX9kQm2pLw8vRt4z"),
        ("SENTRY", "aX9kQm2pLw8vRt4z"),
        ("DATABASE_URL", "postgres://app:hunter2real@db.example.com/app"),
        ("SECRET_HOOK", "https://hooks.example.com/services/T0aX9kQm2/pLw8vRt4zNc"),
    ):
        assert looks_like_dotenv_secret(key, value), key


def test_references_types_and_collections_are_not_hardcoded_credentials():
    for path, line in (
        ("a.py", 'json={"token": link["token"]}'),
        ("a.py", '"secret_key": credential["secretKey"]}'),
        ("a.py", "token = tokens[index]"),
        ("a.js", "if(t.auth===undefined)return"),
        ("a.py", "token: Annotated[str, StringConstraints(min_length=20)]"),
        ("a.py", "password: Optional[str] = Field(default=None, max_length=72)"),
        ("a.py", "headers={'Authorization': f\"Bearer {token.json()['access_token']}\"}"),
        ("a.py", 'f"Authorization: Bearer {PUSH}\\r\\n"'),
        ("a.py", "f\"authorization: {record['dispatches']}\""),
        ("a.py", 'token = {"X-Csrf-Token": self.meta["token"]}'),
        ("a.js", 'pass: ["check", "ok"], repair: ["reply", "warn"]'),
        ("a.js", "credentials: {username: name, password: secret}"),
        ("a.tsx", "<Panel secret={saved} />"),
        ("a.md", "calls the API with `Authorization: Bearer <access token>`."),
        ("a.md", "the user has `must_change_password = true`: at first sign-in"),
        ("a.md", "ADMIN_API_KEY=your-own-admin-key"),
        ("a.py", 'password = "<your password>"'),
    ):
        assert rule_ids(path, line) == [], line


def test_prose_labels_and_fetch_modes_are_not_hardcoded_credentials():
    for path, line in (
        ("a.md", "Treat it like a password: don't put it in a chat."),
        ("a.md", "| **No password: only the firewalls protect it** |"),
        ("a.tsx", 'aria-label={visible ? "Hide password" : "Show password"}'),
        ("a.tsx", "type={field.secret ? 'password' : 'text'}"),
        ("a.tsx", 'label={x ? "Hide password" : "Show password"} size={24}'),
        ("a.ts", "credentials: 'same-origin',"),
        ("a.ts", 'credentials: "include",'),
        ("release.yml", "  id-token: write # OIDC: no long-lived token"),
        ("release.yml", "permissions: { id-token: none }"),
    ):
        assert rule_ids(path, line) == [], line


def test_the_new_exemptions_do_not_hide_a_literal_beside_them():
    for path, line in (
        ("a.py", 'json={"token": link["token"], "password": "hunter2real"}'),
        ("a.py", 'password: Optional[str] = "hunter2real"'),
        ("a.ts", 'password: string = "hunter2real"'),
        ("a.py", 'credentials = {"user": "app", "password": "hunter2real"}'),
        ("a.js", 'password: ["hunter2real"]'),
        ("a.yml", "password: [hunter2real]"),
        ("a.yml", "password: correct horse battery staple"),
        ("a.md", "password: hunter2real is the one to use"),
        ("a.py", 'credentials = {"admin": "Xk9#mQ2vL!"}'),
        ("a.py", 'credentials = ["admin", "Xk9#mQ2vL!"]'),
        ("a.py", 'token = [None, "Xk9mQ2vL7pRt"]'),
        ("a.py", 'secret = {"value": "Xk9mQ2vL7pRt",'),
        ("a.yml", "credentials: {admin: Xk9mQ2vL7pRt}"),
        ("a.py", "# token=Xk9mQ2vL7pRt="),
        ("a.py", 'conn(password=f"Xk9mQ2vL7p", dsn="{host}")'),
        ("a.py", 'label = use_alt ? "token" : "Xk9mQ2vL7pRt"'),
        ("a.cs", 'var cs = "Server=db;Password=Xk9[mQ2vL7;";'),
        ("a.yml", "password: <Xk9>!mQ2vL"),
        ("a.js", 'password = "' + "9f3a" * 400 + '"'),
        ("a.md", "password: swordfish"),
        ("a.ts", 'password: "include"'),
        ("release.yml", "id-token: hunter2real"),
        ("release.yml", "token: write"),
        ("a.py", 'password = "wrong password!"'),
        ("a.py", 'api_key="unused"'),
    ):
        assert GENERIC_SECRET_RULE_ID in rule_ids(path, line), line


def test_names_joined_by_punctuation_are_not_high_entropy_strings():
    for line in (
        'ZipFile(buffer, "w", compression=ZIP_DEFLATED)',
        "Row(model_version=MODEL_VERSION, n=1)",
        "f(max_position_embeddings=MAX_LEN + 2)",
        "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles",
        "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
        "see docs/worklog/2026-11-21-modular-structure-checks-builders-proof",
        "plate-reader_cct-s-v2-india-run2_synthetic-mit-demo-only.onnx",
        "supabase/migrations/20261121093000_publish_conflict",
    ):
        assert rule_ids("a.py", line) == [], line


def test_embedded_images_and_terraform_lockfiles_are_not_high_entropy_strings():
    blob = "Zx9Kq2mVbN7pLwR4tYaSdFgHjKlPoIuY" * 4
    assert rule_ids("a.ipynb", f'"image/png": "iVBORw0KGgoAAAANSUhEUgAA{blob}"') == []
    assert rule_ids("a.css", f"url(data:image/jpeg;base64,/9j/4AAQSkZJRg{blob})") == []
    assert "high-entropy-string" in rule_ids("a.ipynb", f'"text/plain": "{blob}"')
    assert rule_ids(".terraform.lock.hcl", f'"h1:{blob}="') == []


def test_a_placeholder_password_in_a_url_is_not_a_leak():
    for line in (
        "postgresql://${POSTGRES_USER}:${POSTGRES_PASSWORD}@db:5432/x",
        "postgresql://app:$DB_PASSWORD@db/x",
        "postgresql://{user}:{settings.password}@db/x",
        "rtsp://<user>:<password>@<nvr-ip>:554/x",
        "postgresql://USER:PASSWORD@host/x",
        "rtsp://user:pass@192.168.1.64/x",
        "https://user:***@example.com/x",
    ):
        assert "basic-auth-url" not in rule_ids("a.md", line), line
    for line in (
        "postgres://user:supersecret@db:5432/app",
        "postgres://${DB_USER}:hunter2real@db/x",
        "postgres://app:$ecret99!@db/x",
        "mysql://root:$ecretPass9@db/app",
        "a://u:${P}@h/x b://u:hunter2real@h/x",
    ):
        assert "basic-auth-url" in rule_ids("a.md", line), line


def test_a_readable_prefix_does_not_hide_a_random_string():
    line = 'x = "service_account_production_Zkv89Vn_a85jBUH_WHFm0Oc"'
    assert "high-entropy-string" in rule_ids("a.py", line)


def test_random_strings_do_not_read_as_words():
    """Guards the entropy exemption: it must not launder random strings."""
    rng = random.Random(20261229)  # noqa: S311 - reproducible test data
    lower, upper, digits = string.ascii_lowercase, string.ascii_uppercase, string.digits
    for alphabet in (
        lower + upper + digits,
        lower + upper + digits + "+/",
        lower + upper + digits + "-_",
        lower + upper,
        lower + digits,
        upper + digits,
        upper + "234567",  # base32
    ):
        for length in (20, 32, 40, 64):
            for prefix in ("", "session_identifier=", "/auth/password-reset/"):
                missed = sum(
                    reads_as_words(prefix + "".join(rng.choices(alphabet, k=length)))
                    for _ in range(500)
                )
                assert missed <= 10, (alphabet, length, prefix, missed)


def test_a_long_minified_line_is_scanned_in_reasonable_time():
    """Judging every keyword against the rest of the line took 17s here, not 1s."""
    started = time.perf_counter()
    scan_text("bundle.js", "a.token=b.c,password:x[0]," * 4000)
    assert time.perf_counter() - started < 10
