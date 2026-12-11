"""Tests for the text redactor.

Fake secrets are assembled at runtime so this file itself never holds
anything that looks like a real token to a secret scanner.
"""

import pytest

from notion_secret_guard import contains_secrets, find_secrets, redact, redact_text

R = "[REDACTED]"
RAND = "a8F3kQ9zL2xW7pV4mN6bT1cY5rH0dJ"  # 30 chars, mixed, high entropy


def kinds(text, **kw):
    return [f.kind for f in find_secrets(text, **kw)]


def assert_hidden(text, secret, kind=None, **kw):
    clean, findings = redact(text, **kw)
    assert secret not in clean, f"secret still visible in: {clean!r}"
    assert R in clean
    if kind:
        assert kind in [f.kind for f in findings], [f.kind for f in findings]
    return clean


# --- vendor tokens -----------------------------------------------------------

@pytest.mark.parametrize("kind,secret", [
    ("anthropic_key", "sk-ant-" + "api03-" + RAND),
    ("openrouter_key", "sk-or-v1-" + "0f" * 32),
    ("openai_key", "sk-proj-" + RAND),
    ("openai_key", "sk-" + RAND),
    ("github_token", "ghp_" + "a1B2" * 9),
    ("github_token", "github_" + "pat_" + "11ABCDEFG0" + RAND),
    ("gitlab_token", "glpat-" + RAND[:20]),
    ("slack_token", "xoxb-" + "1234567890-" + "0987654321-" + RAND[:24]),
    ("notion_token", "secret_" + RAND + "abcdefghijklm"),
    ("notion_token", "ntn_" + "1" * 11 + RAND),
    ("aws_access_key", "AKIA" + "IOSFODNN7EXAMPLE"),
    ("google_api_key", "AIza" + "Sy" + "D-" + RAND + "a"),
    ("huggingface_token", "hf_" + RAND + "xyz"),
    ("stripe_key", "sk_" + "live_" + RAND),
    ("telegram_bot_token", "123456789:AA" + RAND + "abc"),
])
def test_vendor_tokens(kind, secret):
    text = f"config value {secret} end"
    clean = assert_hidden(text, secret, kind)
    assert clean == f"config value {R} end"


def test_jwt():
    jwt = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
    assert_hidden(f"token was {jwt}", jwt, "jwt")


def test_bearer_header_keeps_word_bearer():
    tok = "abcDEF123456ghiJKL789"
    clean = assert_hidden(f"Authorization: Bearer {tok}", tok)
    assert clean == f"Authorization: Bearer {R}"


def test_slack_and_discord_webhooks():
    slack = "https://hooks.slack.com/services/" + "T000/B000/" + RAND
    discord = "https://discord.com/api/webhooks/123456789/" + RAND
    assert_hidden(f"post to {slack}", slack, "slack_webhook")
    assert_hidden(f"post to {discord}", discord, "discord_webhook")


# --- private keys ------------------------------------------------------------

def test_private_key_block():
    block = ("-----BEGIN OPENSSH " + "PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXktdjEAAAAA\n" + RAND + "\n"
             "-----END OPENSSH " + "PRIVATE KEY-----")
    text = f"My key:\n{block}\nthanks"
    clean = assert_hidden(text, RAND, "private_key")
    assert clean == f"My key:\n{R}\nthanks"


def test_unterminated_private_key_hidden_to_end():
    text = "start\n-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEow" + RAND
    clean, _ = redact(text)
    assert clean == "start\n" + R


def test_public_key_is_not_hidden():
    text = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@laptop"
    assert redact(text).text == text


# --- passwords ---------------------------------------------------------------

@pytest.mark.parametrize("text,secret", [
    ("password=hunter2", "hunter2"),
    ("password: S3cr3t!pass", "S3cr3t!pass"),
    ("DB_PASSWORD=pa55word", "pa55word"),
    ('{"password": "my secret phrase"}', "my secret phrase"),
    ("pwd = 'qwerty123'", "qwerty123"),
    ("passwd => Zz9xx", "Zz9xx"),
    ("the password is Tr0ub4dor&3", "Tr0ub4dor&3"),
    ("รหัสผ่าน: abc12345", "abc12345"),
    ("รหัสผ่านคือ Abc12345", "Abc12345"),
    ("รหัสผ่านคือAbc12345", "Abc12345"),
    ("พาสเวิร์ด = myPass99", "myPass99"),
])
def test_passwords(text, secret):
    clean = assert_hidden(text, secret, "password")
    assert clean.count(R) == 1


def test_password_keeps_trailing_comma_and_next_field():
    clean = redact_text("user=admin, password=hunter2, port=22")
    assert clean == f"user=admin, password={R}, port=22"


def test_password_in_connection_string():
    for url, pw in [
        ("ssh://root:Hunter2pw@server.example.com", "Hunter2pw"),
        ("postgresql://app:p%40ss-w0rd@db.example.com:5432/app", "p%40ss-w0rd"),
        ("redis://default:r3dispass@cache.example.com:6379", "r3dispass"),
    ]:
        clean = assert_hidden(f"connect with {url}", pw, "url_password")
        assert "@" in clean  # user and host stay readable


def test_sshpass_and_mysql():
    assert_hidden("sshpass -p 'S3cret pw' ssh root@server.example.com", "S3cret pw", "ssh_password")
    assert_hidden("mysql -u root -pMyDbPass1 shop", "MyDbPass1", "cli_password")


@pytest.mark.parametrize("text", [
    "password: ********",
    "password = ${DB_PASSWORD}",
    "password: <your-password>",
    "password=os.environ['DB_PASSWORD']",
    "def login(user: str, password: str) -> bool:",
    "The password is required.",
    "Forgot your password? Reset it here.",
    "รหัสผ่านคือสิ่งที่ต้องเก็บเป็นความลับ",
    "password reset email sent",
])
def test_password_false_positives(text):
    assert redact(text).text == text, kinds(text)


# --- generic secrets ---------------------------------------------------------

def test_api_key_assignment_with_random_value():
    assert_hidden("WEATHER_API_KEY=" + "3f9a1c7e5b2d8f604a1e9c3b7d5f2a8e", "3f9a1c7e5b2d8f604a1e9c3b7d5f2a8e", "secret")


def test_keyword_near_random_string():
    secret = "Zx81kPq0Lm3Nv7Bt2Wc9Yr4Hd6"
    assert_hidden(f"here is my new key for the bot: {secret} keep it safe", secret)
    assert_hidden(f"คีย์ของบอท {secret}", secret)


@pytest.mark.parametrize("text", [
    "max_tokens=4096",
    "token count: 1532",
    "secret: nothing to see",
    "https://www.notion.so/My-Notes-1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d about the API key",
    "commit 3f9a1c7e5b2d8f604a1e9c3b7d5f2a8e1234abcd fixed the login bug",
])
def test_generic_false_positives(text):
    assert redact(text).text == text, kinds(text)


# --- IP addresses ------------------------------------------------------------

def test_public_ip_hidden_port_kept():
    clean = assert_hidden("ssh root@203.0.113.42 -p 2222 and http://198.51.100.7:8080/", "203.0.113.42", "ip_address")
    assert "198.51.100.7" not in clean
    assert clean == f"ssh root@{R} -p 2222 and http://{R}:8080/"


def test_ip_allowlist_and_private_option():
    text = "web 203.0.113.42, office 203.0.113.99, lan 192.168.1.10, local 127.0.0.1"
    clean = redact_text(text, allow_ips=["203.0.113.99/32"], redact_private_ips=False)
    assert clean == f"web {R}, office 203.0.113.99, lan 192.168.1.10, local 127.0.0.1"
    clean_all = redact_text(text)
    assert "192.168.1.10" not in clean_all and "127.0.0.1" in clean_all


def test_ips_can_be_turned_off():
    assert redact_text("server 203.0.113.42", redact_ips=False) == "server 203.0.113.42"


@pytest.mark.parametrize("text", [
    "Python 3.13.18 is installed",
    "upgrade to v1.2.3.4 today",
    "version 10.0.19045.1234",
    "score 999.1.1.1 and 1.2.3",
])
def test_not_ips(text):
    assert redact(text).text == text, kinds(text)


def test_bad_allowlist_entry():
    with pytest.raises(ValueError):
        redact("x", allow_ips=["not-an-ip"])


# --- normal sentences stay unchanged ----------------------------------------

@pytest.mark.parametrize("text", [
    "สวัสดีครับ วันนี้เรียนวิชา Database System รหัสวิชา 03659321 ห้อง 17201",
    "สรุปบทเรียน: Normalization แบ่งเป็น 1NF, 2NF, 3NF และ BCNF",
    "Remind me to buy coffee beans tomorrow at 9:30.",
    "The SET50 index closed at 912.45 points, up 1.2% (vol 45,231,000).",
    "Meeting with Archari on 18/12/2026 about the event management proposal.",
    "Use git push origin main, then open a pull request.",
    "email me at someone@example.com or call 081-234-5678",
    "หุ้น PTT ราคา 34.25 บาท ปันผล 2.00 บาท",
    "print('hello world')  # simple test",
    "The tokenizer splits text into tokens; each key in the dict maps to a list.",
    "",
])
def test_normal_text_unchanged(text):
    result = redact(text)
    assert result.text == text, kinds(text)
    assert result.findings == []
    assert not contains_secrets(text)


# --- API details -------------------------------------------------------------

def test_findings_never_hold_the_secret():
    secret = "sk-" + RAND
    text = f"key {secret}"
    clean, findings = redact(text)
    assert len(findings) == 1
    f = findings[0]
    assert (f.kind, f.start, f.end) == ("openai_key", 4, 4 + len(secret))
    assert secret not in repr(findings) and secret not in str(f)
    assert not hasattr(f, "value")


def test_placeholder_with_kind():
    clean = redact_text("ip 203.0.113.42", placeholder="[ซ่อนไว้:{kind}]")
    assert clean == "ip [ซ่อนไว้:ip_address]"


def test_several_secrets_in_one_text():
    text = ("OPENROUTER_API_KEY=" + "sk-or-v1-" + "ab" * 32 + "\n"
            "server: 203.0.113.42\n"
            "password: hunter22\n")
    clean, findings = redact(text)
    assert clean == f"OPENROUTER_API_KEY={R}\nserver: {R}\npassword: {R}\n"
    assert len(findings) == 3


def test_extra_patterns():
    clean = redact_text("staff id EMP-00412", extra_patterns=[("employee_id", r"EMP-\d{5}")])
    assert clean == f"staff id {R}"


def test_type_error_on_non_str():
    with pytest.raises(TypeError):
        redact(None)


@pytest.mark.parametrize("text,secret", [
    ("password: %rR5ke8", "%rR5ke8"),
    ('admin_password: "$N2GkKFBuCVW@Zs"', "$N2GkKFBuCVW@Zs"),
    ("pwd=<Abc123>x", "<Abc123>x"),
])
def test_passwords_starting_with_symbols(text, secret):
    assert secret not in redact(text).text


@pytest.mark.parametrize("text", [
    "password: $DB_PASSWORD",
    "password = %DB_PASS%",
    "password: {{ vault.db_password }}",
    "password: (optional)",
    "password=[REDACTED]",
])
def test_password_templates_left_alone(text):
    assert redact(text).text == text
