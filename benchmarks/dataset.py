"""Seeded benchmark data: fake secrets of every supported kind, and normal text.

Everything is generated from a fixed seed, so the numbers are repeatable and no
real-looking secret is stored in the repository. None of these values are real.
"""

from __future__ import annotations

import base64
import json
import random
import string
from typing import Callable, Dict, List, Tuple

SEED = 2026
PER_KIND = 20

ALNUM = string.ascii_letters + string.digits
HEX = "0123456789abcdef"
UPPER_DIGITS = string.ascii_uppercase + string.digits
URLSAFE = ALNUM + "-_"


def _s(rng: random.Random, chars: str, n: int) -> str:
    return "".join(rng.choice(chars) for _ in range(n))


def _mixed(rng: random.Random, chars: str, n: int) -> str:
    """Random string that has at least a digit and a letter, like real keys."""
    while True:
        v = _s(rng, chars, n)
        if any(c.isdigit() for c in v) and any(c.isalpha() for c in v):
            return v


def _luhn_complete(body: str) -> str:
    for d in "0123456789":
        cand = body + d
        total = 0
        for i, ch in enumerate(reversed(cand)):
            n = int(ch)
            if i % 2:
                n = n * 2 - 9 if n * 2 > 9 else n * 2
            total += n
        if total % 10 == 0:
            return cand
    raise AssertionError


def _b64url(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


def _public_ip(rng: random.Random) -> str:
    while True:
        a = rng.randint(1, 223)
        if a in (10, 100, 127, 169, 172, 192):
            continue
        return f"{a}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _thai_id(rng: random.Random) -> str:
    d = [rng.randint(1, 8)] + [rng.randint(0, 9) for _ in range(11)]
    total = sum(d[i] * (13 - i) for i in range(12))
    return "".join(map(str, d)) + str((11 - total % 11) % 10)


def _iban_gb(rng: random.Random) -> str:
    bban = _s(rng, string.ascii_uppercase, 4) + _s(rng, string.digits, 14)
    num = int("".join(str(int(c, 36)) for c in bban + "GB00"))
    check = 98 - num % 97
    raw = f"GB{check:02d}{bban}"
    return " ".join(raw[i:i + 4] for i in range(0, len(raw), 4))


# Sentences a bot might write, with the secret dropped in.
EN_WRAP = [
    "Here is the value you asked for: {s}",
    "Saved to config -> {s}",
    "Remember this for later {s} thanks",
    "```\n{s}\n```",
    "Note from today's session: {s}.",
]
TH_WRAP = [
    "อันนี้ที่ขอไว้นะ {s}",
    "จดไว้ก่อน {s} เดี๋ยวค่อยย้าย",
    "สรุปการตั้งค่าวันนี้: {s}",
    "ฝากบันทึกไว้หน่อย\n{s}",
    "บอทส่งมาว่า {s} ครับ",
]


def _wrap(rng: random.Random, s: str) -> str:
    return rng.choice(EN_WRAP + TH_WRAP).format(s=s)


Gen = Callable[[random.Random], Tuple[str, str]]  # returns (text, secret value)


def _token(fn: Callable[[random.Random], str]) -> Gen:
    def gen(rng: random.Random) -> Tuple[str, str]:
        tok = fn(rng)
        return _wrap(rng, tok), tok
    return gen


def _private_key(rng: random.Random) -> Tuple[str, str]:
    kind = rng.choice(["RSA ", "OPENSSH ", "EC ", ""])
    body = "\n".join(_s(rng, ALNUM + "+/", 64) for _ in range(rng.randint(3, 8)))
    block = f"-----BEGIN {kind}PRIVATE KEY-----\n{body}\n-----END {kind}PRIVATE KEY-----"
    return _wrap(rng, block), body.splitlines()[1]


def _jwt(rng: random.Random) -> Tuple[str, str]:
    tok = ".".join([_b64url({"alg": "HS256", "typ": "JWT"}),
                    _b64url({"sub": _s(rng, string.digits, 8), "iat": rng.randint(1_600_000_000, 1_800_000_000)}),
                    _s(rng, URLSAFE, 43)])
    return _wrap(rng, tok), tok


def _bearer(rng: random.Random) -> Tuple[str, str]:
    tok = _mixed(rng, ALNUM + "._-", rng.randint(24, 48))
    return f"curl -H 'Authorization: Bearer {tok}' https://api.example.com/v1/me", tok


def _url_password(rng: random.Random) -> Tuple[str, str]:
    pw = _mixed(rng, ALNUM + "!#$%^&*_-", rng.randint(8, 20))
    scheme = rng.choice(["ssh", "postgresql", "mysql", "redis", "mongodb", "ftp"])
    user = rng.choice(["root", "admin", "app", "mawin", "deploy"])
    return _wrap(rng, f"{scheme}://{user}:{pw}@db{rng.randint(1, 9)}.example.com:5432/main"), pw


def _sshpass(rng: random.Random) -> Tuple[str, str]:
    pw = _mixed(rng, ALNUM + "!@#", rng.randint(8, 16))
    return f"sshpass -p '{pw}' ssh root@server.example.com", pw


def _password_kv(rng: random.Random) -> Tuple[str, str]:
    pw = _mixed(rng, ALNUM + "!@#$%&*", rng.randint(6, 18))
    form = rng.choice([
        "password={p}", "password: {p}", "DB_PASSWORD={p}", '{{"password": "{p}"}}',
        "pwd = '{p}'", "รหัสผ่าน: {p}", "รหัสผ่าน = {p}", "พาสเวิร์ด: {p}",
        "admin_password: \"{p}\"", "wifi passcode={p}",
    ])
    return _wrap(rng, form.format(p=pw)), pw


def _password_phrase(rng: random.Random) -> Tuple[str, str]:
    pw = _mixed(rng, ALNUM, rng.randint(4, 10)) + rng.choice(string.digits) + rng.choice("!@#$")
    form = rng.choice([
        "the password is {p}", "my password is {p} don't share it",
        "รหัสผ่านคือ {p}", "รหัสผ่านคือ{p} นะ", "password was {p}",
    ])
    return form.format(p=pw), pw


def _api_key_assign(rng: random.Random) -> Tuple[str, str]:
    val = _mixed(rng, HEX, 32)
    name = rng.choice(["WEATHER_API_KEY", "api_key", "client_secret", "SECRET_TOKEN", "mapbox_access_key"])
    return _wrap(rng, f"{name}={val}"), val


def _keyword_near(rng: random.Random) -> Tuple[str, str]:
    val = _mixed(rng, ALNUM, rng.randint(24, 40))
    form = rng.choice([
        "new key for the trading bot {v}", "here's the token, keep it safe: {v}",
        "คีย์ใหม่ของบอท {v}", "โทเคนสำหรับเชื่อมต่อ {v}", "the secret for the webhook is {v}",
    ])
    return form.format(v=val), val


def _ip(rng: random.Random) -> Tuple[str, str]:
    ip = _public_ip(rng)
    form = rng.choice(["ssh root@{ip}", "server ใหม่อยู่ที่ {ip}", "VPS {ip} port 22", "http://{ip}:8080/admin",
                       "เข้าเซิร์ฟเวอร์ {ip} ด้วย user deploy"])
    return form.format(ip=ip), ip


def _card(rng: random.Random) -> Tuple[str, str]:
    prefix, length = rng.choice([("4", 16), ("51", 16), ("55", 16), ("2221", 16), ("34", 15), ("37", 15),
                                  ("6011", 16), ("3530", 16), ("62", 16)])
    num = _luhn_complete(prefix + _s(rng, string.digits, length - len(prefix) - 1))
    if length == 16:
        sep = rng.choice(["", " ", "-"])
        shown = sep.join(num[i:i + 4] for i in range(0, 16, 4))
    else:
        sep = rng.choice(["", " "])
        shown = sep.join([num[:4], num[4:10], num[10:]])
    form = rng.choice(["บัตรเครดิต {c} exp 09/29", "card {c}", "จ่ายด้วยบัตร {c} นะ", "{c}"])
    return form.format(c=shown), shown


def _bank_formatted(rng: random.Random) -> Tuple[str, str]:
    acc = f"{_s(rng, string.digits, 3)}-{rng.randint(0, 9)}-{_s(rng, string.digits, 5)}-{rng.randint(0, 9)}"
    form = rng.choice(["เลขบัญชี {a} กสิกรไทย", "โอนมาที่ {a} นะ", "{a} ไทยพาณิชย์", "transfer to {a}"])
    return form.format(a=acc), acc


def _bank_keyword(rng: random.Random) -> Tuple[str, str]:
    acc = _s(rng, string.digits, rng.choice([10, 10, 12]))
    form = rng.choice(["โอนเข้าบัญชี {a} ได้เลย", "account number: {a}", "บช. {a} กรุงเทพ",
                       "Bank: SCB acct {a}", "พร้อมเพย์ {a}"])
    return form.format(a=acc), acc


def _thai_id_gen(rng: random.Random) -> Tuple[str, str]:
    tid = _thai_id(rng)
    if rng.random() < 0.5:
        shown = f"{tid[0]}-{tid[1:5]}-{tid[5:10]}-{tid[10:12]}-{tid[12]}"
        form = rng.choice(["id {t}", "{t}", "ข้อมูลผู้สมัคร {t}"])
    else:
        shown = tid
        form = rng.choice(["เลขบัตรประชาชน {t}", "national id: {t}", "เลขประจำตัวประชาชน {t}"])
    return form.format(t=shown), shown


def _iban(rng: random.Random) -> Tuple[str, str]:
    ib = _iban_gb(rng)
    return f"IBAN {ib}", ib


SECRET_KINDS: Dict[str, Gen] = {
    "openai_key": _token(lambda r: "sk-proj-" + _mixed(r, URLSAFE, 48)),
    "anthropic_key": _token(lambda r: "sk-ant-api03-" + _mixed(r, URLSAFE, 93)),
    "openrouter_key": _token(lambda r: "sk-or-v1-" + _mixed(r, HEX, 64)),
    "github_token": _token(lambda r: r.choice(["ghp_", "gho_", "ghs_"]) + _mixed(r, ALNUM, 36)),
    "github_pat": _token(lambda r: "github_pat_" + _mixed(r, ALNUM + "_", 82)),
    "gitlab_token": _token(lambda r: "glpat-" + _mixed(r, URLSAFE, 20)),
    "slack_token": _token(lambda r: "xoxb-" + _s(r, string.digits, 12) + "-" + _s(r, string.digits, 13) + "-" + _mixed(r, ALNUM, 24)),
    "slack_webhook": _token(lambda r: "https://hooks.slack.com/services/T" + _s(r, UPPER_DIGITS, 10) + "/B" + _s(r, UPPER_DIGITS, 10) + "/" + _mixed(r, ALNUM, 24)),
    "discord_webhook": _token(lambda r: "https://discord.com/api/webhooks/" + _s(r, string.digits, 18) + "/" + _mixed(r, URLSAFE, 68)),
    "notion_token": _token(lambda r: r.choice(["secret_" + _mixed(r, ALNUM, 43), "ntn_" + _mixed(r, ALNUM, 46)])),
    "aws_access_key": _token(lambda r: "AKIA" + _mixed(r, UPPER_DIGITS, 16)),
    "google_api_key": _token(lambda r: "AIza" + _mixed(r, URLSAFE, 35)),
    "huggingface_token": _token(lambda r: "hf_" + _mixed(r, ALNUM, 34)),
    "stripe_key": _token(lambda r: r.choice(["sk_live_", "rk_live_", "sk_test_"]) + _mixed(r, ALNUM, 24)),
    "telegram_bot_token": _token(lambda r: _s(r, string.digits, 9) + ":AA" + _mixed(r, URLSAFE, 33)),
    "discord_bot_token": _token(lambda r: "M" + _mixed(r, ALNUM, 25) + "." + _mixed(r, URLSAFE, 6) + "." + _mixed(r, URLSAFE, 38)),
    "groq_key": _token(lambda r: "gsk_" + _mixed(r, ALNUM, 52)),
    "sendgrid_key": _token(lambda r: "SG." + _mixed(r, URLSAFE, 22) + "." + _mixed(r, URLSAFE, 43)),
    "npm_token": _token(lambda r: "npm_" + _mixed(r, ALNUM, 36)),
    "jwt": _jwt,
    "bearer_token": _bearer,
    "private_key": _private_key,
    "url_password": _url_password,
    "ssh_password": _sshpass,
    "password_assignment": _password_kv,
    "password_in_sentence": _password_phrase,
    "api_key_assignment": _api_key_assign,
    "random_key_near_keyword": _keyword_near,
    "ip_address": _ip,
    "card_number": _card,
    "bank_account_formatted": _bank_formatted,
    "bank_account_after_keyword": _bank_keyword,
    "thai_national_id": _thai_id_gen,
    "iban": _iban,
}


# Ordinary text a bot writes to Notion. None of it should be changed.
NORMAL_FIXED: List[str] = [
    "สวัสดีครับ วันนี้เรียนวิชา Database System รหัสวิชา 03659321 ห้อง 17201",
    "สรุปบทเรียน: Normalization แบ่งเป็น 1NF, 2NF, 3NF และ BCNF",
    "Agile คือแนวทางพัฒนาซอฟต์แวร์แบบวนรอบ Sprint ละ 2 สัปดาห์",
    "Remind me to buy coffee beans tomorrow at 9:30.",
    "The SET50 index closed at 912.45 points, up 1.2% (vol 45,231,000).",
    "หุ้น PTT ราคา 34.25 บาท ปันผล 2.00 บาท",
    "Meeting with the group on 18/12/2026 about the event management proposal.",
    "Use git push origin main, then open a pull request.",
    "email me at someone@example.com or call 081-234-5678",
    "print('hello world')  # simple test",
    "The tokenizer splits text into tokens; each key in the dict maps to a list.",
    "client = OpenAI(api_key=os.environ['OPENAI_API_KEY'])",
    "notion = Client(auth=os.getenv('NOTION_TOKEN'))",
    "password = ${DB_PASSWORD}",
    "def login(user: str, password: str) -> bool:",
    "The password is required.",
    "Forgot your password? Reset it here.",
    "รหัสผ่านคือสิ่งที่ต้องเก็บเป็นความลับ ห้ามบอกใคร",
    "max_tokens=4096, temperature=0.7",
    "Python 3.13.18 is installed; upgrade to v1.2.3.4 later",
    "UUID 550e8400-e29b-41d4-a716-446655440000 token bucket rate limiter",
    "git log: a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0 Merge branch 'feature/auth-token-refresh'",
    "https://www.notion.so/My-Notes-1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d about the API key setup",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@laptop",
    "local server at http://127.0.0.1:8000 and http://localhost:3000",
    "ราคา 1,234,567.89 บาท รวม VAT แล้ว",
    "tracking TH123456789012 ส่งแล้ว ถึงพรุ่งนี้",
    "ISBN 978-616-08-1234-5",
    "สมัครสมาชิกยิม ค่าบริการเดือนละ 1,290 บาท",
    "Predictive maintenance: RUL prediction on C-MAPSS FD001, RMSE 15.8",
    "ตลาดหุ้นไทย SET ปิดที่ 1,345.67 จุด ลดลง 0.85% มูลค่าซื้อขาย 45,678.90 ล้านบาท",
    "I asked the bot about the secret sauce recipe: 2 tbsp soy, 1 tsp sugar",
    "Secret Santa budget is 500 baht this year",
    "The API key rotation policy is every 90 days.",
    "บัญชีรายรับรายจ่ายเดือนนี้ สรุปยอด 12,450 บาท",
    "เปิดบัญชีใหม่ที่ธนาคารสาขาบางนาเรียบร้อย",
    "Card game night on Friday, bring 4 decks",
    "student id 6530200123 section 1",
    "Order #A-20261211-0042 shipped",
    "Kasetsart University Sriracha Campus, Chonburi 20230",
]

NORMAL_GENERATED = 260


def _normal(rng: random.Random) -> str:
    kind = rng.randrange(10)
    if kind == 0:
        return f"โทร 0{rng.choice('689')}{_s(rng, string.digits, 1)}-{_s(rng, string.digits, 3)}-{_s(rng, string.digits, 4)} ได้เลย"
    if kind == 1:
        return f"call me at +66 {rng.choice('689')}{_s(rng, string.digits, 1)} {_s(rng, string.digits, 3)} {_s(rng, string.digits, 4)}"
    if kind == 2:
        return f"นัดวันที่ {rng.randint(1, 28)}/{rng.randint(1, 12)}/{rng.randint(2024, 2027)} เวลา {rng.randint(8, 20)}:{rng.choice(['00', '15', '30', '45'])}"
    if kind == 3:
        return f"Price {rng.randint(1, 99_999):,}.{rng.randint(0, 99):02d} THB, qty {rng.randint(1, 50)}"
    if kind == 4:
        return f"created_at {rng.randint(1_600_000_000_000, 1_800_000_000_000)} updated"
    if kind == 5:
        return f"commit {_s(rng, HEX, 40)} fixed the bug"
    if kind == 6:
        return f"version {rng.randint(0, 20)}.{rng.randint(0, 30)}.{rng.randint(0, 99)} released"
    if kind == 7:
        return f"พัสดุเลขที่ TH{_s(rng, string.digits, 12)} อยู่ระหว่างขนส่ง"
    if kind == 8:
        return f"รหัสนิสิต {rng.randint(63, 68)}{_s(rng, string.digits, 8)} ส่งงานแล้ว"
    return f"Score {rng.randint(0, 100)}/100, rank {rng.randint(1, 300)} of {rng.randint(300, 500)}"


def build(seed: int = SEED, per_kind: int = PER_KIND):
    """Return (secret_samples, normal_samples). Secret samples are (kind, text, value)."""
    rng = random.Random(seed)
    secrets = []
    for kind, gen in SECRET_KINDS.items():
        for _ in range(per_kind):
            text, value = gen(rng)
            secrets.append((kind, text, value))
    normal = list(NORMAL_FIXED) + [_normal(rng) for _ in range(NORMAL_GENERATED)]
    return secrets, normal
