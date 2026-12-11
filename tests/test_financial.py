"""Card numbers (Luhn), Thai national IDs, bank accounts and IBANs."""

import pytest

from notion_secret_guard import find_secrets, luhn_valid, redact, thai_id_valid

R = "[REDACTED]"


def kinds(text):
    return [f.kind for f in find_secrets(text)]


# Standard public test card numbers (they pass Luhn but are not real cards).
@pytest.mark.parametrize("text", [
    "บัตร 4111 1111 1111 1111 หมดอายุ 12/28",
    "card 5555-5555-5555-4444",
    "amex 3782 822463 10005",
    "visa 4012888888881881",
    "jcb 3530111333300000",
    "discover 6011 1111 1111 1117",
    "mc 2223 0031 2200 3222",
])
def test_cards(text):
    assert kinds(text) == ["card_number"]
    assert R in redact(text).text


@pytest.mark.parametrize("text", [
    "order no 4111 1111 1111 1112",          # fails Luhn
    "ref 1234 5678 9012 3456",               # no card network starts with 1
    "timestamp 1765432109876",
    "Discord user id 123456789012345678",
    "GDP 15000000000000 dollars",
    "ISBN 978-616-08-1234-5",
])
def test_not_cards(text):
    assert redact(text).text == text, kinds(text)


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def _thai_id(prefix="110170020734"):
    total = sum(int(prefix[i]) * (13 - i) for i in range(12))
    return prefix + str((11 - total % 11) % 10)


def test_thai_id_checksum():
    assert thai_id_valid(_thai_id())
    bad = _thai_id()[:-1] + str((int(_thai_id()[-1]) + 1) % 10)
    assert not thai_id_valid(bad)


def test_thai_id_formatted_or_after_keyword():
    tid = _thai_id()
    dashed = f"{tid[0]}-{tid[1:5]}-{tid[5:10]}-{tid[10:12]}-{tid[12]}"
    assert kinds(f"เลขบัตรประชาชน {tid}") == ["thai_national_id"]
    assert kinds(f"id {dashed}") == ["thai_national_id"]
    assert kinds(f"created_at {tid}") == []  # bare 13 digits with no ID word


@pytest.mark.parametrize("text", [
    "เลขบัญชี 123-4-56789-0 กสิกรไทย",
    "โอนมาที่ 987-6-54321-0 นะ",
    "โอนเข้าบัญชี 1234567890 ได้เลย",
    "account number: 0012 3456 7890",
    "Bank: SCB acct 4021234567",
    "พร้อมเพย์ 0812345678",
])
def test_bank_accounts(text):
    assert "bank_account" in kinds(text)


@pytest.mark.parametrize("text", [
    "call 081-234-5678 or 02-123-4567",
    "เบอร์ 0812345678 ติดต่อได้ทั้งวัน",
    "วันที่ 11/12/2026 เวลา 14:30",
    "tracking TH123456789012 ส่งแล้ว",
    "student id 6530200123 sec 1",
    "ราคา 1,234,567.89 บาท",
])
def test_not_bank_accounts(text):
    assert redact(text).text == text, kinds(text)


def test_iban():
    assert kinds("IBAN GB82 WEST 1234 5698 7654 32") == ["iban"]
    assert kinds("code GB82 WEST 1234 5698 7654 33") == []  # bad checksum


def test_financial_can_be_turned_off():
    text = "card 4111 1111 1111 1111"
    assert redact(text, redact_financial=False).text == text
