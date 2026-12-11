# notion-secret-guard

ตัวกรองที่ซ่อนรหัสผ่าน, API key, token, private key, IP, เลขบัตรเครดิต และเลขบัญชีธนาคาร
ก่อนบอทบันทึกข้อความลง Notion พร้อม audit log ว่าบอทไหนเขียนอะไรเมื่อไหร่
เขียนด้วย Python ล้วน (ไม่ต้องลงไลบรารีเพิ่ม) ใช้กับ `notion-client` หรือโค้ดอื่นก็ได้

**Benchmark:** detected 100% of 680 seeded fake secrets across 34 types (API keys, tokens, passwords,
private keys, card numbers, bank accounts, Thai ID numbers, IPs) with 0 false positives on 300 normal
Thai/English texts. ([วิธีวัด](#benchmark))

```
ก่อน: เซิร์ฟเวอร์ 203.0.113.42 รหัสผ่าน: hunter22 key sk-or-v1-…
หลัง: เซิร์ฟเวอร์ [REDACTED] รหัสผ่าน: [REDACTED] key [REDACTED]
```

## ใช้กับบอทใน 3 ขั้น

**1. ติดตั้ง** (ในเครื่องที่รันบอท)

```bash
pip install git+https://github.com/Supawit732/notion-secret-guard.git
```

ถ้า repo เป็น private ให้ใช้ `git+ssh://git@github.com/Supawit732/notion-secret-guard.git` หรือคัดลอกโฟลเดอร์ `notion_secret_guard/` ไปไว้ในโปรเจกต์บอทเลยก็ได้

**2. ห่อ Notion client ตอนสร้าง** (แก้บรรทัดเดียวในโค้ดบอท)

```python
import os
from notion_client import Client
from notion_secret_guard import guard_notion

notion = guard_notion(
    Client(auth=os.environ["NOTION_TOKEN"]),
    bot_name="tutor-bot",              # ชื่อบอท ใช้ใน audit log
    audit_log="logs/notion-audit.jsonl",
)
```

หลังจากนี้ `notion.pages.create(...)`, `notion.pages.update(...)`, `notion.blocks.children.append(...)`,
`notion.comments.create(...)` และ `notion.request(...)` จะถูกกรองก่อนส่งทุกครั้ง ส่วนการอ่านทำงานเหมือนเดิม
ใช้กับ `AsyncClient` ได้เหมือนกัน

**3. ถ้าบอทไม่ได้ใช้ notion-client** ให้กรองข้อความเองก่อนบันทึก

```python
from notion_secret_guard import guard_text, redact

clean = guard_text(answer, bot_name="invest-bot", audit_log="logs/notion-audit.jsonl")
clean, findings = redact(answer)         # ไม่เขียน log ได้รายการที่เจอ (ชนิดและตำแหน่ง ไม่มีค่าจริง)
```

## Audit log

ทุกครั้งที่บอทเขียนผ่านตัวกรอง จะเพิ่มหนึ่งบรรทัดในไฟล์ JSONL บันทึกเวลา บอท คำสั่ง หน้าที่เขียน
ผลการกรอง (`clean` / `redacted` / `blocked`) ส่งสำเร็จไหม และชนิดของข้อมูลที่เจอ **ไม่บันทึกค่าจริง**

```json
{"ts": "2026-12-11T07:40:00+00:00", "bot": "tutor-bot", "method": "pages.create", "target": "database:1a2b…",
 "action": "redacted", "sent": true, "findings": [{"kind": "openai_key", "path": "children[0].paragraph.rich_text[0].text.content"}]}
```

สรุปยอดรายบอทหรือรายชนิดได้ด้วย `summarize(read_log("logs/notion-audit.jsonl"))`

## ตัวเลือกที่ใช้บ่อย

```python
guard_notion(client,
    mode="block",                       # ไม่ส่งเลยถ้าเจอข้อมูลลับ (raise SecretFoundError) แทนการซ่อน
    placeholder="[ซ่อนไว้:{kind}]",     # เปลี่ยนข้อความที่ใช้แทน
    allow_ips=["203.0.113.0/24"],       # IP ที่ไม่ต้องซ่อน
    redact_private_ips=False,           # ไม่ซ่อน 192.168.x.x / 10.x.x.x
    redact_financial=False,             # ไม่ตรวจเลขบัตร / บัญชี / บัตรประชาชน
    on_findings=lambda f: print(f),     # ทำอะไรเมื่อเจอ (ค่าเริ่มต้น: log เป็น warning)
)
```

ตรวจไฟล์ที่ export ออกจาก Notion (แสดงแค่ชนิดและบรรทัด ไม่แสดงค่าจริง):

```bash
python -m notion_secret_guard export/*.md
```

## สิ่งที่ตรวจจับได้

- API key / token: OpenAI, OpenRouter, Anthropic, GitHub, GitLab, Slack (token + webhook), Discord (bot token + webhook),
  Telegram bot token, Notion, AWS, Google (API key + OAuth), Hugging Face, Stripe, Groq, xAI, SendGrid, npm, Shopify,
  Twilio, JWT, `Bearer …`, `Basic …`
- Private key ทั้งก้อน (`-----BEGIN … PRIVATE KEY-----`)
- รหัสผ่านในรูป `password=…`, `"password": "…"`, `รหัสผ่าน: …`, `รหัสผ่านคือ …`, `DB_PASSWORD=…`
- รหัสผ่านใน connection string (`ssh://user:pass@host`, `postgres://…`), `sshpass -p`, `mysql -p…`
- `API_KEY=…`, `secret: …` และสตริงสุ่มยาวๆ ที่อยู่ใกล้คำว่า key / token / secret / คีย์
- IPv4 (ยกเว้น 127.0.0.1 และเลขเวอร์ชันเช่น v1.2.3.4)
- เลขบัตรเครดิต/เดบิต: ตรวจ prefix ของ Visa, Mastercard, Amex, JCB, Discover, UnionPay, Diners และตรวจ Luhn
- เลขบัญชีธนาคาร: รูปแบบไทย `xxx-x-xxxxx-x` และเลข 10-12 หลักที่อยู่หลังคำว่า บัญชี / บช. / ธนาคาร / โอนเข้า / พร้อมเพย์ / account
- เลขบัตรประชาชนไทย 13 หลัก (ตรวจ checksum) และ IBAN (ตรวจ mod 97)

เบอร์โทร วันที่ ราคา เลขพัสดุ รหัสนิสิต และ timestamp จะไม่ถูกซ่อน

ข้อจำกัด: ยังไม่ตรวจ IPv6 และรหัสผ่านที่เขียนลอยๆ ไม่มีคำว่า password นำหน้า
เพิ่มรูปแบบของตัวเองได้ด้วย `redact(text, extra_patterns=[("employee_id", r"EMP-\d{5}")])`

## ข้อมูลลับจริงควรเก็บที่ไหน

ตัวกรองนี้เป็นด่านสุดท้าย ไม่ใช่ที่เก็บความลับ
ให้เก็บรหัสผ่านและ key ไว้ใน password manager (เช่น 1Password, Bitwarden, Keychain)
และให้บอทอ่านจาก environment variable หรือไฟล์ `.env` ที่ไม่ได้ commit ขึ้น git
ถ้าเคยมี key หลุดไปอยู่ใน Notion แล้ว ให้เปลี่ยน key นั้นใหม่ที่ผู้ให้บริการ การลบออกจาก Notion อย่างเดียวไม่พอ

## Benchmark

```bash
python benchmarks/run.py
```

สร้างข้อมูลปลอมจาก seed คงที่ (2026): secret ปลอม 34 ชนิด ชนิดละ 20 ตัว ฝังในประโยคไทยและอังกฤษ
และข้อความปกติ 300 ข้อความ (บันทึกเรียน ราคาหุ้น เบอร์โทร วันที่ commit hash timestamp เลขพัสดุ ฯลฯ)
นับว่าจับได้เมื่อค่าจริงไม่เหลือในข้อความหลังกรอง และนับว่ากรองผิดเมื่อข้อความปกติถูกแก้แม้แต่ตัวเดียว

| | ผล |
|---|---|
| Secret ปลอมที่จับได้ | 680/680 (100%) จาก 34 ชนิด |
| ข้อความปกติที่ถูกแก้ผิด | 0/300 (0%) |
| seed อื่น (1, 7, 99, 12345) | จับได้ 100% ทุก seed, กรองผิด 0 |

ข้อมูลชุดนี้สร้างตามรูปแบบที่ตัวกรองรู้จัก จึงวัดว่ากฎแต่ละข้อทำงานครบและไม่กินข้อความปกติ
ไม่ได้รับประกันว่าจะจับ secret รูปแบบที่ไม่มีในรายการ เทสต์ `tests/test_benchmark.py` จะล้มถ้าตัวเลขต่ำกว่านี้
ชุดนี้เคยจับบั๊กได้จริง: รหัสผ่านที่ขึ้นต้นด้วย `$` หรือ `%` เคยถูกมองว่าเป็นตัวแปร env แล้วไม่ถูกซ่อน

## รันเทสต์

```bash
pip install pytest
pytest
```

## ที่มา

รูปแบบ prefix ของ token บางตัว (Groq, SendGrid, npm, Shopify, Twilio, Google OAuth) อ้างอิงจากเอกสารของผู้ให้บริการ
และรายการกฎของ [gitleaks](https://github.com/gitleaks/gitleaks) (MIT License) โดยเขียน regex ใหม่ในรูปแบบของโปรเจกต์นี้
