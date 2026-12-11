# notion-secret-guard

ตัวกรองที่ซ่อนรหัสผ่าน, API key, token, private key และ IP ก่อนบอทบันทึกข้อความลง Notion
เขียนด้วย Python ล้วน (ไม่ต้องลงไลบรารีเพิ่ม) ใช้กับ `notion-client` หรือโค้ดอื่นก็ได้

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

notion = guard_notion(Client(auth=os.environ["NOTION_TOKEN"]))
```

หลังจากนี้ `notion.pages.create(...)`, `notion.pages.update(...)`, `notion.blocks.children.append(...)`,
`notion.comments.create(...)` และ `notion.request(...)` จะถูกกรองก่อนส่งทุกครั้ง ส่วนการอ่านทำงานเหมือนเดิม
ใช้กับ `AsyncClient` ได้เหมือนกัน

**3. ถ้าบอทไม่ได้ใช้ notion-client** ให้กรองข้อความเองก่อนบันทึก

```python
from notion_secret_guard import redact, redact_text

clean = redact_text(answer)              # ได้ข้อความที่ซ่อนแล้ว
clean, findings = redact(answer)         # ได้รายการที่เจอด้วย (ชนิดและตำแหน่ง ไม่มีค่าจริง)
```

## ตัวเลือกที่ใช้บ่อย

```python
guard_notion(client,
    mode="block",                       # ไม่ส่งเลยถ้าเจอข้อมูลลับ (raise SecretFoundError) แทนการซ่อน
    placeholder="[ซ่อนไว้:{kind}]",     # เปลี่ยนข้อความที่ใช้แทน
    allow_ips=["203.0.113.0/24"],       # IP ที่ไม่ต้องซ่อน
    redact_private_ips=False,           # ไม่ซ่อน 192.168.x.x / 10.x.x.x
    on_findings=lambda f: print(f),     # ทำอะไรเมื่อเจอ (ค่าเริ่มต้น: log เป็น warning)
)
```

ตรวจไฟล์ที่ export ออกจาก Notion (แสดงแค่ชนิดและบรรทัด ไม่แสดงค่าจริง):

```bash
python -m notion_secret_guard export/*.md
```

## สิ่งที่ตรวจจับได้

- API key / token: OpenAI, OpenRouter, Anthropic, GitHub, GitLab, Slack (token + webhook), Discord (bot token + webhook),
  Telegram bot token, Notion, AWS, Google, Hugging Face, Stripe, JWT, `Bearer …`, `Basic …`
- Private key ทั้งก้อน (`-----BEGIN … PRIVATE KEY-----`)
- รหัสผ่านในรูป `password=…`, `"password": "…"`, `รหัสผ่าน: …`, `รหัสผ่านคือ …`, `DB_PASSWORD=…`
- รหัสผ่านใน connection string (`ssh://user:pass@host`, `postgres://…`), `sshpass -p`, `mysql -p…`
- `API_KEY=…`, `secret: …` และสตริงสุ่มยาวๆ ที่อยู่ใกล้คำว่า key / token / secret / คีย์
- IPv4 (ยกเว้น 127.0.0.1 และเลขเวอร์ชันเช่น v1.2.3.4)

ข้อจำกัด: ยังไม่ตรวจ IPv6 และรหัสผ่านที่เขียนลอยๆ ไม่มีคำว่า password นำหน้า
เพิ่มรูปแบบของตัวเองได้ด้วย `redact(text, extra_patterns=[("employee_id", r"EMP-\d{5}")])`

## ข้อมูลลับจริงควรเก็บที่ไหน

ตัวกรองนี้เป็นด่านสุดท้าย ไม่ใช่ที่เก็บความลับ
ให้เก็บรหัสผ่านและ key ไว้ใน password manager (เช่น 1Password, Bitwarden, Keychain)
และให้บอทอ่านจาก environment variable หรือไฟล์ `.env` ที่ไม่ได้ commit ขึ้น git
ถ้าเคยมี key หลุดไปอยู่ใน Notion แล้ว ให้เปลี่ยน key นั้นใหม่ที่ผู้ให้บริการ การลบออกจาก Notion อย่างเดียวไม่พอ

## รันเทสต์

```bash
pip install pytest
pytest
```
