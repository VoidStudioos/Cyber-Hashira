<div dir="rtl">

[English README](README.md)

# Cyber Hashira

Cyber Hashira یک ایستگاه کاری ماژولار و آفلاین‌محور برای امنیت سایبری و تست نفوذ است که برای ارزیابی‌های امنیتی مجاز، ممیزی، فارنزیک دیجیتال و مهندسی دفاعی طراحی شده است.

## مشکلی که حل می‌کند

جعبه‌ابزارهای امنیتی سنتی معمولاً وابستگی‌های شکننده و یکپارچه را در یک محیط صلب و واحد جمع می‌کنند. Cyber Hashira تعداد ۲۶۰ ماژول امنیتی را پشت یک مرز استاندارد Stdio JSON-RPC IPC جدا می‌کند، مجوز هدف را از طریق ScopeGuard اعمال می‌نماید و همان موتور را بدون هیچ‌گونه تله‌متری در رابط‌های وب، ترمینال TUI و دسکتاپ ارائه می‌دهد.

## قابلیت‌های پیاده‌سازی‌شده

- **سه رابط کاربری**:
  - **داشبورد وب**: Flask + Tailwind CSS + Vanilla JS (`python hashira.py web`)
  - **ترمینال TUI**: کنسول ANSI بدون وابستگی (`python hashira.py tui`)
  - **اپلیکیشن دسکتاپ**: Tauri 2 (Rust) + React 18 + Vite (`python hashira.py desktop` یا `Launch-Desktop-App.bat`)
- **۲۶۰ ماژول تاییدشده**: شاخه‌های امنیتی ماژولار (`modules/`، `registry/`) که از طریق Stdio JSON-RPC IPC ارتباط برقرار می‌کنند و با `tests/test_all_modules_matrix.py` راستی‌آزمایی شده‌اند.
- **ScopeGuard و ثبت لاگ ممیزی**: اعمال محدوده مجاز هدف و لاگ‌های ممیزی قابل راستی‌آزمایی (`python hashira.py audit verify`).
- **موتور گزارش‌دهی**: حذف اطلاعات محرمانه (Secret Redaction)، حذف موارد تکراری و خروجی در قالب‌های OASIS SARIF v2.1.0 و گزارش‌های HTML/PDF (`scripts/reporting_engine.py`).
- **آفلاین‌محور و آماده Docker**: اجرای کاملاً آفلاین با `Dockerfile` و `docker-compose.yml`، به همراه اسکریپت‌های نصب و حذف ویندوز (`Install-Cyber-Hashira.bat` و `Uninstall-Cyber-Hashira.bat`).

## نصب و اجرا

### نسخه‌های آماده (پیشنهادی برای کاربران غیرتوسعه‌دهنده)

آخرین نسخه بسته‌بندی‌شده و فایل‌های چک‌سام را از صفحه [GitHub Releases](https://github.com/VoidStudioos/Cyber-Hashira/releases) دانلود کنید.

### Docker

</div>

```bash
docker-compose up -d
```

<div dir="rtl">

سپس آدرس `http://localhost:8080` را در مرورگر خود باز کنید.

### از سورس

</div>

```bash
git clone https://github.com/VoidStudioos/Cyber-Hashira.git
cd Cyber-Hashira
```

<div dir="rtl">

در ویندوز می‌توانید از `Install-Cyber-Hashira.bat` یا `Launch-Desktop-App.bat` نیز استفاده کنید.

## نحوه استفاده

از لانچر یکپارچه `hashira.py` استفاده کنید:

</div>

```bash
# Web dashboard (default: http://localhost:8080, credentials: admin / hashira-admin)
python hashira.py web
python hashira.py web --host 0.0.0.0 --port 8080

# Terminal TUI
python hashira.py tui

# Native desktop app
python hashira.py desktop

# CLI scan on an authorized target
python hashira.py scan --target example.com --modules web-security,network-security

# Verify audit logs
python hashira.py audit verify
```

<div dir="rtl">

برای جزئیات بیشتر به فایل‌های [ARCHITECTURE.md](ARCHITECTURE.md)، [REQUIREMENTS.md](REQUIREMENTS.md)، [COMPATIBILITY.md](COMPATIBILITY.md) و [SECURITY.md](SECURITY.md) مراجعه کنید.

## مشارکت

برای راهنمای مشارکت، استانداردهای کدنویسی و مراحل اعتبارسنجی ماژول‌ها، فایل [CONTRIBUTING.md](CONTRIBUTING.md) را ببینید.

## مجوز

منتشرشده تحت مجوز Apache 2.0. فایل‌های [LICENSE](LICENSE) و [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) را مطالعه کنید. تنها علیه سیستم‌هایی استفاده کنید که مجوز صریح برای تست آن‌ها دارید.

</div>
