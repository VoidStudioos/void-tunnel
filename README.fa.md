<div dir="rtl">

# Void Tunnel

[English README](README.md)

**Void Tunnel** یک کنترل‌پلین (Go) و دیتاپلین (Rust خالص) کاملاً متن‌باز (MIT) برای راه‌اندازی، مدیریت و پایدارسازی تونل‌های **ایران ⇄ خارج** در شرایط محدودیت و اختلال شبکه است.

## چه مشکلی را حل می‌کند؟

مدیریت هم‌زمان چند موتور تونل (`Backhaul`، `Rathole`، `NodePass`، `WatTunnel` و `Paqet`)، ست‌کردن جفت سرور ایران و خارج، تشخیص قطعی نت ملی و جابه‌جایی خودکار مسیرها کار زمان‌بر و پرخطایی است. Void Tunnel همه‌ی این‌ها را در یک باینری مستقل و یک پنل وب یکپارچه جمع کرده است.

## امکانات پیاده‌سازی‌شده

- **مدیریت یکپارچه‌ی درایورها:** ساخت و مدیریت کانفیگ‌های `Backhaul`، `Rathole`، `NodePass`، `WatTunnel` و `Paqet`.
- **جفت‌سازی یک‌خطی (`bm1_`):** تولید و اعمال باندل امضاشده با HMAC-SHA256 برای اتصال سریع هاب و اسپوک.
- **وب‌پنل و Route Matrix Workbench:** لاگین با نشست HMAC، ویرایش تونل، لاگ زنده با نمودار RX/TX، بکاپ/ریستور و دستور جفت‌سازی یک‌کلیکی.
- **تست سلامت و Failover خودکار:** بررسی دوره‌ای پینگ TCP و جلوگیری از نوسان (flapping).
- **تشخیص نت ملی / Blackout:** تشخیص ۴ لایه‌ای قطعی، اسکنر DNS بازگشتی داخلی، تشخیص Hijack و پروفایل‌های یک‌کلیکی بقا در قطعی.
- **سازنده‌ی XHTTP Split:** ساخت کانفیگ نامتقارن (آپلود از رله / دانلود مستقیم) در پنل وب.
- **ابزارهای شبکه‌ی داخلی:** اسکنر آی‌پی تمیز Cloudflare (IPv4/IPv6/همسایه)، SNI Finder، امتیازدهی REALITY (`A–F`) و پروفایل‌های Data Spoofing.
- **اوت‌باندهای مالتی‌ریجن:** قالب‌های آماده برای `PsiRoute`، `regionhop`، `vps-psiphon` و `Direct`.
- **دیتاپلین Rust خالص (`rust/`):** بدون وابستگی اجرایی خارجی برای کدک‌ها و ماژول‌های اسکن.

## نصب

### روش ۱: دانلود فایل اجرایی آماده (پیشنهادی)

آخرین نسخه را از بخش [Releases](https://github.com/VoidStudioos/void-tunnel/releases) متناسب با سیستم‌عامل خود دانلود کنید:

</div>

```bash
chmod +x void-tunnel-linux-amd64
./void-tunnel-linux-amd64 version
```

<div dir="rtl">

### روش ۲: بیلد از سورس

نیازمند **Go 1.24+** (و **Rust stable** در صورت بیلد دیتاپلین `rust/`):

</div>

```bash
git clone https://github.com/VoidStudioos/void-tunnel.git
cd void-tunnel

go build -o void-tunnel ./cmd/bridgemesh

# (اختیاری) بیلد دیتاپلین Rust
cd rust && cargo build --release
```

<div dir="rtl">

## نحوه استفاده

### اجرای وب‌پنل و Watchdog

</div>

```bash
./void-tunnel serve -listen :7788 -config data/config.json
```

<div dir="rtl">

سوییچ‌های اختیاری `serve`:
- `-secret <string>` — کلید HMAC برای امضا و بررسی باندل‌های جفت‌سازی
- `-auth-token <string>` — توکن Bearer برای محافظت از مسیرهای `/api/*`
- `-probe-interval 30s` — بازه‌ی زمانی تست سلامت پس‌زمینه

### دستورات CLI

</div>

```bash
# نمایش لیست درایورهای پشتیبانی‌شده
./void-tunnel drivers

# ساخت باندل جفت‌سازی امضاشده برای سرور هاب
./void-tunnel pair -hub 1.2.3.4 -driver backhaul -transport tcpmux -port 3080

# اعمال باندل جفت‌سازی روی سرور مقصد
./void-tunnel apply-bundle -bundle bm1_...

# نمایش نسخه
./void-tunnel version
```

<div dir="rtl">

## مشارکت در توسعه

گزارش باگ، پیشنهاد بهبود و Pull Request همیشه پذیرفته می‌شود:

1. ریپو را Fork کنید و روی یک شاخه‌ی جدید کار کنید (`git checkout -b feat/your-change`).
2. پیش از ارسال، تست‌ها را اجرا کنید:

</div>

```bash
go vet ./...
go test -count=1 ./...
cd rust && cargo test
```

<div dir="rtl">

3. یک Pull Request همراه با توضیح دقیق تغییرات باز کنید.

## تاریخچه تغییرات و مجوز

- تاریخچه نسخه‌ها در [CHANGELOG.md](CHANGELOG.md) ثبت شده است.
- منتشرشده تحت مجوز [MIT](LICENSE).

</div>
