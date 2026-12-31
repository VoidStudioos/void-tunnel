<div dir="rtl">

# Void SNI Finder

ابزار مستقل و سبک به زبان **Pure Rust** (بدون وابستگی خارجی / مجوز MIT) برای اسکن آی‌پی تمیز Cloudflare، پیدا کردن و امتیازدهی به دامنه‌های SNI برای REALITY، و تست تکنیک‌های Anti-DPI و Data Spoofing.

## این پروژه چه مشکلی را حل می‌کند؟

پیدا کردن آی‌پی تمیز Cloudflare (IPv4/IPv6) و دامنه‌ی مناسب برای REALITY در شرایط محدودیت شبکه، بدون نیاز به دسترسی `root` یا درایورهای سیستمی مثل WinDivert، معمولاً نیازمند چند ابزار جداگانه است. **Void SNI Finder** همه را در یک فایل اجرایی مستقل همراه با رابط وب محلی ارائه می‌دهد.

## امکانات پیاده‌سازی‌شده

- **اسکن موازی آی‌پی تمیز Cloudflare:** پشتیبانی از IPv4، IPv6، اسکن همسایه‌های `/24` و ورودی فایل/CIDR.
- **Anti-DPI TLS ClientHello Fragmentation:** تکه‌تکه‌کردن ClientHello بدون نیاز به دسترسی `root` یا WinDivert.
- **SNI Finder و امتیازدهی REALITY (`A–F` / `USE / MAYBE / AVOID`):** بررسی دامنه‌ها و ارائه‌ی خروجی آماده‌ی `realitySettings`.
- **تست Data Spoofing / Protocol Mimicry:** پروفایل‌های `http-post`، `dns-tcp`، `tls-appdata`، `entropy-pad` و `sni-decoy-hello`.
- **وب‌پنل داخلی:** رابط گرافیکی محلی روی `127.0.0.1:7800` بدون نیاز به وب‌سرور خارجی.

## نصب و اجرا

### روش ۱: دانلود فایل اجرایی آماده (پیشنهادی)

برای کاربرانی که نمی‌خواهند پروژه را کامپایل کنند، آخرین نسخه‌ی اجرایی (ویندوز و لینوکس) در بخش [Releases](https://github.com/VoidStudioos/void-sni-finder/releases) قرار دارد.

### روش ۲: بیلد از سورس

نیازمند **Rust (stable)**:

</div>

```bash
git clone https://github.com/VoidStudioos/void-sni-finder.git
cd void-sni-finder
cargo test
cargo build --release
```

<div dir="rtl">

## نحوه استفاده

</div>

```powershell
# اجرای پنل وب محلی (روی 127.0.0.1:7800)
./void-sni-finder serve --listen 127.0.0.1:7800

# اسکن IPv4 با Anti-DPI Fragment
./void-sni-finder scan-v4 --count 30 --threads 16 --fragment

# اسکن IPv6 با حالت ملایم
./void-sni-finder scan-v6 --count 30 --threads 16 --fragment --gentle

# امتیازدهی A-F به SNIها
./void-sni-finder score-snis --target 1.1.1.1:443 --probes 2 --threads 8 --fragment

# تست اسپوفینگ دیتا
./void-sni-finder spoof-test --profile sni-decoy-hello --sni speed.cloudflare.com --pad 16

# خروجی JSON و ذخیره در فایل
./void-sni-finder scan-v4 --count 20 --json --out results.json
```

<div dir="rtl">

## مشارکت در توسعه

گزارش باگ، پیشنهاد و Pull Request پذیرفته می‌شود:

1. ریپو را Fork کنید و یک شاخه‌ی جدید بسازید (`git checkout -b feat/your-change`).
2. پیش از ارسال، تست‌ها را اجرا کنید (`cargo test`).
3. Pull Request خود را با توضیح دقیق تغییرات باز کنید.

## تاریخچه تغییرات و مجوز

- تاریخچه نسخه‌ها در [CHANGELOG.md](CHANGELOG.md) ثبت شده است.
- منتشرشده تحت مجوز MIT.

</div>
