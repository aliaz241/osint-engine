# موتور اوسینت عمومی v3 — معماری ARTEX، دامنه اوسینت عمومی
اجرا: `./ensure.sh` (خودترمیم) بعد http://localhost:8765 — سلامت: `/health`
معماری: هدف‌ها و اثبات، برنامه‌ریز تنها سازنده‌ی تسک، کارگرها با مهارت، دو گراف (دارایی عمومی + اکتشاف) با لنگر، دفتر پوشش، گارد دامنه، دفتر شواهد با هش، راستی‌آزما، گزارش یک‌صفحه‌ای.
ابزارها: Maigret (اصلی) + Sherlock (تأیید متقاطع)، Holehe، RapidOCR، Pillow/EXIF، Nominatim، محاسبه خورشیدی NOAA، لینک جست‌وجوی معکوس.
مهارت‌ها: `skills/*/SKILL.md`
فقط اطلاعات عمومی. محل خصوصی اشخاص، آدرس/تلفن خصوصی و تعقیب شخص در دامنه نیست؛ گارد این‌ها را مسدود و ثبت می‌کند.
GeoCLIP واقعی نصب نیست (مدل سنگین/حافظه محدود)؛ جایگزین سبک OCR+صحنه+نقشه+جست‌وجوی معکوس فعال و صادقانه برچسب‌خورده است.

## اجرا
```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
./ensure.sh   # سپس http://localhost:8765
```

## اجرا روی گیت‌هاب (GitHub Actions)
تب **Actions** → **OSINT Engine** → **Run workflow** → نوع (`username`/`email`/`place`/`domain`/`image`/`shadow`) و هدف را بده.
Maigret، Sherlock، Holehe و RapidOCR روی رانر گیت‌هاب نصب و اجرا می‌شوند؛ در پایان از بخش **Artifacts** فایل `osint-report` را دانلود و `report.html` را باز کن.
برای سایه هدف این قالب است: `lat,lon,YYYY-MM-DD,shadow_az,shadow_ratio` و برای عکس، لینک عمومی عکس.
رابط کنسول روی GitHub Pages منتشر می‌شود؛ Pages فقط رابط است و اجرای واقعی در Actions انجام می‌شود.
فقط اطلاعات عمومی؛ هم‌نامی اثبات یک شخص بودن نیست.

## کنسول زنده (GitHub Pages)
https://aliaz241.github.io/osint-engine/ — نام کاربری (۴۲ سایت + API عمومی)، ایمیل، مکان، عکس (EXIF/GPS/OCR) و سایه مستقیم در مرورگر اجرا می‌شوند؛ صفحات پروفایل از پروکسی Cloudflare مالک (`worker-proxy.js`، فقط برای همین دامنه) خوانده می‌شوند چون مرورگر CORS را مسدود می‌کند.
