<div align="center">

# ﷽
### به نام پروردگار

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/icon-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="docs/icon-light.png">
  <img src="docs/icon-light.png" alt="Pars Proxy" width="260">
</picture>

# Pars Proxy

**پنل مدیریت پروکسی با ظاهر سیاه‌وسفید، الهام‌گرفته از 3x-ui (سنایی) نسخه‌ی ۳ — آماده‌ی اجرا روی Katabump و هر هاست Node.js**

<br>

![Node.js](https://img.shields.io/badge/Node.js-%E2%89%A5%2018-000000?style=for-the-badge&logo=node.js&logoColor=white)
![VLESS](https://img.shields.io/badge/VLESS-WS%20%7C%20XHTTP-000000?style=for-the-badge)
![Trojan](https://img.shields.io/badge/Trojan-WS%20%7C%20XHTTP-000000?style=for-the-badge)
![Theme](https://img.shields.io/badge/Theme-Light%20%2F%20Dark-000000?style=for-the-badge)
![RTL](https://img.shields.io/badge/UI-فارسی%20%7C%20RTL-000000?style=for-the-badge)

<br>

[![پشتیبانی تلگرام](https://img.shields.io/badge/تلگرام-پشتیبانی-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/matixnet)
[![راهنمای نصب](https://img.shields.io/badge/راهنمای-نصب%20روی%20Katabump-000000?style=for-the-badge)](#-نصب-روی-katabump)
[![امکانات](https://img.shields.io/badge/نگاهی-به%20امکانات-ffffff?style=for-the-badge&labelColor=000000)](#-امکانات)

</div>

<br>

<div dir="rtl">

## ✨ این پروژه چیه؟

پارس پروکسی یک پنل سبک و فارسی برای ساختن و مدیریت پروکسی روی هاست‌های Node.js است. ما همون حس و چیدمان پنل 3x-ui نسخه‌ی ۳ (سنایی) رو آوردیم داخلش: **اینباند**، **کاربر**، **حجم و انقضا**، **لینک اشتراک** — ولی با یک تم سیاه‌وسفید تمیز، فونت فارسی و آیکون برج آزادی.

همه‌چیز توی یک پروسه‌ی Node.js اجرا می‌شود؛ بدون دیتابیس جدا، بدون Docker، بدون Xray. فقط فایل‌ها رو آپلود کن و استارت بزن.

<br>

<div align="center">

<img src="docs/splash.png" alt="لودینگ" width="720">

<sub>لودینگ اولیه: برج آزادی با خط سفید کشیده می‌شود</sub>

</div>

<br>

## 🖼 نگاهی به ظاهر

<div align="center">

| نمای کلی | اینباندها |
|:---:|:---:|
| <img src="docs/overview.png" width="420"> | <img src="docs/inbounds.png" width="420"> |

| کاربران | صفحه‌ی اشتراک (تیره) |
|:---:|:---:|
| <img src="docs/clients.png" width="420"> | <img src="docs/sub-dark.png" width="200"> |

</div>

<br>

## 🚀 امکانات

**پنل**
- تم سیاه‌وسفید با سه حالت: روشن، تیره و خیلی تیره
- نمای کلی زنده: پردازنده، حافظه، فضای ذخیره، سرعت لحظه‌ای، کاربران آنلاین
- ریسپانسیو؛ روی موبایل هم راحت کار می‌کند

**اینباند**
- پروتکل VLESS و Trojan، با ترنسپورت WebSocket یا XHTTP
- هر اینباند یک مسیر (path) جدا دارد
- ۱۰ اینباند پیش‌فرض آماده (Germany، Turkey، Finland، Netherlands، United Kingdom)
- ساخت، ویرایش، کپی، غیرفعال‌سازی، ریست ترافیک
- تنظیمات پیشرفته: آدرس/IP تمیز، پورت، Host، SNI، Fingerprint، ALPN

**کاربر**
- حجم، تاریخ انقضا (یا «شروع از اولین اتصال»)، ریست خودکار ترافیک
- هر کاربر به چند اینباند وصل می‌شود؛ تعداد کانفیگ‌های اشتراکش برابر با همان اینباندهاست
- ساخت گروهی، اتصال دسته‌جمعی به اینباند، جستجو و فیلتر
- شمارش واقعی ترافیک و قطع خودکار وقتی حجم یا زمان تمام شد

**اشتراک**
- لینک `/sub/<subId>` برای هر کاربر، با هدرهای مصرف و انقضا
- خروجی Clash/Meta و sing-box
- صفحه‌ی اشتراک شخصی با QR، دکمه‌ی یک‌کلیک برای برنامه‌ها و «کپی همه‌ی کانفیگ‌ها»
- کانفیگ وضعیت بالای لیست (نام، حجم باقی‌مانده، روز باقی‌مانده) و پیام اعلان قابل تنظیم

**بقیه**
- بک‌آپ و بازیابی با یک فایل JSON
- ابزارهای قبلی پروژه سر جایشان هستند: WARP، DNS، مسیریابی و زنجیره، گزارش امنیتی

<br>

## 📦 نصب روی Katabump

1. فایل‌های پروژه را توی پوشه‌ی اصلی سرور (`/home/container`) آپلود کن.
2. این فایل‌ها حتماً باید کنار هم باشند: `index.js`، `worker.mjs`، `ppx.mjs`، `assets.mjs`، `splash.html` و `package.json`.
3. دستور اجرا: `node index.js` (یا `npm start`).
4. سرور رو استارت کن و آدرس `http://IP:PORT/panel` رو باز کن.
5. بار اول از تو یک رمز مدیر می‌خواهد. بعد از آن وارد پنل می‌شوی.

> 💡 پوشه‌ی `public` اختیاری است. همه‌ی محتوایش داخل `assets.mjs` هم هست، پس اگر آپلود پوشه برایت سخت بود مشکلی نیست.

### اجرا روی سیستم خودت

```bash
git clone <آدرس-ریپو-شما>
cd Pars-proxy-katabump
node index.js
```

متغیرهای محیطی (اختیاری) توی `.env.example` توضیح داده شده‌اند، مثل `PORT` و `DATA_DIR`.

<br>

## 🔗 نحوه‌ی استفاده

1. وارد **اینباندها** شو و اگر خواستی اینباند جدید بساز.
2. از **کاربران** یک کاربر جدید بساز، حجم و انقضا بده و اینباندهایش را انتخاب کن.
3. روی آیکون QR کنار کاربر بزن؛ لینک اشتراک و کانفیگ‌ها آنجاست.
4. لینک اشتراک را در برنامه‌ات (Hiddify، v2rayNG، Streisand و …) اضافه کن.

<br>

## ⚠️ چیزهایی که صادقانه باید بدانی

- **نام کشورها فقط برچسب است.** Germany و Turkey و Finland همه روی همان یک سرور خارج می‌شوند و موقعیت واقعی تغییر نمی‌کند.
- **لینک اشتراک روی IP و HTTP.** بعضی برنامه‌ها (مثل نسخه‌های v2rayNG) ممکن است اشتراک `http://` را نپذیرند. اگر شد، از دکمه‌ی «کپی همه‌ی کانفیگ‌ها» استفاده کن، یا پنل را پشت دامنه با HTTPS بگذار.
- **Trojan** فقط تا مرحله‌ی احراز هویت تست شده. VLESS کامل تست شده است.
- **Shadowsocks** در بخش اینباندها نیست؛ فقط VLESS و Trojan.
- **فونت وزیر** داخل پروژه نیست. اگر می‌خواهی، فایل `Vazirmatn-Variable.woff2` را در `public/fonts/` بگذار.

<br>

## 🗂 ساختار پروژه

```
index.js        اجرای سرور
worker.mjs      موتور پروکسی و پنل
ppx.mjs         اینباند، کاربر، ترافیک، API و اشتراک
assets.mjs      فایل‌های ظاهر پنل (جاسازی‌شده)
splash.html     لودینگ اولیه
public/         همان فایل‌ها به‌صورت جدا (اختیاری)
docs/           تصاویر این README
patch.mjs       اسکریپتی که تغییرات را روی worker.mjs اصلی اعمال کرده
```

<br>

## 🙏 قدردانی

- پروژه‌ی اصلی **Pars Proxy** و موتور پروکسی آن.
- ظاهر و چیدمان از **3x-ui (سنایی)** الهام گرفته شده است.
- فونت **RokhFaNum** برای متن لودینگ.

<br>

<div align="center">

ساخته‌شده با ❤️ برای ایران

[![تلگرام](https://img.shields.io/badge/@matixnet-26A5E4?style=for-the-badge&logo=telegram&logoColor=white)](https://t.me/matixnet)

</div>

</div>
