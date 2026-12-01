# SadeghSharbaf / v2ray-subscription

نسخه مستقل بر پایه خروجی عمومی پروژه [barry-far/V2ray-Config](https://github.com/barry-far/V2ray-Config). از فایل Sub1.txt تغذیه می‌شود و به Cloudflare نیاز ندارد.

## لینک‌ها (پس از نخستین اجرای موفق)

- Plain: https://raw.githubusercontent.com/SadeghSharbaf/v2ray-subscription/main/subscription.txt
- Base64: https://raw.githubusercontent.com/SadeghSharbaf/v2ray-subscription/main/subscription_base64.txt
- Status: https://raw.githubusercontent.com/SadeghSharbaf/v2ray-subscription/main/status.json

## راه‌اندازی

فایل‌های این پروژه، شامل پوشه مخفی `.github`، را در ریشه ریپو روی شاخه `main` قرار دهید. در Actions، workflow با نام Update subscription را انتخاب کنید و Run workflow را بزنید. گردش کار به دسترسی contents: write در job انتشار نیاز دارد. اگر سازمان یا تنظیمات ریپو مانع شود، دسترسی Actions را بررسی کنید. فایل خروجی فقط پس از اولین تست موفق ایجاد می‌شود.

## عملکرد

هر ۱۵ دقیقه (دقایق ۷، ۲۲، ۳۷، ۵۲ UTC)، فایل Sub1 دریافت می‌شود. موارد تکراری حذف و کانفیگ‌های قابل تبدیل به sing-box (Shadowsocks بدون افزونه، VMess، VLESS، Trojan، Hysteria2 با امکانات پشتیبانی‌شده) با حداکثر ۱۲ تست همزمان بررسی می‌شوند. هر تست از طریق یک پروکسی محلی جداگانه، درخواست HTTPS به generate_204 می‌فرستد؛ پاسخ 204 شرط موفقیت است. سریع‌ترین حداکثر ۲۰۰ کانفیگ منتشر می‌شوند. TLS مقصد بررسی می‌شود؛ تنظیمات خاص ناسازگار، پروتکل‌های دیگر و برخی سرورهای دارای گواهی نامعتبر ممکن است کنار گذاشته شوند. مقصدهای خصوصی و loopback آزمایش نمی‌شوند. اگر منبع یا همه تست‌ها شکست بخورند، job شکست می‌خورد و آخرین خروجی باقی می‌ماند؛ زمان آن در status.json مشخص است.

زمان‌بندی GitHub تضمین دقیق ۱۵ دقیقه‌ای ندارد. زمان پاسخ از Runner است نه دستگاه کاربر. کانفیگ‌ها عمومی و ناشناس‌اند؛ برای ترافیک حساس قابل اعتماد فرض نشوند. فقط در چارچوب مجوز سرویس‌های عمومی و شرایط GitHub Actions استفاده شود. در صورت نبود فعالیت مخزن، GitHub ممکن است زمان‌بندی را غیرفعال کند. هیچ رمز، توکن شخصی یا سرور اختصاصی لازم نیست.

## اعتبار

منبع کانفیگ‌ها: barry-far/V2ray-Config (MIT). ابزار تست: SagerNet/sing-box. این پروژه مستقل است و وابستگی رسمی به آن پروژه‌ها ندارد.
