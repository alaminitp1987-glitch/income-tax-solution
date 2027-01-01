# Income Tax Solution

বাংলাদেশে আয়কর-সংক্রান্ত সেবার জন্য একটি responsive landing page ও enquiry dashboard।

## প্রযুক্তি
- FastAPI + Python
- Neon PostgreSQL (DATABASE_URL)
- Render web service
- GitHub source repository

## লোকাল রান
```bash
python -m venv .venv
pip install -r requirements.txt
export DATABASE_URL='postgresql://...'
export ADMIN_USER='your-admin-name'
export ADMIN_PASSWORD='use-a-long-unique-password'
uvicorn app:app --reload
```

Windows PowerShell-এ `export`-এর বদলে `$env:DATABASE_URL="..."` ব্যবহার করুন।

## Render / Neon environment variables
Render-এ `DATABASE_URL`, `ADMIN_USER`, `ADMIN_PASSWORD` Secret হিসেবে দিন। Neon থেকে pooled বা direct PostgreSQL connection string কপি করে DATABASE_URL-এ বসান। প্রয়োজন হলে connection string-এ `sslmode=require` রাখুন। কোনো secret GitHub-এ commit করবেন না।

## Routes
- `/` public landing page
- `POST /enquiry` enquiry save করে WhatsApp conversation খোলে
- `/admin` HTTP Basic Authentication-সুরক্ষিত dashboard
- `/admin/export.csv` CSV export
- `/health` health check

## গুরুত্বপূর্ণ
Repository-তে কোনো password বা database credential রাখা হয়নি। Production চালুর আগে Privacy Notice, service descriptions, professional credentials এবং contact details যাচাই/সম্পূর্ণ করুন। Enquiry তথ্য ব্যক্তিগত তথ্য; admin password শক্তিশালী রাখুন এবং অপ্রয়োজনীয় data export/share করবেন না।