import os
import asyncio
import hashlib
import base64
import requests
from telegram import Update
from telegram.ext import ApplicationBuilder, MessageHandler, filters, ContextTypes

# ⚠️ ដាក់បញ្ចូល Token ថ្មីរបស់អ្នកនៅទីនេះ បន្ទាប់ពី Revoke របស់ចាស់ចោល
TELEGRAM_TOKEN = "8974733972:AAFdKYeTYZ31i7isbbidGm9LjaR9ERYsLTk"
VIRUSTOTAL_KEY = "cd763147953e39673e5820baf5f4f3b1b945f3f6076cc3e4904b04a38690415e"
# មុខងារទម្រង់បែបបទបង្ហាញលទ្ធផល Scan
def format_stats(stats, target_name):
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    harmless = stats.get("harmless", 0) + stats.get("undetected", 0)
    total = malicious + suspicious + harmless
    
    if malicious > 0:
        status_msg = "🚨 **មានគ្រោះថ្នាក់ (Malicious)**"
    elif suspicious > 0:
        status_msg = "⚠️ **គួរឱ្យសង្ស័យ (Suspicious)**"
    else:
        status_msg = "✅ **សុវត្ថិភាព (Clean)**"
        
    return (
        f"📊 **លទ្ធផលពិនិត្យសម្រាប់:** `{target_name}`\n\n"
        f"ស្ថានភាព៖ {status_msg}\n"
        f"• **Malicious:** {malicious} / {total} ស្ថាប័ន\n"
        f"• **Suspicious:** {suspicious} / {total} ស្ថាប័ន\n"
        f"• **Clean/Safe:** {harmless} / {total} ស្ថាប័ន"
    )

# មុខងារ Scan រកមើល Link / URL
async def scan_url(update: Update, context: ContextTypes.DEFAULT_TYPE):
    url_text = update.message.text.strip()
    await update.message.reply_text("🔎 កំពុង Scan ពិនិត្យមើល Link...")

    headers = {"x-apikey": "cd763147953e39673e5820baf5f4f3b1b945f3f6076cc3e4904b04a38690415e"}
    url_id = base64.urlsafe_b64encode(url_text.encode()).decode().strip("=")
    res = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)

    # កែតម្រូវពី 599 ទៅ 200 (200 OK)
    if res.status_code == 200:
        stats = res.json()["data"]["attributes"]["last_analysis_stats"]
        await update.message.reply_text(format_stats(stats, url_text), parse_mode="Markdown")
    else:
        post_res = requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url_text})
        if post_res.status_code == 200:
            analysis_id = post_res.json()["data"]["id"]
            await poll_analysis(update, analysis_id, url_text)
        else:
            await update.message.reply_text("❌ មានបញ្ហាក្នុងការ Scan Link នេះ។ (ប្រហែលជាអស់ Limit ឬ URL មិនត្រឹមត្រូវ)")

# មុខងារ Scan File
async def scan_file(update: Update, context: ContextTypes.DEFAULT_TYPE):
    file_obj = await update.message.document.get_file()
    file_name = update.message.document.file_name
    await update.message.reply_text("📥 កំពុងទាញយក និង Scan រកមេរោគ...")

    await file_obj.download_to_drive(file_name)

    # គណនា SHA-256 Hash ដោយប្រើ Block size 65536
    sha256 = hashlib.sha256()
    with open(file_name, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            sha256.update(block)
    file_hash = sha256.hexdigest()

    headers = {"x-apikey": "cd763147953e39673e5820baf5f4f3b1b945f3f6076cc3e4904b04a38690415e"}
    res = requests.get(f"https://www.virustotal.com/api/v3/files/{file_hash}", headers=headers)

    if res.status_code == 200:
        stats = res.json()["data"]["attributes"]["last_analysis_stats"]
        await update.message.reply_text(format_stats(stats, file_name), parse_mode="Markdown")
    else:
        with open(file_name, "rb") as f:
            up_res = requests.post("https://www.virustotal.com/api/v3/files", headers=headers, files={"file": (file_name, f)})
        
        if up_res.status_code == 200:
            analysis_id = up_res.json()["data"]["id"]
            await poll_analysis(update, analysis_id, file_name)
        else:
            await update.message.reply_text("❌ មានបញ្ហាក្នុងការ Upload File (អាចមកពីទំហំ File ធំជាង 32MB ដែលជា Limit របស់ API)។")

    if os.path.exists(file_name):
        os.remove(file_name)

# មុខងាររង់ចាំលទ្ធផលពី VirusTotal
async def poll_analysis(update: Update, analysis_id: str, target_name: str):
    headers = {"x-apikey": "cd763147953e39673e5820baf5f4f3b1b945f3f6076cc3e4904b04a38690415e"}
    analysis_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    
    # ពិនិត្យ ១០ ដង ដោយរង់ចាំ ៣ វិនាទីក្នុងមួយជុំ
    for _ in range(10):
        await asyncio.sleep(3)
        res = requests.get(analysis_url, headers=headers)
        
        if res.status_code == 200:
            attr = res.json()["data"]["attributes"]
            if attr["status"] == "completed":
                stats = attr["stats"]
                await update.message.reply_text(format_stats(stats, target_name), parse_mode="Markdown")
                return
                
    await update.message.reply_text("⏳ ការ Scan ចំណាយពេលយូរពេក សូមព្យាយាមម្តងទៀតនៅពេលក្រោយ។")

if __name__ == "__main__":
    # ប្រើអថេរ TELEGRAM_TOKEN នៅទីនេះ
    app = ApplicationBuilder().token("8974733972:AAFdKYeTYZ31i7isbbidGm9LjaR9ERYsLTk").build()
    
    # ចាប់យកការផ្ញើ File
    app.add_handler(MessageHandler(filters.Document.ALL, scan_file))
    # ចាប់យកការផ្ញើ Link (http:// ឬ https://)
    app.add_handler(MessageHandler(filters.TEXT & filters.Regex(r"https?://"), scan_url))
    
    print("Bot is running...")
    app.run_polling()