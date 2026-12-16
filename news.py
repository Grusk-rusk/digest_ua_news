import os, re, time, html, calendar, datetime
import feedparser, requests
from deep_translator import GoogleTranslator, MyMemoryTranslator

FEEDS = [
    "https://www.bleepingcomputer.com/feed/",
    "https://feeds.feedburner.com/TheHackersNews",
    "https://krebsonsecurity.com/feed/",
    "https://www.securityweek.com/feed/",
]
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

MAX_NEWS = 15   # максимум новин з RSS
MAX_KEV = 10    # максимум вразливостей з CISA KEV

TOKEN, CHAT = os.environ["TG_TOKEN"], os.environ["TG_CHAT"]
g_tr = GoogleTranslator(source="en", target="uk")
_mm_kwargs = {"email": os.environ["MM_EMAIL"]} if os.environ.get("MM_EMAIL") else {}
m_tr = MyMemoryTranslator(source="en-US", target="uk-UA", **_mm_kwargs)
google_ok = True


def translate(text):
    global google_ok
    if not text:
        return text
    if google_ok:
        for _ in range(2):
            try:
                time.sleep(1)
                return g_tr.translate(text) or text
            except Exception as ex:
                print("Google error:", repr(ex))
                time.sleep(3)
        google_ok = False  # далі не б'ємо по Google, одразу запасний рушій
    try:
        return m_tr.translate(text) or text
    except Exception as ex:
        print("MyMemory error:", repr(ex))
        return text


def clean(text, limit=250):
    text = html.unescape(re.sub(r"<[^>]+>", "", text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > limit:
        text = text[:limit].rsplit(" ", 1)[0] + "…"
    return text


def collect_news():
    cutoff = time.time() - 86400
    items = []
    for url in FEEDS:
        try:
            entries = feedparser.parse(url).entries
        except Exception:
            continue
        for e in entries:
            t = e.get("published_parsed") or e.get("updated_parsed")
            if t and calendar.timegm(t) > cutoff:
                items.append((calendar.timegm(t), e))

    items.sort(key=lambda x: x[0], reverse=True)
    seen, blocks = set(), []
    for _, e in items:
        if e.link in seen:
            continue
        seen.add(e.link)
        title = html.escape(translate(clean(e.title, 200)))
        summary = html.escape(translate(clean(e.get("summary", ""))))
        blocks.append(f'<b>{title}</b>\n{summary}\n<a href="{e.link}">Читати</a>')
        if len(blocks) >= MAX_NEWS:
            break
    return blocks


def collect_kev():
    """Вразливості, додані до каталогу CISA KEV за попередню добу (за UTC)."""
    blocks = []
    try:
        yesterday = str(datetime.datetime.now(datetime.timezone.utc).date()
                        - datetime.timedelta(days=1))
        r = requests.get(KEV_URL, timeout=30)
        r.raise_for_status()
        for v in r.json().get("vulnerabilities", []):
            if v.get("dateAdded") != yesterday:
                continue
            name = html.escape(f'{v["cveID"]}: {v["vendorProject"]} {v["product"]}')
            desc = html.escape(translate(clean(v.get("shortDescription", ""))))
            link = f'https://nvd.nist.gov/vuln/detail/{v["cveID"]}'
            blocks.append(f'<b>{name}</b>\n{desc}\n<a href="{link}">Деталі</a>')
            if len(blocks) >= MAX_KEV:
                break
    except Exception as ex:
        print("KEV error:", ex)
    return blocks


def send(text):
    r = requests.post(
        f"https://api.telegram.org/bot{TOKEN}/sendMessage",
        data={"chat_id": CHAT, "text": text, "parse_mode": "HTML",
              "disable_web_page_preview": True},
        timeout=30,
    )
    if not r.ok:
        print("Telegram error:", r.status_code, r.text)
        r.raise_for_status()



def send_section(header, blocks):
    msg = header
    for b in blocks:
        if len(msg) + len(b) + 2 > 4000:  # ліміт Telegram ~4096 символів
            send(msg)
            msg = ""
        msg += ("\n\n" if msg else "") + b
    if msg:
        send(msg)


news = collect_news()
kev = collect_kev()

if not news and not kev:
    send("🔐 Кіберновини за добу\n\nНових матеріалів немає")
else:
    if news:
        send_section("🔐 <b>Кіберновини за добу</b>", news)
    if kev:
        send_section("⚠️ <b>Нові експлуатовані вразливості (CISA KEV)</b>", kev)
