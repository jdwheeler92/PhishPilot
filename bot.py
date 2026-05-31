import os
import re
import time
import sqlite3
import aiohttp
import discord
from discord.ext import commands
from dotenv import load_dotenv

load_dotenv()

DISCORD_TOKEN = os.getenv("DISCORD_TOKEN")
VT_API_KEY = os.getenv("VT_API_KEY")

DB_FILE = "phishpilot.db"
CACHE_TTL_SECONDS = 86400  # 24 hours
URL_REGEX = r"https?://([a-zA-Z0-9.-]+)"

DEFAULT_ALLOWLIST = {
    "github.com",
    "google.com",
    "microsoft.com",
    "discord.com",
    "youtube.com",
    "openai.com"
}

intents = discord.Intents.default()
intents.message_content = True

bot = commands.Bot(command_prefix="!", intents=intents)


def normalize_domain(domain):
    domain = domain.lower().strip()

    if domain.startswith("www."):
        domain = domain[4:]

    return domain


def defang_domain(domain):
    return normalize_domain(domain).replace(".", "[.]")


def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            malicious INTEGER NOT NULL,
            suspicious INTEGER NOT NULL,
            harmless INTEGER NOT NULL,
            undetected INTEGER NOT NULL,
            verdict TEXT NOT NULL,
            source TEXT NOT NULL,
            scanned_at INTEGER NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS allowlist (
            domain TEXT PRIMARY KEY,
            added_at INTEGER NOT NULL
        )
    """)

    for domain in DEFAULT_ALLOWLIST:
        cursor.execute(
            "INSERT OR IGNORE INTO allowlist (domain, added_at) VALUES (?, ?)",
            (normalize_domain(domain), int(time.time()))
        )

    conn.commit()
    conn.close()


def is_allowlisted(domain):
    domain = normalize_domain(domain)

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("SELECT domain FROM allowlist WHERE domain = ?", (domain,))
    result = cursor.fetchone()

    conn.close()

    return result is not None


def add_allowlist(domain):
    domain = normalize_domain(domain)

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute(
        "INSERT OR IGNORE INTO allowlist (domain, added_at) VALUES (?, ?)",
        (domain, int(time.time()))
    )

    conn.commit()
    conn.close()


def remove_allowlist(domain):
    domain = normalize_domain(domain)

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("DELETE FROM allowlist WHERE domain = ?", (domain,))
    deleted = cursor.rowcount

    conn.commit()
    conn.close()

    return deleted > 0


def list_allowlist():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("SELECT domain FROM allowlist ORDER BY domain ASC")
    rows = cursor.fetchall()

    conn.close()

    return [row[0] for row in rows]


def get_cached_scan(domain):
    domain = normalize_domain(domain)
    cutoff = int(time.time()) - CACHE_TTL_SECONDS

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT malicious, suspicious, harmless, undetected, verdict, scanned_at
        FROM scans
        WHERE domain = ? AND scanned_at >= ?
        ORDER BY scanned_at DESC
        LIMIT 1
    """, (domain, cutoff))

    row = cursor.fetchone()
    conn.close()

    if not row:
        return None

    return {
        "malicious": row[0],
        "suspicious": row[1],
        "harmless": row[2],
        "undetected": row[3],
        "verdict": row[4],
        "scanned_at": row[5]
    }


def save_scan(domain, stats, verdict, source):
    domain = normalize_domain(domain)

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO scans (
            domain,
            malicious,
            suspicious,
            harmless,
            undetected,
            verdict,
            source,
            scanned_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        domain,
        stats.get("malicious", 0),
        stats.get("suspicious", 0),
        stats.get("harmless", 0),
        stats.get("undetected", 0),
        verdict,
        source,
        int(time.time())
    ))

    conn.commit()
    conn.close()


def get_recent_history(limit=5):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("""
        SELECT domain, verdict, malicious, suspicious, scanned_at
        FROM scans
        ORDER BY scanned_at DESC
        LIMIT ?
    """, (limit,))

    rows = cursor.fetchall()
    conn.close()

    return rows


def get_stats():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) FROM scans")
    total_scans = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(DISTINCT domain) FROM scans")
    unique_domains = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM allowlist")
    allowlist_count = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM scans WHERE malicious > 0")
    malicious_count = cursor.fetchone()[0]

    conn.close()

    return total_scans, unique_domains, allowlist_count, malicious_count


async def lookup_domain(domain):
    headers = {
        "x-apikey": VT_API_KEY
    }

    async with aiohttp.ClientSession() as session:
        async with session.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers=headers
        ) as response:

            if response.status == 429:
                return {"error": "rate_limit"}

            if response.status == 401:
                return {"error": "bad_api_key"}

            if response.status == 404:
                return {"error": "not_found"}

            if response.status != 200:
                return {"error": f"http_{response.status}"}

            return await response.json()


def get_verdict(stats):
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    if malicious > 0:
        return "🚨 Malicious"
    elif suspicious > 0:
        return "⚠️ Suspicious"
    else:
        return "✅ No major detections"


def get_color(verdict):
    if "Malicious" in verdict:
        return 0xFF0000
    elif "Suspicious" in verdict:
        return 0xFFFF00
    else:
        return 0x00FF00


def build_result_embed(domain, stats, verdict, source):
    embed = discord.Embed(
        title="PhishPilot Reputation Lookup",
        description=f"**Verdict:** {verdict}",
        color=get_color(verdict)
    )

    embed.add_field(name="Domain", value=defang_domain(domain), inline=False)
    embed.add_field(name="Source", value=source, inline=False)
    embed.add_field(name="Malicious", value=str(stats.get("malicious", 0)), inline=True)
    embed.add_field(name="Suspicious", value=str(stats.get("suspicious", 0)), inline=True)
    embed.add_field(name="Harmless", value=str(stats.get("harmless", 0)), inline=True)
    embed.add_field(name="Undetected", value=str(stats.get("undetected", 0)), inline=True)

    return embed


async def scan_domain(channel, domain, force=False):
    domain = normalize_domain(domain)

    if is_allowlisted(domain):
        await channel.send(f"✅ `{defang_domain(domain)}` is allowlisted. No scan needed.")
        return

    if not force:
        cached = get_cached_scan(domain)

        if cached:
            stats = {
                "malicious": cached["malicious"],
                "suspicious": cached["suspicious"],
                "harmless": cached["harmless"],
                "undetected": cached["undetected"]
            }

            embed = build_result_embed(
                domain,
                stats,
                cached["verdict"],
                "Database Cache"
            )

            await channel.send(embed=embed)
            return

    await channel.send(f"🔎 Looking up domain reputation for `{defang_domain(domain)}`...")

    result = await lookup_domain(domain)

    if "error" in result:
        if result["error"] == "rate_limit":
            await channel.send("⚠️ VirusTotal rate limit reached. Try again later.")
        elif result["error"] == "bad_api_key":
            await channel.send("❌ VirusTotal API key issue. Check your `.env` file.")
        elif result["error"] == "not_found":
            await channel.send(f"⚠️ `{defang_domain(domain)}` was not found in VirusTotal.")
        else:
            await channel.send(f"❌ VirusTotal error: {result['error']}")
        return

    stats = result["data"]["attributes"]["last_analysis_stats"]
    verdict = get_verdict(stats)

    save_scan(domain, stats, verdict, "VirusTotal")

    embed = build_result_embed(domain, stats, verdict, "VirusTotal")
    await channel.send(embed=embed)


@bot.event
async def on_ready():
    init_db()
    print(f"Logged in as {bot.user}")
    print("PhishPilot upgraded version is running.")


@bot.event
async def on_message(message):
    if message.author.bot:
        return

    await bot.process_commands(message)

    domains = re.findall(URL_REGEX, message.content)

    if not domains:
        return

    for raw_domain in domains:
        await scan_domain(message.channel, raw_domain)


@bot.command(name="scan")
async def manual_scan(ctx, url_or_domain: str):
    domain_match = re.search(URL_REGEX, url_or_domain)

    if domain_match:
        domain = domain_match.group(1)
    else:
        domain = url_or_domain

    await scan_domain(ctx.channel, domain, force=True)


@bot.command(name="allowlist")
@commands.has_permissions(manage_guild=True)
async def allowlist_command(ctx, action: str = None, domain: str = None):
    if action is None:
        await ctx.send("Use: `!allowlist list`, `!allowlist add domain.com`, or `!allowlist remove domain.com`")
        return

    action = action.lower()

    if action == "list":
        domains = list_allowlist()

        if not domains:
            await ctx.send("Allowlist is empty.")
            return

        safe_domains = "\n".join([f"- `{defang_domain(domain)}`" for domain in domains])
        await ctx.send(f"✅ **Allowlisted domains:**\n{safe_domains}")
        return

    if domain is None:
        await ctx.send("Please provide a domain.")
        return

    domain = normalize_domain(domain)

    if action == "add":
        add_allowlist(domain)
        await ctx.send(f"✅ Added `{defang_domain(domain)}` to the allowlist.")
        return

    if action == "remove":
        removed = remove_allowlist(domain)

        if removed:
            await ctx.send(f"✅ Removed `{defang_domain(domain)}` from the allowlist.")
        else:
            await ctx.send(f"⚠️ `{defang_domain(domain)}` was not in the allowlist.")
        return

    await ctx.send("Unknown allowlist action. Use `add`, `remove`, or `list`.")


@bot.command(name="history")
async def history_command(ctx):
    rows = get_recent_history(5)

    if not rows:
        await ctx.send("No scan history yet.")
        return

    lines = []

    for domain, verdict, malicious, suspicious, scanned_at in rows:
        age_minutes = int((time.time() - scanned_at) / 60)
        lines.append(
            f"`{defang_domain(domain)}` — {verdict} — M:{malicious} S:{suspicious} — {age_minutes} min ago"
        )

    await ctx.send("📚 **Recent PhishPilot scans:**\n" + "\n".join(lines))


@bot.command(name="stats")
async def stats_command(ctx):
    total_scans, unique_domains, allowlist_count, malicious_count = get_stats()

    embed = discord.Embed(
        title="PhishPilot Stats",
        color=0x3498DB
    )

    embed.add_field(name="Total Scans", value=str(total_scans), inline=True)
    embed.add_field(name="Unique Domains", value=str(unique_domains), inline=True)
    embed.add_field(name="Allowlisted Domains", value=str(allowlist_count), inline=True)
    embed.add_field(name="Malicious Results", value=str(malicious_count), inline=True)

    await ctx.send(embed=embed)


@bot.command(name="helpme")
async def help_command(ctx):
    message = """
**PhishPilot Commands**

`!scan https://example.com`
Force a VirusTotal domain lookup.

`!history`
Show the 5 most recent scans.

`!stats`
Show bot scan statistics.

`!allowlist list`
Show allowlisted domains.

`!allowlist add domain.com`
Add a domain to the allowlist. Requires Manage Server.

`!allowlist remove domain.com`
Remove a domain from the allowlist. Requires Manage Server.

PhishPilot also automatically scans non-allowlisted links posted in chat.
"""
    await ctx.send(message)


bot.run(DISCORD_TOKEN)