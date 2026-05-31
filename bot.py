import os
import re
import time
import sqlite3
import aiohttp
import discord
from discord import app_commands
from discord.ext import commands
from dotenv import load_dotenv

load_dotenv()

DISCORD_TOKEN = os.getenv("DISCORD_TOKEN")
VT_API_KEY = os.getenv("VT_API_KEY")

DB_FILE = "phishpilot.db"
CACHE_TTL_SECONDS = 86400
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

    domain = domain.replace("https://", "")
    domain = domain.replace("http://", "")
    domain = domain.split("/")[0]
    domain = domain.split(":")[0]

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
    headers = {"x-apikey": VT_API_KEY}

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


async def scan_domain(destination, domain, force=False):
    domain = normalize_domain(domain)

    if is_allowlisted(domain):
        await destination.send(f"✅ `{defang_domain(domain)}` is allowlisted. No scan needed.")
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

            await destination.send(embed=embed)
            return

    await destination.send(f"🔎 Looking up domain reputation for `{defang_domain(domain)}`...")

    result = await lookup_domain(domain)

    if "error" in result:
        if result["error"] == "rate_limit":
            await destination.send("⚠️ VirusTotal rate limit reached. Try again later.")
        elif result["error"] == "bad_api_key":
            await destination.send("❌ VirusTotal API key issue. Check your `.env` file.")
        elif result["error"] == "not_found":
            await destination.send(f"⚠️ `{defang_domain(domain)}` was not found in VirusTotal.")
        else:
            await destination.send(f"❌ VirusTotal error: {result['error']}")
        return

    stats = result["data"]["attributes"]["last_analysis_stats"]
    verdict = get_verdict(stats)

    save_scan(domain, stats, verdict, "VirusTotal")

    embed = build_result_embed(domain, stats, verdict, "VirusTotal")
    await destination.send(embed=embed)


class AllowlistGroup(app_commands.Group):
    @app_commands.command(name="list", description="List allowlisted domains.")
    async def list(self, interaction: discord.Interaction):
        domains = list_allowlist()

        if not domains:
            await interaction.response.send_message("Allowlist is empty.")
            return

        safe_domains = "\n".join([f"- `{defang_domain(domain)}`" for domain in domains])

        await interaction.response.send_message(
            f"✅ **Allowlisted domains:**\n{safe_domains}"
        )

    @app_commands.command(name="add", description="Add a domain to the allowlist.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def add(self, interaction: discord.Interaction, domain: str):
        domain = normalize_domain(domain)
        add_allowlist(domain)

        await interaction.response.send_message(
            f"✅ Added `{defang_domain(domain)}` to the allowlist."
        )

    @app_commands.command(name="remove", description="Remove a domain from the allowlist.")
    @app_commands.checks.has_permissions(manage_guild=True)
    async def remove(self, interaction: discord.Interaction, domain: str):
        domain = normalize_domain(domain)
        removed = remove_allowlist(domain)

        if removed:
            await interaction.response.send_message(
                f"✅ Removed `{defang_domain(domain)}` from the allowlist."
            )
        else:
            await interaction.response.send_message(
                f"⚠️ `{defang_domain(domain)}` was not in the allowlist."
            )


@bot.event
async def on_ready():
    init_db()

    try:
        synced = await bot.tree.sync()
        print(f"Synced {len(synced)} slash command(s).")
    except Exception as e:
        print(f"Slash command sync failed: {e}")

    print(f"Logged in as {bot.user}")
    print("PhishPilot slash command version is running.")


@bot.event
async def on_message(message):
    if message.author.bot:
        return

    domains = re.findall(URL_REGEX, message.content)

    if not domains:
        return

    for raw_domain in domains:
        await scan_domain(message.channel, raw_domain)


@bot.tree.command(name="scan", description="Scan a domain or URL using VirusTotal.")
@app_commands.describe(url_or_domain="The URL or domain to scan.")
async def slash_scan(interaction: discord.Interaction, url_or_domain: str):
    await interaction.response.defer()

    domain = normalize_domain(url_or_domain)

    class InteractionDestination:
        async def send(self, content=None, embed=None):
            await interaction.followup.send(content=content, embed=embed)

    await scan_domain(InteractionDestination(), domain, force=True)


@bot.tree.command(name="history", description="Show recent PhishPilot scan history.")
async def slash_history(interaction: discord.Interaction):
    rows = get_recent_history(5)

    if not rows:
        await interaction.response.send_message("No scan history yet.")
        return

    lines = []

    for domain, verdict, malicious, suspicious, scanned_at in rows:
        age_minutes = int((time.time() - scanned_at) / 60)
        lines.append(
            f"`{defang_domain(domain)}` — {verdict} — M:{malicious} S:{suspicious} — {age_minutes} min ago"
        )

    await interaction.response.send_message(
        "📚 **Recent PhishPilot scans:**\n" + "\n".join(lines)
    )


@bot.tree.command(name="stats", description="Show PhishPilot statistics.")
async def slash_stats(interaction: discord.Interaction):
    total_scans, unique_domains, allowlist_count, malicious_count = get_stats()

    embed = discord.Embed(
        title="PhishPilot Stats",
        color=0x3498DB
    )

    embed.add_field(name="Total Scans", value=str(total_scans), inline=True)
    embed.add_field(name="Unique Domains", value=str(unique_domains), inline=True)
    embed.add_field(name="Allowlisted Domains", value=str(allowlist_count), inline=True)
    embed.add_field(name="Malicious Results", value=str(malicious_count), inline=True)

    await interaction.response.send_message(embed=embed)


@bot.tree.command(name="helpme", description="Show PhishPilot help.")
async def slash_helpme(interaction: discord.Interaction):
    message = """
**PhishPilot Commands**

`/scan domain.com`
Force a VirusTotal domain lookup.

`/history`
Show the 5 most recent scans.

`/stats`
Show bot scan statistics.

`/allowlist list`
Show allowlisted domains.

`/allowlist add domain.com`
Add a domain to the allowlist. Requires Manage Server.

`/allowlist remove domain.com`
Remove a domain from the allowlist. Requires Manage Server.

PhishPilot also automatically scans non-allowlisted links posted in chat.
"""
    await interaction.response.send_message(message)


bot.tree.add_command(AllowlistGroup(name="allowlist", description="Manage PhishPilot allowlist."))

bot.run(DISCORD_TOKEN)