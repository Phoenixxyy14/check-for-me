import os
import sys
import time
from datetime import datetime, timedelta, timezone

import requests
import tldextract
import whois
from dotenv import load_dotenv
from exa_py import Exa

load_dotenv()
exa = Exa(api_key=os.environ["EXA_API_KEY"])
VT_KEY = os.environ.get("VT_API_KEY")
SB_KEY = os.environ.get("SB_API_KEY")

ABUSE_WORDS = ("phish", "malware", "scam", "abuse", "takedown", "malicious", "fraud")
_private = tldextract.TLDExtract(include_psl_private_domains=True)


def clean_domain(text):
    """Registered domain (e.g. bank.com). Used for the age lookup. No network request."""
    p = tldextract.extract(text.strip())
    return f"{p.domain}.{p.suffix}" if p.suffix else p.domain


def clean_host(text):
    """Host for reputation checks. Keeps the subdomain on shared platforms
    like appspot.com or github.io. No network request."""
    p = _private(text.strip())
    if p.domain and p.suffix:
        return f"{p.domain}.{p.suffix}"
    return p.suffix or p.domain


def with_retry(func, *args, tries=3, **kwargs):
    """Retry on rate limits or timeouts, waiting longer each time."""
    delay = 2
    for attempt in range(1, tries + 1):
        try:
            return func(*args, **kwargs)
        except Exception as e:
            msg = str(e).lower()
            retryable = "429" in msg or "timed out" in msg or "timeout" in msg
            if not retryable or attempt == tries:
                raise
            print(f"  Rate limited or timed out. Retrying in {delay}s...")
            time.sleep(delay)
            delay *= 2


def exa_search(host):
    """Layer 1: recent public mentions via Exa. Never touches the domain."""
    queries = [
        f'"{host}" (abuse OR malware OR phishing OR takedown OR "blocked by" OR sinkholed)',
        f'"{host}" (scam OR AbuseIPDB OR VirusTotal OR urlscan OR PhishTank)',
    ]
    since = (datetime.now(timezone.utc) - timedelta(days=90)).strftime("%Y-%m-%d")
    seen, found = set(), []
    for q in queries:
        response = with_retry(
            exa.search,
            q,
            num_results=5,
            start_published_date=since,
            contents={"highlights": True},
        )
        for r in response.results:
            if r.url in seen:
                continue
            seen.add(r.url)
            found.append({
                "title": r.title or "",
                "url": r.url,
                "date": getattr(r, "published_date", None),
                "excerpt": (getattr(r, "highlights", None) or [""])[0],
            })
    return found


def find_mentions(host, results):
    """Keep only results that name this host AND talk about abuse."""
    keep = []
    for r in results:
        text = (r["title"] + " " + r["url"] + " " + r["excerpt"]).lower()
        body = (r["title"] + " " + r["excerpt"]).lower()
        if host in text and any(w in body for w in ABUSE_WORDS):
            keep.append(r)
    return keep


def rdap_lookup_url(domain):
    """Find the right registry RDAP server from IANA's public list."""
    tld = domain.rsplit(".", 1)[-1].lower()
    boot = requests.get("https://data.iana.org/rdap/dns.json", timeout=15).json()
    for tlds, urls in boot["services"]:
        if tld in tlds:
            return urls[0].rstrip("/") + "/domain/" + domain
    return None


def domain_age(domain):
    """Layer 2: age in days. Tries RDAP over HTTPS first, then WHOIS."""
    try:
        url = rdap_lookup_url(domain)
        if url:
            r = requests.get(url, timeout=15)
            r.raise_for_status()
            for ev in r.json().get("events", []):
                if ev.get("eventAction") == "registration":
                    created = datetime.fromisoformat(ev["eventDate"].replace("Z", "+00:00"))
                    return (datetime.now(timezone.utc) - created).days
    except Exception as e:
        print(f"  RDAP error: {e}")
    try:
        created = whois.whois(domain).creation_date
        if isinstance(created, list):
            created = created[0]
        if not created:
            return None
        if created.tzinfo is None:
            created = created.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - created).days
    except Exception as e:
        print(f"  WHOIS error: {e}")
        return None


def vt_report(host):
    """Layer 3: existing VirusTotal report. Reads a report, submits nothing."""
    if not VT_KEY:
        return None

    def fetch():
        r = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{host}",
            headers={"x-apikey": VT_KEY},
            timeout=15,
        )
        if r.status_code == 404:
            return {"not_found": True}
        r.raise_for_status()
        return r.json()["data"]["attributes"]["last_analysis_stats"]

    try:
        return with_retry(fetch)
    except Exception as e:
        print(f"  VirusTotal error: {e}")
        return None


def safe_browsing(host):
    """Layer 4: Google Safe Browsing lists. The request goes to Google, never to
    the domain. Returns a list of threat types, [] if clean, None on error."""
    if not SB_KEY:
        return None

    def fetch():
        r = requests.post(
            f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={SB_KEY}",
            json={
                "client": {"clientId": "linkchecker", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": [
                        "MALWARE",
                        "SOCIAL_ENGINEERING",
                        "UNWANTED_SOFTWARE",
                        "POTENTIALLY_HARMFUL_APPLICATION",
                    ],
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": f"http://{host}/"}],
                },
            },
            timeout=15,
        )
        r.raise_for_status()
        return sorted({m["threatType"] for m in r.json().get("matches", [])})

    try:
        return with_retry(fetch)
    except Exception as e:
        print(f"  Safe Browsing error: {e}")
        return None


def score(age, vt, sb, mentions):
    """Add up points from every layer, with plain-English reasons."""
    points, reasons = 0, []

    if age is not None and age < 90:
        points += 2
        reasons.append(f"Domain is only {age} days old (new domains are a common scam signal).")

    if vt and not vt.get("not_found"):
        bad = vt.get("malicious", 0)
        sus = vt.get("suspicious", 0)
        if bad >= 1:
            points += 2
            reasons.append(f"{bad} VirusTotal engine(s) flag it as malicious.")
        elif sus >= 1:
            points += 1
            reasons.append(f"{sus} VirusTotal engine(s) flag it as suspicious.")

    if sb:
        points += 3
        names = ", ".join(t.replace("_", " ").lower() for t in sb)
        reasons.append(f"Google Safe Browsing lists it for: {names}.")

    if mentions:
        points += 2
        reasons.append(f"{len(mentions)} recent public report(s) mention this domain with abuse terms.")

    if age is None and (vt is None or vt.get("not_found")) and sb is None:
        points += 1
        reasons.append("Very little information was found about this domain.")

    if points <= 1:
        verdict = "NO RED FLAGS FOUND"
    elif points <= 3:
        verdict = "SUSPICIOUS - be careful"
    else:
        verdict = "LIKELY BAD - don't click"
    return verdict, points, reasons


def run_check(text):
    """Run every layer and return one result. Used by the CLI and the app."""
    host = clean_host(text)
    domain = clean_domain(text)
    age = domain_age(domain)
    vt = vt_report(host)
    sb = safe_browsing(host)
    mentions = find_mentions(host, exa_search(host))
    verdict, points, reasons = score(age, vt, sb, mentions)
    return {
        "host": host, "domain": domain, "age": age, "vt": vt, "sb": sb,
        "mentions": mentions, "verdict": verdict, "points": points, "reasons": reasons,
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: py checker.py <domain or url>")
        sys.exit(1)

    res = run_check(sys.argv[1])
    print(f"Checking: {res['host']}\n")
    print(f"VERDICT: {res['verdict']} (score {res['points']})")
    for reason in res["reasons"]:
        print(f"  - {reason}")
    print("\nNote: no flags does not mean safe. A brand-new threat may not be reported yet.\n")

    print("SOURCES")
    for r in res["mentions"]:
        print(r["title"])
        print(r["url"])
        print(r["date"])
        print(r["excerpt"][:200])
        print()
    if not res["mentions"]:
        print("No recent reports found that mention this domain.")
