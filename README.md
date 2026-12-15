# Check For Me

Is this domain still malicious? Paste a link or a domain and this tool tells you what the public record says about it. It gives you a verdict, the reasons, and the sources behind it.

The part I care about: **it never visits the link.** It only reads records that already exist.

<img width="1464" height="723" alt="sus" src="https://github.com/user-attachments/assets/9b0e2031-6411-490d-8244-f142524d4305" />


## Why I built this

Scam links are everywhere, and most of the checkers out there give you one word or a wall of engine names. I wanted something that tells you *why* a link looks risky, in plain English, with sources you can actually read and check yourself.

I'm also learning Python and building in public, so this was built fast, mostly vibe coded, and I read and questioned every part of it as I went.

## What it checks

Four layers. Each one only reads existing records:

1. **Public reports (Exa).** Searches for recent articles, takedown notices and abuse reports that mention the domain. Last 90 days only. Gives you the title, date and the exact excerpt.

2. **Domain age.** Asks the registry (RDAP, with WHOIS as a backup) when the domain was registered. A domain that's a few days old is a classic scam signal.

3. **VirusTotal.** Pulls the existing report for the domain and counts how many security engines flagged it. It doesn't submit or scan anything.

4. **Google Safe Browsing.** Checks the domain against Google's lists of known threats.

Then it adds up the signals into one verdict.

## How the verdict works

Simple points, no AI guessing:

| Signal | Points |

|---|---|

| Domain younger than 90 days | +2 |

| VirusTotal: 1 or more engines say malicious | +2 |

| VirusTotal: only suspicious flags | +1 |

| Google Safe Browsing lists it | +3 |

| Recent public reports mention it with abuse terms | +2 |

| Almost no information found anywhere | +1 |

- **0 to 1:** No red flags found
- **2 to 3:** Suspicious, be careful
- **4 or more:** Likely bad, don't click

Every verdict comes with the reasons, so you can see exactly what pushed the score up.

## Example output

```

[paste a real run here, hide nothing sensitive but make sure no keys show]

```

## Run it yourself

You need Python 3.10 or newer.

```bash

git clone https://github.com/Phoenixxyy14/check-for-me.git

cd check-for-me

pip install -r requirements.txt

```

Make a file called `.env` in the project folder:

```

EXA_API_KEY=your-exa-key

VT_API_KEY=your-virustotal-key

SB_API_KEY=your-google-safe-browsing-key

```

No quotes, no spaces around the `=`. Never commit this file. It's already in `.gitignore`.

Where to get the keys:

- Exa: dashboard.exa.ai (there's a free tier)
- VirusTotal: make a free account, your key is in your profile
- Google Safe Browsing: create an API key in Google Cloud and enable the Safe Browsing API

Only the Exa key is required to start. If you skip the others, those layers just show as unavailable.

- *Command line:**

```bash

python checker.py example.com

python checker.py https://example.com/some/login

```

- *Web app:**

```bash

python -m streamlit run app.py

```

## What's inside

- `checker.py` has all the logic. `run_check()` runs every layer and returns one result.
- `app.py` is the Streamlit interface. It only calls `run_check()`, so the CLI and the app can't drift apart.
- Every API call has retries with exponential backoff, so a rate limit or a timeout doesn't crash the tool.
- If one layer fails, the others still run.

## How it handles shared hosting

Some platforms let anyone make a subdomain (`github.io`, `appspot.com`, `netlify.app`, and many more). On those, the subdomain *is* the site, so the tool checks the full subdomain instead of the platform. That way `my-portfolio.github.io` and `secure-bank-login.github.io` aren't treated as the same thing.

It uses the Public Suffix List to know which platforms work this way.

## Limits (read this part)

I'd rather be honest than make this sound better than it is.

- **No flags does not mean safe.** A brand-new scam might not be in anyone's database yet. The domain age helps catch some of these, but not all.
- **It can't see what's on the page.** It never visits the link, so it reads the record around a domain, not the content.
- **Domain age on shared platforms** describes the platform, not the new page on it. A fresh scam on `github.io` will look old.
- **Path-based hosting isn't covered yet.** Things like `storage.googleapis.com/some-bucket/page.html` are tied to the path, and the tool strips paths.
- **Safe Browsing checks the root of the host only**, not deeper pages.
- **Public reports depend on what Exa has indexed**, so coverage varies.
- It's a signal, not a guarantee. Don't enter a password on a link just because this said it looked fine.

## API terms

I built this on free keys for personal use. VirusTotal's free API isn't allowed in commercial products, and I haven't confirmed Google's current terms for commercial use of Safe Browsing. If you're building something paid on top of this, check each provider's terms first.

## What's next

- Check path-based platforms properly
- Alerts when a saved domain gets flagged
- Check a full URL, not just the host
- A deployed version anyone can use

## Built with

Python, Exa, VirusTotal, Google Safe Browsing, Streamlit.

## Who made this

I'm Phoenixx. I write about security and cybercrime and I'm learning to build the tools I talk about.

Find me on X: @Phoenixx_xyz

Not affiliated with Exa, VirusTotal or Google.
