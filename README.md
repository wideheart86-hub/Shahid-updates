# SHAHID updates

Signed scam-intelligence updates for the SHAHID app (MH Team): reported scam websites, phrases and phone numbers.

- `pack.json` — the update (version, entries with their sources)
- `pack.json.sig` — ECDSA P-256 signature by MH Team's private key

The app accepts an update only if the signature verifies with the public key built into it, and entries can only
add warnings.

## How to add scam numbers, websites or phrases
1. Open `numbers.txt` (or `websites.txt` / `phrases.txt`) on GitHub and tap the ✏️ pencil.
2. Add one line per item:  `number | source`  — e.g.  `+971 50 000 0000 | Dubai Police warning, Dec 2026`
3. Tap **Commit changes**. Within about a minute the "Publish signed SHAHID update" job builds `pack.json`,
   increases the version, signs it and publishes it. Phones pick it up the next day (or with "Check for updates now").

Do not edit `pack.json` or `pack.json.sig` by hand. If a line is invalid, the job fails and nothing is published;
the Actions tab shows which line to fix.

No user data is ever uploaded here.

## Top scams and news
- **top.txt** — the "most common now" list shown first in the app's Scam Vault (first 5 shown). Reorder any time.
- **news.json** — filled automatically every day at 08:17 UAE time with the 5 latest scam news stories from trusted
  UAE/GCC news sites only (see `scripts/fetch_news.py`). To remove a story, delete it from news.json and commit.

## Harmful apps, scam library and app updates
- **apps.txt** — Android package names of games/apps confirmed harmful (endless pop-ups, hiding, installing other apps).
  The phone check-up flags them immediately.
- **vault.json** — the Scam Vault's scam types and methods (Arabic, English, Urdu). Edit a text or add an item
  (same `id` replaces the built-in one) and it reaches every phone with the next daily update. No tanween in Arabic.
- **app/shahid-unsigned.apk + app/version.json** — publishing a new SHAHID version. Upload the unsigned build; the
  workflow signs it into `app/shahid.apk` with the release key kept in this repository's secrets
  (`SHAHID_APK_KEYSTORE`, `SHAHID_APK_KEYSTORE_PASSWORD`) and refuses to publish unless its certificate is SHAHID's
  (`f96963b8…cb874`). The signed update carries its SHA-256, and the app installs it only if the file matches and is
  signed with the same release key. Keep an offline copy of the key and its password: without them, phones can never
  be updated again.

## Worldwide and GCC scam websites (automatic)
Every day `scripts/fetch_feeds.py` reads open security feeds (OpenPhish, URLhaus by abuse.ch, Phishing.Database) and
keeps every domain impersonating a GCC brand or service plus the freshest worldwide phishing domains (max 3,000) in
`feeds.json`. Shared hosting platforms and the world's 10,000 most popular websites are never included, because
SHAHID blocks whole domains. Your own `websites.txt` always stays in the update as well.

## Official numbers ("Call them back safely")
**contacts.json** — official customer-service numbers of UAE banks, telecoms, police and government, shown in the app
so people can hang up on a fake caller and call the real organisation. Each number must come from the organisation's
own website. Groups: bank, telecom, police, gov, help.
