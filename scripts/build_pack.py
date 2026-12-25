#!/usr/bin/env python3
"""Builds pack.json from numbers.txt / websites.txt / phrases.txt and signs it.

The private key comes from the SHAHID_SIGNING_KEY environment variable (PEM text), provided by the
GitHub Actions secret of the same name. Never commit the key. Exits non-zero on invalid lines so a bad
edit is never published.
"""
import base64, json, os, re, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OFFICIAL = {"rta.ae", "salik.ae", "emiratespost.ae", "dubaipolice.gov.ae", "u.ae", "adpolice.gov.ae", "moi.gov.ae", "tdra.gov.ae"}

def read(name):
    out, errors = [], []
    path = os.path.join(ROOT, name)
    if not os.path.exists(path): return out, errors
    for i, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.strip()
        if not line or line.startswith("#"): continue
        value, _, source = line.partition("|")
        value, source = value.strip(), source.strip() or "MH Team"
        if len(value) > 200 or len(source) > 300: errors.append(f"{name}:{i}: line too long"); continue
        out.append((i, value, source))
    return out, errors

def main():
    errors = []
    nums, e = read("numbers.txt"); errors += e
    sites, e = read("websites.txt"); errors += e
    phrases, e = read("phrases.txt"); errors += e
    blocked_numbers, blocked_domains, phrase_list = [], [], []
    for i, v, s in nums:
        d = re.sub(r"[\s\-()]", "", v)
        if not re.fullmatch(r"\+?\d{6,15}", d): errors.append(f"numbers.txt:{i}: not a phone number: {v}"); continue
        blocked_numbers.append({"number": d, "source": s})
    for i, v, s in sites:
        d = re.sub(r"^https?://", "", v.lower()).split("/")[0].strip(".")
        if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d): errors.append(f"websites.txt:{i}: not a website name: {v}"); continue
        if d in OFFICIAL or any(d.endswith("." + o) for o in OFFICIAL): errors.append(f"websites.txt:{i}: official domain cannot be blocked: {d}"); continue
        blocked_domains.append({"domain": d, "source": s})
    for i, v, s in phrases:
        if len(v) < 4: errors.append(f"phrases.txt:{i}: phrase too short"); continue
        phrase_list.append({"text": v, "source": s})
    # 3.15.0: near-match scam templates, one per line:  kind<TAB>lang<TAB>core wording   (a|b = either word)
    # Apps before 3.15.0 ignore this key. The app refuses templates with fewer than 5 content words.
    templates = []
    tpath = os.path.join(ROOT, "templates.txt")
    if os.path.exists(tpath):
        kinds = {"DELIVERY", "FINES", "BILLS", "BANK", "CODES", "FAMILY", "JOBS", "PRIZES", "INVEST", "OTHER"}
        for i, raw in enumerate(open(tpath, encoding="utf-8"), 1):
            line = raw.rstrip("\n")
            if not line.strip() or line.startswith("#"): continue
            p = line.split("\t")
            if len(p) != 3: errors.append(f"templates.txt:{i}: needs kind, language and wording separated by tabs"); continue
            kind, lang, text = p[0].strip().upper(), p[1].strip(), p[2].strip()
            if kind not in kinds: errors.append(f"templates.txt:{i}: unknown kind {kind}"); continue
            if lang not in ("en", "ar", "ur"): errors.append(f"templates.txt:{i}: language must be en, ar or ur"); continue
            if len(text.split()) < 5 or len(text) > 300: errors.append(f"templates.txt:{i}: wording needs 5 to 300 characters of words"); continue
            if re.search(r"https?://|www\.|\d", text): errors.append(f"templates.txt:{i}: leave links and numbers out (they are ignored when matching)"); continue
            templates.append({"id": f"t{i}", "kind": kind, "lang": lang, "text": text})
    VAULT_IDS = {"fines", "delivery", "bank", "gov", "job", "invest", "family", "prize", "rent", "games", "drugs",
                 "links", "otp", "spoof", "remote", "qr", "social", "voiceclone", "complaint", "visa", "taskjob"}
    top_rows, e = read("top.txt"); errors += e
    top = []
    for i, v, s in top_rows:
        if v not in VAULT_IDS: errors.append(f"top.txt:{i}: unknown scam id: {v}"); continue
        top.append({"id": v, "source": s})
    news = []
    news_path = os.path.join(ROOT, "news.json")
    if os.path.exists(news_path):
        for n in json.load(open(news_path, encoding="utf-8"))[:5]:
            if str(n.get("url", "")).startswith("https://"):
                news.append({k: n.get(k, "") for k in ("title", "url", "image", "source", "ts", "lang", "summary")})
    app_rows, e = read("apps.txt"); errors += e
    bad_apps = []
    for i, v, s in app_rows:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+", v): errors.append(f"apps.txt:{i}: not an Android package name: {v}"); continue
        if v.startswith(("com.android.", "com.google.android.", "ae.shahid.")): errors.append(f"apps.txt:{i}: system or SHAHID app cannot be listed: {v}"); continue
        bad_apps.append({"package": v, "source": s})
    bank_rows, e = read("bank_apps.txt"); errors += e
    bank_apps = []
    for i, v, s in bank_rows:
        pkg, _, sha = v.partition("@")
        pkg, sha = pkg.strip(), sha.strip().replace(":", "").lower()
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+", pkg): errors.append(f"bank_apps.txt:{i}: not an Android package name: {pkg}"); continue
        if sha and not re.fullmatch(r"[0-9a-f]{64}", sha): errors.append(f"bank_apps.txt:{i}: certificate must be a SHA-256 (64 hex characters)"); continue
        bank_apps.append({"package": pkg, "sha256": sha, "source": s})
    # Licensed firms and regulators' warnings (regulators.json is refreshed daily by fetch_regulators.py)
    licensed, firm_warnings, firm_impersonated = [], [], []
    rpath = os.path.join(ROOT, "regulators.json")
    regs = json.load(open(rpath, encoding="utf-8")) if os.path.exists(rpath) else {}
    def ok_url(u): return not u or u.startswith("https://")
    for x in regs.get("licensed", []):
        if 2 <= len(x.get("name", "")) <= 120 and ok_url(x.get("url", "")):
            licensed.append({k: str(x.get(k, ""))[:120] for k in ("name", "reg", "type", "status", "ref", "site", "url")})
    for x in regs.get("warnings", []):
        if 2 <= len(x.get("name", "")) <= 120 and ok_url(x.get("url", "")):
            # Genuine firms whose name scammers misuse go in their own list (older apps ignore it, so they never show it as a warning)
            (firm_impersonated if x.get("kind") == "impersonated" else firm_warnings).append(
                {k: str(x.get(k, ""))[:160] for k in ("name", "reg", "category", "date", "url")})
    # Companies licensed by the Capital Market Authority (former SCA): exported by hand monthly (import_cma_export.py)
    cpath = os.path.join(ROOT, "cma_licensed.json")
    if os.path.exists(cpath):
        cma = json.load(open(cpath, encoding="utf-8"))
        asof = cma.get("exported", "")
        for x in cma.get("items", []):
            name, code = x.get("name", "").strip(), x.get("code", "").strip()
            if not (2 <= len(name) <= 160): continue
            site = re.sub(r"^(https?://)?(www\.)?", "", x.get("website", "").strip().lower()).split("/")[0]
            licensed.append({"name": name[:120], "reg": "CMA", "type": f"CMA licence {code}" + (f", since {x.get('year')}" if x.get("year") else "") + (f" (CMA list of {asof})" if asof else ""),
                             "status": x.get("status", "")[:40], "ref": code[:40], "site": site[:120], "url": cma.get("source", "")})
    wpath = os.path.join(ROOT, "firm_warnings.txt")
    if os.path.exists(wpath):
        for i, raw in enumerate(open(wpath, encoding="utf-8"), 1):
            line = raw.strip()
            if not line or line.startswith("#"): continue
            parts = [p.strip() for p in line.split("|")]
            if len(parts) < 3 or not (2 <= len(parts[0]) <= 120): errors.append(f"firm_warnings.txt:{i}: use  name | regulator | category | https link"); continue
            url = parts[3] if len(parts) > 3 else ""
            if not ok_url(url): errors.append(f"firm_warnings.txt:{i}: link must start with https://"); continue
            firm_warnings.append({"name": parts[0], "reg": parts[1], "category": parts[2], "date": "", "url": url})
    vault = []
    vpath = os.path.join(ROOT, "vault.json")
    if os.path.exists(vpath):
        try:
            for it in json.load(open(vpath, encoding="utf-8"))["items"]:
                if it.get("id") and it.get("cat") in ("type", "method") and all(isinstance(it.get(l), dict) and it[l].get("t") for l in ("en", "ar", "ur")):
                    vault.append(it)
                else: errors.append(f"vault.json: item {it.get('id')} needs id, cat (type/method) and en/ar/ur texts")
            if re.search("[\u064B\u064C\u064D]", json.dumps(vault, ensure_ascii=False)): errors.append("vault.json: Arabic text must not contain tanween")
        except Exception as ex: errors.append(f"vault.json: {ex}")
    contacts = []
    cpath = os.path.join(ROOT, "contacts.json")
    if os.path.exists(cpath):
        for c in json.load(open(cpath, encoding="utf-8"))["items"]:
            if c.get("group") in ("bank", "telecom", "police", "gov", "help") and re.fullmatch(r"\+?\d{3,15}", str(c.get("dial", ""))) and c.get("en"):
                contacts.append({k: c.get(k, "") for k in ("group", "en", "ar", "dial", "show", "site")})
            else: errors.append(f"contacts.json: invalid entry {c.get('en')}")
    app = None
    apk = os.path.join(ROOT, "app", "shahid.apk")
    if os.path.exists(apk):
        import hashlib
        v = json.load(open(os.path.join(ROOT, "app", "version.json"), encoding="utf-8"))
        app = {"versionCode": int(v["versionCode"]), "versionName": v["versionName"],
               "url": "https://raw.githubusercontent.com/wideheart86-hub/Shahid-updates/main/app/shahid.apk",
               "sha256": hashlib.sha256(open(apk, "rb").read()).hexdigest(),
               **{k: v.get(k, "") for k in ("notes_en", "notes_ar", "notes_ur")}}
    site_list = None  # the offline scam-site list (scripts/build_sites.py): phones download it only if its SHA-256 matches
    sites_path = os.path.join(ROOT, "sites.json")
    if os.path.exists(sites_path):
        sj = json.load(open(sites_path, encoding="utf-8"))
        if re.fullmatch(r"[0-9a-f]{64}", str(sj.get("sha256", ""))) and str(sj.get("url", "")).startswith("https://github.com/") \
                and int(sj.get("count", 0)) > 0 and 0 < int(sj.get("bytes", 0)) <= 16_000_000:
            site_list = {k: sj[k] for k in ("url", "sha256", "count", "bytes")}
        else: errors.append("sites.json: invalid")
    feeds_path = os.path.join(ROOT, "feeds.json")
    if os.path.exists(feeds_path):
        mine = {d["domain"] for d in blocked_domains}
        for f in json.load(open(feeds_path, encoding="utf-8"))[:3000]:
            d = str(f.get("domain", ""))
            if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d) and d not in mine and d not in OFFICIAL and not any(d.endswith("." + o) for o in OFFICIAL):
                blocked_domains.append({"domain": d, "source": str(f.get("source", "security feed"))[:80]}); mine.add(d)
    if errors:
        print("\n".join(errors)); sys.exit(1)

    pack_path = os.path.join(ROOT, "pack.json")
    old = json.load(open(pack_path, encoding="utf-8")) if os.path.exists(pack_path) else {"version": 0}
    body = {"blocked_domains": blocked_domains, "phrases": phrase_list, "blocked_numbers": blocked_numbers, "top": top, "news": news, "bad_apps": bad_apps, "bank_apps": bank_apps, "licensed": licensed, "firm_warnings": firm_warnings, "firm_impersonated": firm_impersonated, "vault": vault, "app": app, "contacts": contacts, "sites": site_list, "templates": templates}
    same = all(old.get(k) == v for k, v in body.items())
    if same and os.path.exists(pack_path + ".sig"):
        print("No changes; version stays", old.get("version")); return
    import datetime
    pack = {"version": int(old.get("version", 0)) + 1, "updated": datetime.date.today().isoformat(),
            "note": "SHAHID threat pack (MH Team). Entries can only ADD warnings. Built automatically from numbers.txt, websites.txt and phrases.txt.",
            **body}
    data = json.dumps(pack, ensure_ascii=False, indent=2).encode("utf-8")
    key_pem = os.environ.get("SHAHID_SIGNING_KEY", "").strip()
    if not key_pem:
        print("SHAHID_SIGNING_KEY secret is missing — add it in GitHub: Settings → Secrets and variables → Actions."); sys.exit(1)
    key = serialization.load_pem_private_key(key_pem.encode(), password=None)
    sig = key.sign(data, ec.ECDSA(hashes.SHA256()))
    open(pack_path, "wb").write(data)
    open(pack_path + ".sig", "w").write(base64.b64encode(sig).decode() + "\n")
    print(f"Published version {pack['version']}: {len(blocked_numbers)} numbers, {len(blocked_domains)} websites, {len(phrase_list)} phrases, {len(templates)} templates, {len(top)} top scams, {len(news)} news, {len(bad_apps)} harmful apps, {len(vault)} vault items, app {app and app['versionName']}, scam-site list {site_list and site_list['count']}")

if __name__ == "__main__":
    main()
