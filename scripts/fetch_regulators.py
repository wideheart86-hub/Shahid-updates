#!/usr/bin/env python3
"""Fetches UAE financial regulators' public lists into regulators.json (run daily by the publish workflow).

Sources (public pages, plain HTTP, no logins and no access controls bypassed):
  - VARA (Dubai virtual assets): licensed firms register, from the site's public page-data files.
  - ADGM FSRA (Abu Dhabi): regulatory alerts about unlicensed firms and investment scams.
Regulators whose sites block automated access (CMA, DFSA, Central Bank) are linked from the app instead,
and warnings from them can be added by hand in firm_warnings.txt.
If a source fails, its previous entries in regulators.json are kept, so a bad day never empties the list.
"""
import json, os, re, sys, time, urllib.request, html

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "regulators.json")
UA = {"User-Agent": "SHAHID-threat-updates/1.0 (+https://github.com/wideheart86-hub/Shahid-updates)"}

def get(url, timeout=40):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")

def clean(s):
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", s or ""))).strip()

def host(url):
    m = re.match(r"https?://([^/]+)", (url or "").strip().lower())
    h = m.group(1) if m else ""
    return h[4:] if h.startswith("www.") else h

def vara():
    base = "https://www.vara.ae"
    page = json.loads(get(base + "/page-data/en/licenses-and-register/public-register/page-data.json"))
    for h in page.get("staticQueryHashes", []):
        d = json.loads(get(f"{base}/page-data/sq/d/{h}.json")).get("data", {}).get("umbraco", {})
        reg = d.get("allVaraRegistry")
        if not reg: continue
        out, seen = [], set()
        for it in reg.get("items", []):
            name = re.sub(r"\s*\(\d+\)\s*$", "", clean(it.get("name")))  # "Firm FZE (1)": a page copy, not part of the name
            if not name or name.lower() in seen: continue
            seen.add(name.lower())
            out.append({"name": name, "reg": "VARA", "type": clean(it.get("licenseType")),
                        "status": clean(it.get("vARAStatus")), "ref": clean(it.get("varaReferenceNumber") or it.get("vASPReference")),
                        "site": host(it.get("registryWebsite")),
                        "url": base + "/en/licenses-and-register/public-register/" + (it.get("url", "").rstrip("/").split("/")[-1]) + "/"})
        if len(out) >= 10: return out
    raise RuntimeError("VARA register not found")

def adgm():
    url = "https://www.adgm.com/operating-in-adgm/additional-obligations-of-financial-services-entities/enforcement/regulatory-alerts"
    s = get(url)
    out, seen = [], set()
    for arr in re.findall(r'RegulatoryAlertItem\["\w+"\]\s*=\s*RegulatoryAlertItem\["\w+"\]\s*\|\|\s*(\[.*?\]);', s, re.S):
        for it in json.loads(arr):
            name = clean(it.get("Company"))
            if not name or name.upper() in ("N/A", "NA", "-") or len(name) < 3: continue
            if name.lower().startswith(("fake ", "unknown")): continue  # describes a scam, not a firm name
            # A company number in brackets is not part of the name
            name = re.sub(r"\s*\(\d+\)\s*$", "", name)
            key = name.lower()
            if key in seen: continue
            seen.add(key)
            try: date = time.strftime("%Y-%m-%d", time.strptime(clean(it.get("Date")), "%d %b %Y"))
            except Exception: date = ""
            link = it.get("ActionLink") or ""
            category = clean(it.get("Category"))
            about = (clean(it.get("Title")) + " " + link).lower()
            # A "Clarification" is not a warning against the firm named: it may be the victim of fake websites using its
            # name (shown as "scammers are pretending to be..."), or a notice that it stopped operating (left out).
            kind = "warning"
            if not category or "clarification" in category.lower():
                if re.search(r"misus|impersonat|unauthori[sz]ed[- ]domain|fake[- ](website|domain|account)|clone", about): kind = "impersonated"
                else: continue
            out.append({"name": name, "reg": "ADGM", "category": category or "Regulatory alert", "date": date, "kind": kind,
                        "url": ("https://www.adgm.com" + link) if link.startswith("/") else link})
    if len(out) < 5: raise RuntimeError("ADGM alerts not found")
    return out

def main():
    old = json.load(open(OUT, encoding="utf-8")) if os.path.exists(OUT) else {"licensed": [], "warnings": []}
    data = {"licensed": [], "warnings": []}
    for key, fn, src in (("licensed", vara, "VARA"), ("warnings", adgm, "ADGM")):
        try:
            data[key] += fn()
            print(f"{src}: {len([x for x in data[key] if x['reg'] == src])} entries")
        except Exception as e:
            kept = [x for x in old.get(key, []) if x.get("reg") == src]
            data[key] += kept
            print(f"{src}: fetch failed ({e}); kept {len(kept)} previous entries", file=sys.stderr)
    if data == {k: old.get(k) for k in data}:
        print("No changes"); return
    data["updated"] = time.strftime("%Y-%m-%d")
    json.dump(data, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    open(OUT, "a").write("\n")

if __name__ == "__main__":
    main()
