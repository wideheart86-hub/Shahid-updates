#!/usr/bin/env python3
"""Daily: build the offline scam-site list (sites.bin) that phones download and check on the phone.

No website name ever leaves the phone: the phone downloads the whole list and looks a link up in it.
The list holds a short fingerprint of each website name (the first 5 bytes of its SHA-256), not the names.

Format (big-endian): b"SSL1", int count, byte fingerprint length (5), then the fingerprints, sorted.

Excluded, so popular and official websites are never flagged:
  - website names in the Tranco top 1 million (and their subdomains), except personal sites on shared hosting;
  - the shared hosting platforms themselves, and platforms where pages are told apart only by the path;
  - government, military and university names anywhere; the official UAE websites.

The file is published as the asset "sites.bin" of the release "sites" (outside git history, so the repository does
not grow every day). Only after the upload works is sites.json updated; build_pack.py puts its SHA-256 into the
signed pack, and phones accept the file only if it matches. Never fails the publish: on any error the previous
sites.json stays.
"""
import hashlib, io, json, os, re, struct, subprocess, sys, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fetch_feeds import SECOND_LEVEL, SHARED, OFFICIAL, get, host_of, registrable  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FP_BYTES = 5
MIN_COUNT = 10_000
TAG, ASSET = "sites", "sites.bin"
SOURCES = [
    ("Phishing.Database", "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt"),
    ("OpenPhish", "https://openphish.com/feed.txt"),
]
# Pages here differ only by the path, so a name would flag everyone's pages.
PATH_BASED = {"google.com", "googleusercontent.com", "github.com", "githubusercontent.com", "dropbox.com", "box.com",
              "live.com", "onedrive.com", "medium.com", "typeform.com", "jotform.com", "forms.gle", "t.me", "wa.me",
              "linktr.ee", "telegra.ph", "bit.ly", "tiny.cc", "tinyurl.com", "is.gd", "cutt.ly", "rebrand.ly",
              "shorturl.at", "qrco.de", "s3.amazonaws.com", "translate.goog", "sharepoint.com", "canva.site", "carrd.co",
              "shoutout.wix.com"}  # the platform's own newsletter links
RESTRICTED = re.compile(r"(^|\.)((gov|govt|gouv|gob|go|mil|edu|ac|sch)\.[a-z]{2}|gov|mil|edu|int)$")


def fingerprint(host):
    return hashlib.sha256(host.encode("ascii")).digest()[:FP_BYTES]


def clean(line):
    h = host_of(line)
    if not h:
        return None
    h = h.lower().strip(".")
    if h.startswith("www."):
        h = h[4:]
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", h) or re.fullmatch(r"[0-9.]+", h):
        return None
    return h


def keep(h, popular):
    d = registrable(h)
    p = h.split(".")
    if not d or RESTRICTED.search(h) or (len(p) == 2 and p[0] in SECOND_LEVEL):  # never a bare ending like "com.br"
        return False
    if d in OFFICIAL or any(h == o or h.endswith("." + o) for o in OFFICIAL):
        return False
    if d in PATH_BASED or any(h == p or h.endswith("." + p) for p in PATH_BASED):
        return False
    if d in SHARED:
        return h != d and h not in popular  # someone's own site on shared hosting, never the platform itself
    return d not in popular


def build(lines_by_source, popular):
    hosts = set()
    for name, lines in lines_by_source:
        n = 0
        for line in lines:
            h = clean(line)
            if h and keep(h, popular) and h not in hosts:
                hosts.add(h)
                n += 1
        print(f"{name}: {n} websites")
    fps = sorted({fingerprint(h) for h in hosts})
    return b"SSL1" + struct.pack(">iB", len(fps), FP_BYTES) + b"".join(fps), len(fps)


def upload(path):
    """Replace the release asset. Returns True when the new file is published."""
    if not os.environ.get("GH_TOKEN"):
        print("GH_TOKEN missing; sites.bin not published")
        return False
    if subprocess.run(["gh", "release", "view", TAG], capture_output=True).returncode != 0:
        subprocess.run(["gh", "release", "create", TAG, "--title", "Offline scam-site list",
                        "--notes", "Updated daily by the workflow. Phones check its SHA-256 against the signed pack."],
                       check=True)
    subprocess.run(["gh", "release", "upload", TAG, path + "#" + ASSET, "--clobber"], check=True)
    return True


def main():
    try:
        z = zipfile.ZipFile(io.BytesIO(get("https://tranco-list.eu/top-1m.csv.zip")))
        popular = {l.split(",")[1].strip() for l in z.read(z.namelist()[0]).decode().splitlines() if "," in l}
    except Exception as e:
        print("Popular-sites list unavailable, keeping the previous scam-site list:", e)
        return
    if len(popular) < 500_000:
        print("Popular-sites list too short, keeping the previous scam-site list")
        return
    got = []
    for name, url in SOURCES:
        try:
            got.append((name, get(url, 200_000_000).decode("utf-8", "ignore").splitlines()))
        except Exception as e:
            print("source failed:", name, e, file=sys.stderr)
    data, count = build(got, popular)
    if count < MIN_COUNT:
        print(f"Only {count} websites; keeping the previous scam-site list")
        return
    sha = hashlib.sha256(data).hexdigest()
    meta_path = os.path.join(ROOT, "sites.json")
    old = json.load(open(meta_path)) if os.path.exists(meta_path) else {}
    if old.get("sha256") == sha:
        print("Scam-site list unchanged:", count)
        return
    out = os.path.join(ROOT, ASSET)
    open(out, "wb").write(data)
    try:
        if not upload(out):
            return
    except Exception as e:
        print("Upload failed, keeping the previous scam-site list:", e)
        return
    repo = os.environ.get("GITHUB_REPOSITORY", "wideheart86-hub/Shahid-updates")
    json.dump({"url": f"https://github.com/{repo}/releases/download/{TAG}/{ASSET}", "sha256": sha, "count": count,
               "bytes": len(data)}, open(meta_path, "w"), indent=1)
    print(f"sites.bin: {count} websites, {len(data)} bytes, sha256 {sha}")


if __name__ == "__main__":
    main()
