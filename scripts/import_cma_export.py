#!/usr/bin/env python3
"""Imports the Capital Market Authority's (former SCA) licensed-companies export into cma_licensed.json.

The CMA website blocks automated downloads, so MH Team downloads the list by hand about once a month:
  https://www.uaecma.gov.ae/en/open-data/licensed-companies.aspx  ->  "Export" (exported-data.xls)
then runs:  python3 scripts/import_cma_export.py exported-data.xls
The export is an HTML table (code, name, status, website, year). Pushing cma_licensed.json publishes it.
"""
import html.parser, json, os, re, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

class Table(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(); self.rows, self.row, self.cell = [], None, None
    def handle_starttag(self, tag, attrs):
        if tag == "tr": self.row = []
        elif tag in ("td", "th") and self.row is not None: self.cell = ""
    def handle_endtag(self, tag):
        if tag in ("td", "th") and self.cell is not None: self.row.append(re.sub(r"\s+", " ", self.cell).strip()); self.cell = None
        elif tag == "tr" and self.row is not None: self.rows.append(self.row); self.row = None
    def handle_data(self, data):
        if self.cell is not None: self.cell += data

def main(path):
    t = Table(); t.feed(open(path, encoding="utf-8", errors="replace").read())
    if not t.rows: sys.exit("No table found in the export")
    head = [h.lower() for h in t.rows[0]]
    need = ["code", "name", "status", "website", "year"]
    if any(h not in head for h in need): sys.exit(f"Unexpected columns {head}; expected {need}")
    items = []
    for r in t.rows[1:]:
        if len(r) < len(head): continue
        x = dict(zip(head, r))
        if not re.fullmatch(r"[A-Z]{1,4}-\d{3,10}", x["code"]) or not (2 <= len(x["name"]) <= 160): continue
        items.append({k: x[k][:160] for k in need})
    if len(items) < 50: sys.exit(f"Only {len(items)} companies found: not importing a list that looks incomplete")
    out = {"exported": time.strftime("%Y-%m-%d"), "source": "https://www.uaecma.gov.ae/en/open-data/licensed-companies.aspx", "items": items}
    json.dump(out, open(os.path.join(ROOT, "cma_licensed.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    print(f"Imported {len(items)} CMA-licensed companies")

if __name__ == "__main__":
    if len(sys.argv) != 2: sys.exit(__doc__)
    main(sys.argv[1])
