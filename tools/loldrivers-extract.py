import json, sys, re, collections
src, out = sys.argv[1], sys.argv[2]
data = json.load(open(src, encoding="utf-8"))
rows = {}
cats = collections.Counter()
def clean(s):
    return re.sub(r"[\t\r\n|]+", " ", str(s or "")).strip()[:80]
for e in data:
    cat = clean(e.get("Category")).lower()
    cat = "malicious" if "malicious" in cat else "vulnerable"
    tags = e.get("Tags") or []
    cves = [c for c in (e.get("CVE") or []) if isinstance(c, str) and c.upper().startswith("CVE-")]
    for s in e.get("KnownVulnerableSamples") or []:
        h = clean(s.get("SHA256")).lower()
        if not re.fullmatch(r"[0-9a-f]{64}", h):
            continue
        name = clean(s.get("OriginalFilename") or s.get("Filename") or (tags[0] if tags else ""))
        if not re.fullmatch(r"[\w .()+\-]{1,60}", name):
            name = clean(tags[0]) if tags and re.fullmatch(r"[\w .()+\-]{1,60}", clean(tags[0])) else ""
        cve = clean(cves[0]) if cves and re.fullmatch(r"CVE-\d{4}-\d{3,7}", clean(cves[0]).upper()) else ""
        if h not in rows:
            rows[h] = (cat, name, cve.upper()); cats[cat] += 1
with open(out, "w", encoding="utf-8", newline="\n") as f:
    for h in sorted(rows):
        f.write("\t".join((h,) + rows[h]) + "\n")
print(len(data), "entries;", len(rows), "hashes;", dict(cats))
