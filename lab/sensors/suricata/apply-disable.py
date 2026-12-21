#!/usr/bin/env python3
"""Copy *.rules from IN to OUT, commenting out each SID listed in DISABLE (`<sid>  # reason` per line).
Exits 1 if a listed SID is in no file, so a typo can't silently leave a noisy rule on."""
import re
import sys
from pathlib import Path

src, disable, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
sids = {ln.split("#")[0].strip() for ln in disable.read_text().splitlines()} - {""}
out.mkdir(parents=True, exist_ok=True)
found = set()
for f in sorted(src.glob("*.rules")):
    lines = []
    for ln in f.read_text().splitlines():
        m = re.search(r"\bsid:\s*(\d+)\s*;", ln)
        if m and m.group(1) in sids:
            found.add(m.group(1))  # already off upstream still counts as found
            if not ln.lstrip().startswith("#"):
                ln = "# " + ln
        lines.append(ln)
    (out / f.name).write_text("\n".join(lines) + "\n")
if missing := sorted(sids - found):
    print(f"disable.txt SIDs not found in any rule file: {', '.join(missing)}", file=sys.stderr)
    sys.exit(1)
