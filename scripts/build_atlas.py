#!/usr/bin/env python3
"""Generate ATLAS.md from skills/outage-hunter/patterns.json. Run from anywhere."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "skills" / "outage-hunter" / "patterns.json"
OUT = ROOT / "ATLAS.md"

CLASS_NAMES = {
    "data": "Databases and data", "time": "Time and dates", "cpu": "CPU", "destructive": "Destructive operations",
    "load": "Load, retries and timeouts", "resource": "Memory, disk and connections", "deploy": "Deploys and config",
    "config": "Deploys and config", "resilience": "Queues and workers", "correctness": "Batch jobs",
}


def render() -> str:
    data = json.loads(DATA.read_text())
    pats = data["patterns"]
    incidents = [i for p in pats for i in p["incidents"]]
    urls = {i["url"] for i in incidents}
    n_bug = len({i["url"] for i in incidents if i.get("kind") == "bug report"})
    n_pm = len(urls) - n_bug
    orgs = sorted({i["org"] for i in incidents if i.get("kind") != "bug report"})
    auto = [p for p in pats if p["detector"] == "auto"]
    out = []
    out.append("# The Outage Atlas")
    out.append("")
    out.append(f"{len(pats)} failure patterns from {n_pm} public postmortems and {n_bug} public bug report, from {len(orgs)} organizations. "
               f"{len(auto)} patterns have an automatic detector in `outagehunt`; the rest are review checklists the skill applies by reading code.")
    out.append("")
    out.append("Every incident links to the organization's own write-up (or an archived copy). Summaries are adapted from "
               "Dan Luu's [list of public postmortems](https://github.com/danluu/post-mortems). "
               "*Related* marks an incident in the same failure class whose source does not show the exact code shape the detector looks for. "
               "This file is generated from `skills/outage-hunter/patterns.json` by `scripts/build_atlas.py`.")
    out.append("")
    out.append("| Pattern | Detector | Real outages |")
    out.append("|---|---|---|")
    for p in pats:
        det = "scanner" if p["detector"] == "auto" else "review"
        incs = ", ".join(f"[{i['org']}{' ' + i['date'] if i.get('date') else ''}]({i['url']})" + (" *(related)*" if i.get("relation") == "related" else "")
                         for i in p["incidents"])
        out.append(f"| [{p['title']}](#{p['id']}) | {det} | {incs} |")
    out.append("")
    seen_class = None
    for p in sorted(pats, key=lambda p: (CLASS_NAMES.get(p["class"], p["class"]), p["detector"] != "auto")):
        cname = CLASS_NAMES.get(p["class"], p["class"])
        if cname != seen_class:
            out.append(f"## {cname}")
            out.append("")
            seen_class = cname
        out.append(f"### {p['title']}")
        out.append(f'<a id="{p["id"]}"></a>')
        out.append("")
        det = "Automatic (`outagehunt`)" if p["detector"] == "auto" else "Review checklist (the skill reads the code)"
        out.append(f"**ID** `{p['id']}` · **Severity** {p['severity']} · **Detector** {det}")
        out.append("")
        out.append(f"**What goes wrong.** {p['mechanism']}")
        out.append("")
        out.append(f"**What to look for.** {p['look_for']}")
        out.append("")
        out.append(f"**Fix.** {p['fix']}")
        out.append("")
        out.append("**Where it happened**")
        out.append("")
        for i in p["incidents"]:
            date = f", {i['date']}" if i.get("date") else ""
            rel = " *(related)*" if i.get("relation") == "related" else ""
            out.append(f"- [{i['org']}{date}]({i['url']}){rel}: {i['summary']}")
        out.append("")
    out.append("---")
    out.append("")
    out.append("Thanks to Dan Luu's [list of postmortems](https://github.com/danluu/post-mortems), where every incident here was found. "
               "Know a public postmortem with a code-level root cause? Open a pull request that adds it to `patterns.json` with a link.")
    out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    OUT.write_text(render())
    print(f"wrote {OUT}")
