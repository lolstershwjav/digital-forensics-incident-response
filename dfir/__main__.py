"""Verify all case manifests and create timelines plus a reviewer dashboard."""
import argparse,json
from pathlib import Path
from html import escape
from .core import analyze

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--cases",type=Path,default=Path("cases"))
    p.add_argument("--output",type=Path,default=Path("out"))
    args=p.parse_args()
    cases=[analyze(d) for d in sorted(args.cases.iterdir()) if d.is_dir()]
    if not cases:raise ValueError("no cases")
    args.output.mkdir(parents=True,exist_ok=True)
    for case in cases:
        (args.output/f"{case['case']}.json").write_text(json.dumps(case,indent=2)+"\n")
    summary={"cases":len(cases),"evidence_files_verified":sum(c["evidence_verified"] for c in cases),
             "timeline_events":sum(c["event_count"] for c in cases)}
    (args.output/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
    sections=[]
    for c in cases:
        rows="".join("<tr>"+"".join(f"<td>{escape(str(e[k]))}</td>" for k in ("timestamp","source","host","user","action","detail","evidence"))+"</tr>" for e in c["timeline"])
        sections.append(f"<h2>{escape(c['case'])} | {escape(c['title'])}</h2><p>{c['evidence_verified']} verified evidence files · {c['event_count']} events</p><table><tr><th>UTC</th><th>Source</th><th>Host</th><th>User</th><th>Action</th><th>Detail</th><th>Evidence</th></tr>{rows}</table>")
    (args.output/"dashboard.html").write_text(f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>DFIR casebook</title><style>body{{font:15px system-ui;color:#173047;background:#f4f7fa;margin:0}}header{{background:#16324b;color:white;padding:32px}}main{{padding:26px}}table{{border-collapse:collapse;width:100%;background:white}}td,th{{border-bottom:1px solid #dce5ee;padding:10px;text-align:left;vertical-align:top}}th{{background:#e5edf4}}h2{{margin-top:32px}}</style><header><h1>Digital forensics | Incident casebook</h1><p>Fictional evidence · SHA-256 verification · Normalized UTC timelines</p><p>{summary['cases']} cases · {summary['evidence_files_verified']} verified files · {summary['timeline_events']} events</p></header><main>{''.join(sections)}</main></html>""")
    print(json.dumps(summary,indent=2))
if __name__=="__main__":main()
