"""Read-only evidence verification and deterministic UTC timeline reconstruction."""
from pathlib import Path
from datetime import datetime,timezone
from hashlib import sha256
from email import policy
from email.parser import BytesParser
from urllib.parse import urlsplit
import json,re,ipaddress

def utc(value):
    stamp=datetime.fromisoformat(value.replace("Z","+00:00"))
    if stamp.tzinfo is None:raise ValueError("timestamp must have timezone")
    return stamp.astimezone(timezone.utc).isoformat()

def digest(path):
    h=sha256()
    with path.open("rb") as f:
        for block in iter(lambda:f.read(65536),b""):h.update(block)
    return h.hexdigest()

def verify(case):
    """Verify all manifest paths, size, and SHA256 before any parsing."""
    case=Path(case).resolve()
    manifest=json.loads((case/"manifest.json").read_text())
    seen=set(); verified=[]
    for item in manifest["evidence"]:
        path=(case/item["path"]).resolve()
        if not path.is_relative_to(case) or path in seen or not path.is_file():
            raise ValueError("invalid or duplicate evidence path")
        seen.add(path)
        if path.stat().st_size!=item["bytes"] or digest(path)!=item["sha256"]:
            raise ValueError(f"integrity check failed for {item['path']}")
        verified.append((path,item))
    if not verified:raise ValueError("empty case")
    return manifest,verified

def indicator(value):
    """Return a normalized IP indicator candidate, not a malicious verdict."""
    try:return str(ipaddress.ip_address(value))
    except ValueError:return None

def parse_jsonl(path,evidence_id):
    events=[]
    for n,line in enumerate(path.read_text().splitlines(),1):
        if not line.strip():continue
        row=json.loads(line)
        events.append({"timestamp":utc(row["timestamp"]),"source":row["source"],"host":row.get("host",""),
                       "user":row.get("user",""),"action":row["action"],"detail":row["detail"],
                       "ip":indicator(row.get("ip","")),"evidence":f"{evidence_id}:{n}"})
    return events

def parse_email(path,evidence_id):
    from email.utils import parsedate_to_datetime
    msg=BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    dt=parsedate_to_datetime(str(msg["Date"]))
    if dt.tzinfo is None:raise ValueError("email timestamp lacks zone")
    body=msg.get_body(preferencelist=("plain",))
    text=body.get_content() if body else ""
    domains=[]
    for candidate in re.findall(r"https?://[^\s<>]+",text):
        hostname=urlsplit(candidate).hostname
        if hostname:domains.append(hostname)
    # Parse as inert text only: never fetch links or open attachments.
    return [{"timestamp":utc(dt.isoformat()),"source":"email","host":"","user":str(msg["To"]),
             "action":"message_received","detail":f"From {msg['From']}; subject {msg['Subject']}",
             "ip":None,"domains":sorted(set(domains)),"evidence":evidence_id}]

def analyze(case):
    manifest,evidence=verify(case)
    events=[]
    for path,item in evidence:
        parser={"jsonl":parse_jsonl,"eml":parse_email}.get(item["format"])
        if parser is None:raise ValueError("unsupported evidence format")
        events.extend(parser(path,item["id"]))
    refs=[e["evidence"] for e in events]
    if len(set(refs))!=len(refs):raise ValueError("duplicate evidence references")
    events.sort(key=lambda e:(e["timestamp"],e["evidence"]))
    return {"case":manifest["case"],"title":manifest["title"],"evidence_verified":len(evidence),
            "event_count":len(events),"hosts":sorted({e["host"] for e in events if e["host"]}),
            "users":sorted({e["user"] for e in events if e["user"]}),
            "indicator_candidates":{"ips":sorted({e["ip"] for e in events if e["ip"]}),
                                    "domains":sorted({x for e in events for x in e.get("domains",[])})},
            "timeline":events}
