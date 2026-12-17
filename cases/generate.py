"""Generate fictional evidence and initial collection manifests, never rewrite originals in an investigation."""
from pathlib import Path
import json,hashlib
ROOT=Path(__file__).resolve().parent
scenarios=[
("IR-001","Suspected compromised account","win-01","alex",[
("auth","failure","Several failed attempts","192.0.2.10"),
("auth","success","Interactive authentication","192.0.2.10"),
("endpoint","process","New session process",""),
("auth","mfa_review","MFA status unavailable",""),
("network","connect","Outbound web connection","198.51.100.10"),
("analyst","ticket","User did not recognize source","")]),
("IR-002","Suspicious PowerShell activity","win-02","casey",[
("endpoint","process","Office child PowerShell observation",""),
("script","script_log","Script content unavailable",""),
("network","connect","PowerShell connection observed","198.51.100.22"),
("endpoint","file_write","Fictional temp output file",""),
("analyst","ticket","No change record found",""),
("endpoint","process_exit","Observed process exited","")]),
("IR-003","Unauthorized privilege change","linux-01","jordan",[
("auth","success","Authorized account logged in","192.0.2.13"),
("auth","group_change","Account added to sudo group",""),
("fim","modify","Identity group file changed",""),
("auth","sudo","Privilege use observed",""),
("analyst","ticket","Administrator authorization missing",""),
("auth","review","Membership removed in fictional response","")]),
("IR-004","Suspected unauthorized transfer","linux-02","riley",[
("endpoint","file_read","Read synthetic report.csv",""),
("endpoint","process","File transfer tool observed",""),
("network","connect","Connection to documentation-range address","203.0.113.45"),
("network","flow_summary","Outbound 125000 bytes; payload not captured","203.0.113.45"),
("analyst","ticket","Destination ownership unknown",""),
("endpoint","process_exit","Transfer tool exited","")]),
("IR-005","Suspicious email investigation","win-03","morgan",[
("mail","delivery","Fictional message accepted","192.0.2.25"),
("mail","report","Employee reported message",""),
("endpoint","browser","No browser attribution available",""),
("network","dns_query","DNS summary unavailable",""),
("analyst","quarantine_review","Requested mail-team review",""),
("analyst","ticket","No verified credential submission","")])]
def main():
    for ix,(ident,title,host,user,rows) in enumerate(scenarios,1):
        folder=ROOT/ident;folder.mkdir(exist_ok=True)
        evidence=[]
        for source_file,subset in [("endpoint.jsonl",rows[:3]),("followup.jsonl",rows[3:])]:
            offset=0 if source_file=="endpoint.jsonl" else 3
            records=[dict(timestamp=f"2026-01-{ix+10:02}T09:{i+offset:02}:00-05:00",source=s,host=host,user=user,action=a,detail=d,ip=ip)
                     for i,(s,a,d,ip) in enumerate(subset)]
            (folder/source_file).write_text("".join(json.dumps(x,sort_keys=True)+"\n" for x in reversed(records)))
            evidence.append((source_file,"jsonl"))
        if ix==5:
            (folder/"message.eml").write_text("From: alerts@example.invalid\nTo: morgan@example.invalid\nSubject: Fictional account notice\nDate: Thu, 15 Jan 2026 13:59:00 +0000\nContent-Type: text/plain; charset=utf-8\n\nFictional training message. URL: https://account-review.example.invalid/notice\n")
            evidence.append(("message.eml","eml"))
        manifest={"case":ident,"title":title,"collection":"Synthetic fixture generation; no real custody implied",
                  "evidence":[dict(id=f"{ident}-E{i+1:02}",path=name,format=fmt,bytes=(folder/name).stat().st_size,
                      sha256=hashlib.sha256((folder/name).read_bytes()).hexdigest()) for i,(name,fmt) in enumerate(evidence)]}
        (folder/"manifest.json").write_text(json.dumps(manifest,indent=2)+"\n")
if __name__=="__main__":main()
