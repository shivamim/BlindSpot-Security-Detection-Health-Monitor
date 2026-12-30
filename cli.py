"""Command line interface for repeatable audits and CI gates."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from engine import load_rules, fixture_data, evaluate, load_jsonl, monitor

def demo(profile="degraded",now=None):
    now=now or datetime.now(timezone.utc)
    if profile not in {"healthy","degraded","offline"}: raise ValueError("Unknown profile")
    events=[]
    for e in fixture_data():
        if not e["expected"]: continue
        if profile=="offline" or (profile=="degraded" and e["source"]=="dns"): continue
        e={k:v for k,v in e.items() if k not in {"case","expected"}}
        e["timestamp"]=now.isoformat()
        if profile=="degraded" and e["source"]=="sysmon": e.pop("target_object",None)
        events.append(e)
    return events

def audit(events,hosts=None,now=None):
    rules,errors=load_rules()
    return monitor(events,rules,evaluate(rules,fixture_data()),now=now,expected_hosts=hosts,errors=errors)

def gate(baseline=None):
    rules,errors=load_rules()
    fixtures=fixture_data()
    tests=evaluate(rules,fixtures)
    ids={r["id"] for r in rules}
    orphaned=sorted({r for e in fixtures for r in e["expected"]}-ids)
    failures=[{"id":t["id"],"reason":t["status"]} for t in tests if t["status"]!="pass"]
    metrics={t["id"]:{k:t[k] for k in ("tp","tn","fp","fn")} for t in tests}
    if baseline:
        for rid,old in baseline.items():
            new=metrics.get(rid)
            if not new or new["tp"]<old["tp"] or new["tn"]<old["tn"] or new["fp"]>old["fp"] or new["fn"]>old["fn"]:
                failures.append({"id":rid,"reason":"Regression against baseline"})
    return {"passed":bool(rules) and not (errors or orphaned or failures),"invalid_rules":errors,"orphaned_fixture_ids":orphaned,"failures":failures,"metrics":metrics,"tests":tests}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="command",required=True)
    a=sub.add_parser("audit"); a.add_argument("--events",type=Path); a.add_argument("--host",action="append"); a.add_argument("--profile",choices=["healthy","degraded","offline"],default="degraded")
    a.add_argument("--output",type=Path)
    g=sub.add_parser("gate"); g.add_argument("--baseline",type=Path); g.add_argument("--write-baseline",type=Path)
    args=p.parse_args()
    try:
        if args.command=="gate":
            baseline=json.loads(args.baseline.read_text()) if args.baseline else None
            report=gate(baseline)
            if args.write_baseline and report["passed"]: args.write_baseline.write_text(json.dumps(report["metrics"],indent=2)+"\n")
            print(json.dumps(report,indent=2))
            return 0 if report["passed"] else 1
        events=load_jsonl(args.events.read_text(encoding="utf-8-sig")) if args.events else demo(args.profile)
        result=audit(events,args.host or (["LAB-01"] if not args.events else None))
        payload=json.dumps(result,indent=2)
        if args.output: args.output.write_text(payload+"\n")
        else: print(payload)
        return 0
    except (ValueError,OSError,TypeError) as e:
        p.error(str(e))
if __name__=="__main__": raise SystemExit(main())
