"""Small, deliberately strict Sigma subset and detection health evaluation."""
from __future__ import annotations
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
import json
import re
import yaml

ROOT = Path(__file__).resolve().parent
SOURCES = {
    "security": {"max_age": 30, "description": "Windows Security"},
    "sysmon": {"max_age": 15, "description": "Sysmon Operational"},
    "powershell": {"max_age": 30, "description": "PowerShell Operational"},
    "dns": {"max_age": 15, "description": "DNS telemetry"},
}
OPS = {"exact", "contains", "startswith", "endswith"}

def parse_time(value):
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("Timestamp must contain a timezone")
    return dt.astimezone(timezone.utc)

def normalize(event):
    if not isinstance(event, dict):
        raise ValueError("Event must be an object")
    for field in ("timestamp", "host", "source", "event_id"):
        if field not in event:
            raise ValueError(f"Missing event field: {field}")
    if not all(isinstance(event[k], str) and event[k].strip() for k in ("timestamp", "host", "source")):
        raise ValueError("timestamp, host and source must be nonempty strings")
    if event["source"] not in SOURCES:
        raise ValueError(f"Unsupported source: {event['source']}")
    if len(event["host"]) > 128 or len(event["timestamp"]) > 64 or len(event) > 40:
        raise ValueError("Event exceeds field limits")
    parse_time(event["timestamp"])
    if isinstance(event["event_id"], bool) or not re.fullmatch(r"[0-9]{1,10}", str(event["event_id"])):
        raise ValueError("event_id must be numeric")
    if int(event["event_id"]) > 2147483647:
        raise ValueError("event_id out of range")
    for key, value in event.items():
        if not isinstance(key, str) or len(key)>100:
            raise ValueError("Invalid field name")
        if key not in {"expected", "case"} and type(value) not in (str, int, bool, float, type(None)):
            raise ValueError("Event fields must be scalar")
        if isinstance(value, str) and len(value)>4096:
            raise ValueError("Event field exceeds character limit")
    return {**event, "host":event["host"].strip(), "event_id": int(event["event_id"])}

def load_jsonl(text, limit=20000):
    result = []
    for i,line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if len(result)>=limit:
            raise ValueError(f"Maximum {limit} events")
        if len(line)>32768:
            raise ValueError(f"Line {i}: record too large")
        try:
            result.append(normalize(json.loads(line, parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Non-finite value")))))
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValueError(f"Line {i}: {exc}") from exc
    return result

def load_rules(directory=ROOT/"rules"):
    rules, errors, seen = [], [], set()
    for f in sorted(Path(directory).glob("*.yml")):
        try:
            rule = yaml.safe_load(f.read_text(encoding="utf-8"))
            validate_rule(rule)
            if rule["id"] in seen:
                raise ValueError("Duplicate rule ID")
            seen.add(rule["id"])
            rules.append(rule)
        except (ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError) as exc:
            errors.append({"file": f.name, "error": str(exc)})
    return rules, errors

def validate_rule(rule):
    if not isinstance(rule, dict):
        raise ValueError("Expected rule mapping")
    for k in ("id", "title", "logsource", "detection", "level", "tags"):
        if k not in rule:
            raise ValueError(f"Missing {k}")
    if not isinstance(rule["id"], str) or not rule["id"]:
        raise ValueError("Invalid rule ID")
    if not isinstance(rule["title"], str) or not rule["title"]:
        raise ValueError("Invalid title")
    if rule["level"] not in {"low","medium","high","critical"}:
        raise ValueError("Invalid severity")
    if not isinstance(rule["tags"], list) or not all(isinstance(t,str) for t in rule["tags"]):
        raise ValueError("Invalid tags")
    if not isinstance(rule["logsource"], dict) or rule["logsource"].get("product") != "windows" or rule["logsource"].get("service") not in SOURCES:
        raise ValueError("Unsupported logsource")
    detection = rule["detection"]
    if not isinstance(detection, dict) or set(detection) != {"selection", "condition"} or detection["condition"] != "selection":
        raise ValueError("Only a single selection condition is supported")
    selection = detection["selection"]
    if not isinstance(selection, dict) or not selection:
        raise ValueError("Selection must be nonempty mapping")
    for key,val in selection.items():
        if not isinstance(key,str):
            raise ValueError("Invalid field")
        parts = key.split("|")
        if len(parts)>2 or not parts[0] or (len(parts)==2 and parts[1] not in OPS):
            raise ValueError(f"Unsupported modifier: {key}")
        values = val if isinstance(val,list) else [val]
        if not values or not all(type(v) in (str,int,bool) for v in values):
            raise ValueError(f"Unsupported values: {key}")
        if len(parts)==2 and parts[1] != "exact" and not all(isinstance(v,str) for v in values):
            raise ValueError("Text modifiers require strings")
        if any(isinstance(v,str) and ("*" in v or "?" in v or "\\" in v) for v in values):
            raise ValueError("Wildcards and escapes are not supported; use explicit modifiers")

def match_value(actual, expected, op):
    if actual is None:
        return False
    if op == "exact":
        if isinstance(actual,str) and isinstance(expected,str):
            return actual.casefold() == expected.casefold()
        return type(actual) is type(expected) and actual == expected
    if not isinstance(actual,str):
        return False
    a,b = actual.casefold(), expected.casefold()
    return {"contains":lambda: b in a, "startswith":lambda:a.startswith(b), "endswith":lambda:a.endswith(b)}[op]()

def matches(rule,event):
    if event["source"] != rule["logsource"]["service"]:
        return False
    for field,expected in rule["detection"]["selection"].items():
        name, _, op = field.partition("|")
        if not any(match_value(event.get(name), v, op or "exact") for v in (expected if isinstance(expected,list) else [expected])):
            return False
    return True

def fields_for(rule):
    return sorted({k.split("|")[0] for k in rule["detection"]["selection"]})

def evaluate(rules, fixtures):
    results = []
    for rule in rules:
        counts = Counter()
        failed = []
        for event in fixtures:
            if event["source"] != rule["logsource"]["service"]:
                continue
            want = rule["id"] in event["expected"]
            got = matches(rule,event)
            counts["tp" if want and got else "fn" if want else "fp" if got else "tn"] += 1
            if want != got:
                failed.append({"case":event["case"],"expected":want,"actual":got})
        tp,fp,fn,tn = (counts[k] for k in ("tp","fp","fn","tn"))
        status = "untested" if tp+fn == 0 or tn+fp == 0 else "fail" if fp or fn else "pass"
        results.append({"id":rule["id"],"title":rule["title"],"status":status,"tp":tp,"fp":fp,"fn":fn,"tn":tn,
                        "precision":round(tp/(tp+fp),3) if tp+fp else None,
                        "recall":round(tp/(tp+fn),3) if tp+fn else None,"failures":failed})
    return results

def fixture_data():
    fixtures=load_jsonl((ROOT/"data/fixtures.jsonl").read_text())
    for e in fixtures:
        if not isinstance(e.get("expected"),list) or not all(isinstance(x,str) for x in e["expected"]) or not isinstance(e.get("case"),str):
            raise ValueError("Fixtures require expected rule IDs and case names")
    return fixtures

def monitor(events, rules, tests, now=None, expected_hosts=None, errors=None):
    now = now or datetime.now(timezone.utc)
    errors = errors or []
    events = [normalize(e) for e in events]
    # Reject future events rather than treating them as fresh.
    valid = [(e,parse_time(e["timestamp"])) for e in events]
    valid = [(e,t) for e,t in valid if t<=now]
    grouped = defaultdict(list)
    for e,t in valid: grouped[(e["host"],e["source"])].append((e,t))
    hosts = sorted(set(expected_hosts or []) | {e["host"] for e in events})
    if not hosts:
        raise ValueError("Specify an expected host when no events are available")
    telemetry, readiness = [], []
    testmap = {t["id"]: t for t in tests}
    for host in hosts:
        by_source = {}
        for source,config in SOURCES.items():
            selected = grouped[(host,source)]
            latest = max((t for _,t in selected), default=None)
            age = (now-latest).total_seconds()/60 if latest else None
            state = "missing" if age is None else "stale" if age > config["max_age"] else "healthy"
            recent = [e for e,t in selected if now-t <= timedelta(minutes=config["max_age"])]
            fields = sorted({k for e in recent for k,v in e.items() if v is not None and v != ""})
            row = {"host":host,"source":source,"status":state,"age_minutes":round(age,1) if age is not None else None,"events":len(selected),"recent_events":len(recent),"threshold_minutes":config["max_age"],"last_seen":latest.isoformat() if latest else None,"fields":fields}
            telemetry.append(row)
            by_source[source] = (row,recent)
        for rule in rules:
            source = rule["logsource"]["service"]
            row,recent = by_source[source]
            selection = rule["detection"]["selection"]
            ids = selection.get("event_id")
            relevant = [e for e in recent if ids is None or e["event_id"] in (ids if isinstance(ids,list) else [ids])]
            required=set(fields_for(rule))
            # At least one individual event must supply all required fields.
            complete = [e for e in relevant if all(e.get(k) is not None and e.get(k)!="" for k in required)]
            missing_fields = sorted(required - {k for e in relevant for k,v in e.items() if v is not None and v != ""})
            hit_count=sum(matches(rule,e) for e in complete)
            test = testmap.get(rule["id"],{}).get("status","untested")
            reasons = []
            if row["status"] != "healthy": reasons.append(f"Source {row['status']}")
            elif not relevant: reasons.append("No recent events of required type")
            elif missing_fields: reasons.append("Required fields not observed: "+", ".join(missing_fields))
            elif not complete: reasons.append("Required fields never co-occur in an event")
            if test != "pass": reasons.append(f"Fixture tests: {test}")
            readiness.append({"host":host,"id":rule["id"],"title":rule["title"],"source":source,"level":rule["level"],"status":"blocked" if reasons else "ready","reasons":reasons,"tags":rule["tags"],"required_fields":sorted(required),"observed_events":len(relevant),"complete_events":len(complete),"signal_matches":hit_count,"test_status":test})
    ready = sum(r["status"]=="ready" for r in readiness)
    total = len(readiness)+len(errors)*len(hosts)
    coverage = {}
    for r in readiness:
        for tag in r["tags"]:
            if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?",tag):
                rec = coverage.setdefault(tag,{"ready":0,"total":0})
                rec["total"]+=1
                rec["ready"]+=r["status"]=="ready"
    gaps=[]
    for r in readiness:
        if r["status"]=="blocked":
            gaps.append({"host":r["host"],"rule_id":r["id"],"title":r["title"],"severity":r["level"],"source":r["source"],"reason":"; ".join(r["reasons"]),
                         "action":"Verify collector and log delivery" if any("Source " in x for x in r["reasons"]) else "Check event schema and logging configuration" if any("event" in x.lower() or "field" in x.lower() for x in r["reasons"]) else "Review and rerun rule fixtures"})
    rank={"critical":0,"high":1,"medium":2,"low":3}
    gaps.sort(key=lambda x:(rank[x["severity"]],x["host"],x["title"]))
    return {"schema_version":"2.0","gaps":gaps,"as_of":now.isoformat(),"events":len(events),"future_events":len(events)-len(valid),"hosts":hosts,
            "health_score":round(100*ready/total,1) if total else None,"ready":ready,"total":total,
            "telemetry":telemetry,"readiness":readiness,"tests":tests,"invalid_rules":errors,"coverage":coverage}
