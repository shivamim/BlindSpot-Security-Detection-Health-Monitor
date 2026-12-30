import copy
import json
import tempfile
import unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from engine import *
from cli import audit,demo,gate
from fastapi.testclient import TestClient
from app import app

NOW=datetime(2025,1,1,tzinfo=timezone.utc)

class EngineTests(unittest.TestCase):
    def setUp(self):
        self.rules,self.errors=load_rules()
        self.fixtures=fixture_data()
    def test_rule_suite(self):
        self.assertEqual(len(self.rules),15)
        self.assertFalse(self.errors)
        self.assertTrue(all(t["status"]=="pass" for t in evaluate(self.rules,self.fixtures)))
    def test_profiles(self):
        for profile,score in [("healthy",100),("degraded",86.7),("offline",0)]:
            with self.subTest(profile=profile):
                r=audit(demo(profile,NOW),["LAB-01"],NOW)
                self.assertEqual(r["health_score"],score)
    def test_multi_host(self):
        r=audit(demo("healthy",NOW),["LAB-01","LAB-02"],NOW)
        self.assertEqual(r["health_score"],50)
    def test_stale_and_future(self):
        e=demo("healthy",NOW)
        for event in e:
            event["timestamp"]=(NOW-timedelta(hours=1)).isoformat()
        e[0]["timestamp"]=(NOW+timedelta(hours=1)).isoformat()
        r=audit(e,["LAB-01"],NOW)
        self.assertEqual(r["health_score"],0)
        self.assertEqual(r["future_events"],1)
        self.assertIn("stale",{t["status"] for t in r["telemetry"]})
    def test_fields_missing(self):
        r=audit(demo("degraded",NOW),["LAB-01"],NOW)
        self.assertTrue(any("target_object" in " ".join(x["reasons"]) for x in r["readiness"]))
    def test_negative_and_positive(self):
        rule=self.rules[0]
        e=copy.deepcopy(self.fixtures[0])
        self.assertTrue(matches(rule,e))
        e["logon_type"]=3
        self.assertFalse(matches(rule,e))
    def test_regression(self):
        r=copy.deepcopy(self.rules[0]);r["detection"]["selection"]["logon_type"]=99
        result=evaluate([r],self.fixtures)[0]
        self.assertEqual(result["status"],"fail")
        self.assertEqual(result["fn"],1)
    def test_no_cases_not_pass(self):
        self.assertEqual(evaluate([self.rules[0]],[])[0]["status"],"untested")
    def test_invalid_rule(self):
        r=copy.deepcopy(self.rules[0]);r["detection"]["condition"]="unsupported"
        with self.assertRaises(ValueError): validate_rule(r)
    def test_duplicate_and_invalid_files(self):
        from yaml import safe_dump
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            (p/"a.yml").write_text(safe_dump(self.rules[0]))
            (p/"b.yml").write_text(safe_dump(self.rules[0]))
            (p/"c.yml").write_text("invalid: [")
            rules,errors=load_rules(p)
            self.assertEqual((len(rules),len(errors)),(1,2))
    def test_timestamp_invalid(self):
        with self.assertRaises(ValueError): load_jsonl('{"host":"lab","source":"security","timestamp":"2025-01-01","event_id":1}')
    def test_empty_requires_host(self):
        with self.assertRaises(ValueError): audit([],now=NOW)
    def test_baseline(self):
        base=json.loads((ROOT/"data/baseline.json").read_text())
        self.assertTrue(gate(base)["passed"])
        base[next(iter(base))]["tp"]=999
        self.assertFalse(gate(base)["passed"])

class APITests(unittest.TestCase):
    def setUp(self): self.client=TestClient(app)
    def test_page(self): self.assertEqual(self.client.get("/").status_code,200)
    def test_demo(self):
        self.assertEqual(self.client.get("/api/demo/healthy").json()["health_score"],100)
        self.assertEqual(self.client.get("/api/demo/unknown").status_code,400)
    def test_import(self):
        events=demo("healthy")
        response=self.client.post("/api/audit",json={"jsonl":"\n".join(json.dumps(e) for e in events),"hosts":["LAB-01"]})
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json()["health_score"],100)
    def test_bad_input(self):
        self.assertEqual(self.client.post("/api/audit",json={"jsonl":"bad"}).status_code,400)
        self.assertEqual(self.client.post("/api/audit",json={"jsonl":"","hosts":[None]}).status_code,400)
    def test_empty_import(self):
        r=self.client.post("/api/audit",json={"jsonl":"","hosts":["LAB-01"]})
        self.assertEqual(r.json()["health_score"],0)

if __name__=="__main__": unittest.main()
