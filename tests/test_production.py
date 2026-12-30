import json
import os
import unittest
from unittest.mock import patch
from datetime import datetime, timezone
from fastapi.testclient import TestClient
from app import app,MAX_BODY
from cli import audit,demo
from engine import normalize, load_jsonl, monitor, load_rules, fixture_data, evaluate

TOKEN="a"*32

class ProductionTests(unittest.TestCase):
    def setUp(self):
        self.client=TestClient(app)

    def test_public_demo_hosted(self):
        with patch.dict(os.environ,{"VERCEL":"1","BLINDSPOT_AUDIT_TOKEN":""}):
            self.assertEqual(self.client.get("/api/config").json()["import_mode"],"disabled")
            self.assertEqual(self.client.get("/api/demo/degraded").status_code,200)
            self.assertEqual(self.client.post("/api/audit",json={"jsonl":"","hosts":["LAB"]}).status_code,403)

    def test_private_import_hosted(self):
        with patch.dict(os.environ,{"VERCEL":"1","BLINDSPOT_AUDIT_TOKEN":TOKEN}):
            body={"jsonl":"","hosts":["LAB"]}
            self.assertEqual(self.client.get("/api/config").json()["import_mode"],"token")
            self.assertEqual(self.client.post("/api/audit",json=body).status_code,401)
            self.assertEqual(self.client.post("/api/audit",json=body,headers={"Authorization":"Bearer wrong"}).status_code,401)
            r=self.client.post("/api/audit",json=body,headers={"Authorization":"Bearer "+TOKEN})
            self.assertEqual(r.status_code,200)
            self.assertEqual(r.json()["mode"],"imported")
            self.assertEqual(r.json()["health_score"],0)
            self.assertNotIn(TOKEN,self.client.get("/api/config").text)

    def test_weak_token_fails_closed(self):
        with patch.dict(os.environ,{"VERCEL":"1","BLINDSPOT_AUDIT_TOKEN":"short"}):
            self.assertEqual(self.client.post("/api/audit",json={"jsonl":""}).status_code,403)

    def test_security_headers(self):
        with patch.dict(os.environ,{"VERCEL":"1"}):
            for path in ("/","/api/demo/healthy","/unknown","/static/app.js"):
                r=self.client.get(path)
                self.assertEqual(r.headers["cache-control"],"no-store")
                self.assertEqual(r.headers["x-content-type-options"],"nosniff")
                self.assertIn("frame-ancestors 'none'",r.headers["content-security-policy"])
                self.assertIn("strict-transport-security",r.headers)

    def test_content_type_and_cross_site(self):
        with patch.dict(os.environ,{"VERCEL":"","BLINDSPOT_ENV":"","BLINDSPOT_AUDIT_TOKEN":""}):
            self.assertEqual(self.client.post("/api/audit",content="hello").status_code,415)
            self.assertEqual(self.client.post("/api/audit",json={"jsonl":""},headers={"Sec-Fetch-Site":"cross-site"}).status_code,403)

    def test_body_limit(self):
        with patch.dict(os.environ,{"VERCEL":"","BLINDSPOT_ENV":"","BLINDSPOT_AUDIT_TOKEN":""}):
            r=self.client.post("/api/audit",content=b"x"*(MAX_BODY+1),headers={"content-type":"application/json"})
            self.assertEqual(r.status_code,413)

    def test_safe_errors(self):
        with patch.dict(os.environ,{"VERCEL":"","BLINDSPOT_ENV":"","BLINDSPOT_AUDIT_TOKEN":""}):
            r=self.client.post("/api/audit",json={"jsonl":json.dumps({"timestamp":"2025-01-01T00:00:00Z","host":"a","source":"secret-data","event_id":1})})
            self.assertEqual(r.status_code,400)
            self.assertNotIn("secret-data",r.text)

    def test_catalog_and_health(self):
        self.assertEqual(self.client.get("/api/health").json()["status"],"ok")
        self.assertEqual(len(self.client.get("/api/rules").json()["rules"]),15)
        self.assertTrue(self.client.get("/api/regression").json()["passed"])

    def test_gap_evidence(self):
        r=self.client.get("/api/demo/degraded").json()
        self.assertEqual(len(r["gaps"]),2)
        self.assertEqual(r["schema_version"],"2.0")
        self.assertTrue(all("action" in g for g in r["gaps"]))
        self.assertEqual(sum(x["status"]=="blocked" for x in r["readiness"]),2)

    def test_malformed_events(self):
        for text in ('{"timestamp":"2025-01-01T00:00:00Z","host":"a","source":"security","event_id":1,"foo":{}}',
                     '{"timestamp":"2025-01-01T00:00:00Z","host":"a","source":"security","event_id":1,"foo":NaN}'):
            with self.assertRaises(ValueError): load_jsonl(text)

    def test_event_limit(self):
        e=json.dumps({"timestamp":"2025-01-01T00:00:00Z","host":"a","source":"security","event_id":1})
        with self.assertRaises(ValueError): load_jsonl(e+"\n"+e,limit=1)

    def test_required_fields_cooccur(self):
        now=datetime.now(timezone.utc)
        rule=load_rules()[0][0]
        rule["detection"]["selection"]["extra"]="value"
        a={"timestamp":now.isoformat(),"host":"LAB","source":"security","event_id":4625,"logon_type":2}
        b={**a,"extra":"value"};del b["logon_type"]
        r=monitor([a,b],[rule],[{"id":rule["id"],"status":"pass"}],now=now)
        self.assertEqual(r["ready"],0)
        self.assertIn("co-occur",r["readiness"][0]["reasons"][0])

if __name__=="__main__":unittest.main()
