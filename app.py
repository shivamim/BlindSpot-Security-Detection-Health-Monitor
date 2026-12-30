"""Stateless, bounded and demo-safe web API for BlindSpot."""
import hmac
import json
import os
from pathlib import Path
from uuid import uuid4
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from cli import audit, demo, gate
from engine import load_jsonl, load_rules, ROOT

VERSION = "2.0.0"
MAX_BODY = 3_000_000
MAX_EVENTS = 10000
MAX_HOSTS = 25
app=FastAPI(title="BlindSpot",version=VERSION,docs_url=None,redoc_url=None,openapi_url=None)

def hosted():
    return bool(os.getenv("VERCEL") or os.getenv("BLINDSPOT_ENV")=="production")

def token():
    value=os.getenv("BLINDSPOT_AUDIT_TOKEN","").strip()
    return value if len(value)>=32 else None

@app.middleware("http")
async def secure_headers(request, call_next):
    request_id=uuid4().hex
    try:
        response=await call_next(request)
    except Exception:
        # Never return raw exception or request payload to clients.
        response=JSONResponse({"detail":"Internal audit failure","request_id":request_id},status_code=500)
    response.headers["X-Request-ID"]=request_id
    response.headers["X-Content-Type-Options"]="nosniff"
    response.headers["X-Frame-Options"]="DENY"
    response.headers["Referrer-Policy"]="no-referrer"
    response.headers["Permissions-Policy"]="camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"]="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    response.headers["Cache-Control"]="no-store"
    if hosted(): response.headers["Strict-Transport-Security"]="max-age=31536000"
    return response

app.mount("/static",StaticFiles(directory=ROOT/"static"),name="static")

@app.get("/",include_in_schema=False)
def index():
    return FileResponse(ROOT/"static/index.html")

@app.get("/api/health")
def health():
    rules,errors=load_rules()
    ready=bool(rules) and not errors and (ROOT/"data/fixtures.jsonl").is_file()
    return JSONResponse({"status":"ok" if ready else "degraded","version":VERSION,"rule_count":len(rules)},status_code=200 if ready else 503)

@app.get("/api/config")
def configuration():
    return {"version":VERSION,"hosted":hosted(),"import_mode":"token" if token() else "disabled" if hosted() else "local","max_body":MAX_BODY,"max_events":MAX_EVENTS,"max_hosts":MAX_HOSTS}

@app.get("/api/demo/{profile}")
def demo_report(profile:str):
    if profile not in {"healthy","degraded","offline"}: raise HTTPException(404,"Unknown demo scenario")
    result=audit(demo(profile),["LAB-01"])
    return {**result,"mode":"synthetic","profile":profile}

@app.get("/api/rules")
def rules_catalog():
    rules,errors=load_rules()
    return {"rules":rules,"errors":errors}

@app.get("/api/regression")
def regression():
    baseline=json.loads((ROOT/"data/baseline.json").read_text())
    return gate(baseline)

def require_import(request):
    secret=token()
    if hosted() and not secret: raise HTTPException(403,"Hosted imports are disabled. Use the synthetic lab or configure an audit token.")
    if secret:
        supplied=request.headers.get("authorization","")
        if not hmac.compare_digest(supplied.encode(),("Bearer "+secret).encode()):
            raise HTTPException(401,"Valid audit token required",headers={"WWW-Authenticate":"Bearer"})
    if request.headers.get("sec-fetch-site")=="cross-site":
        raise HTTPException(403,"Cross-site import is disabled")

def process_payload(raw):
    try:
        payload=json.loads(raw)
        if not isinstance(payload,dict) or set(payload)-{"jsonl","hosts"} or not isinstance(payload.get("jsonl"),str):
            raise ValueError("Provide jsonl and optional hosts")
        hosts=payload.get("hosts",[])
        if not isinstance(hosts,list) or len(hosts)>MAX_HOSTS or not all(isinstance(h,str) and 0<len(h.strip())<=128 for h in hosts):
            raise ValueError("Invalid expected host list")
        hosts=[h.strip() for h in hosts]
        try:
            events=load_jsonl(payload["jsonl"].lstrip("\ufeff"),limit=MAX_EVENTS)
        except ValueError as exc:
            # Return line number only, not potentially sensitive raw field contents.
            import re
            line=re.match(r"Line (\d+):",str(exc))
            raise ValueError(f"Invalid event on line {line.group(1)}" if line else "Invalid or excessive event records") from None
        if len(set(hosts)|{e["host"] for e in events})>MAX_HOSTS:
            raise ValueError(f"Maximum {MAX_HOSTS} hosts")
        result=audit(events,hosts)
        # Raw events are never returned or stored. Host labels and field names appear in the summary.
        return {**result,"mode":"imported"}
    except (ValueError,TypeError,UnicodeError,RecursionError) as exc:
        raise HTTPException(400,str(exc)) from None

@app.post("/api/audit")
async def analyze(request:Request):
    require_import(request)
    if request.headers.get("content-type","").split(";")[0].lower()!="application/json":
        raise HTTPException(415,"Expected application/json")
    length=request.headers.get("content-length")
    if length is not None:
        try: size=int(length)
        except ValueError: raise HTTPException(400,"Invalid Content-Length")
        if size<0 or size>MAX_BODY: raise HTTPException(413,"Request exceeds 3 MB")
    data=bytearray()
    async for chunk in request.stream():
        if len(data)+len(chunk)>MAX_BODY: raise HTTPException(413,"Request exceeds 3 MB")
        data.extend(chunk)
    return await run_in_threadpool(process_payload,bytes(data))
