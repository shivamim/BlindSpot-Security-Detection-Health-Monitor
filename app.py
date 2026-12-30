"""Local-only FastAPI dashboard. Input stays in memory; no external requests."""
from pathlib import Path
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from cli import audit, demo
from engine import load_jsonl

app=FastAPI(title="BlindSpot",version="1.0.0")
ROOT=Path(__file__).resolve().parent
app.mount("/static",StaticFiles(directory=ROOT/"static"),name="static")

@app.get("/",include_in_schema=False)
def index():
    return FileResponse(ROOT/"static/index.html")

@app.get("/api/demo/{profile}")
def demo_report(profile:str):
    try:
        return audit(demo(profile),["LAB-01"])
    except ValueError as e: raise HTTPException(400,str(e))

@app.post("/api/audit")
async def analyze(request:Request):
    # Bound the body before parsing, including chunked requests.
    data=bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data)>5_000_000: raise HTTPException(413,"Maximum request size is 5 MB")
    try:
        import json
        payload=json.loads(data)
        if not isinstance(payload,dict) or not isinstance(payload.get("jsonl"),str):
            raise ValueError("Provide a JSON object with a jsonl string")
        hosts=payload.get("hosts",[])
        if not isinstance(hosts,list) or not all(isinstance(h,str) and h.strip() for h in hosts) or len(hosts)>50:
            raise ValueError("Hosts must be a list of up to 50 nonempty strings")
        events=load_jsonl(payload["jsonl"].lstrip("\ufeff"))
        if len(events)>20000 or len(set(hosts)|{e["host"] for e in events})>50:
            raise ValueError("Maximum 20,000 events and 50 hosts")
        return audit(events,hosts)
    except (ValueError,TypeError,UnicodeError) as e: raise HTTPException(400,str(e))
