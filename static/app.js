"use strict";
const $=id=>document.getElementById(id);
let current=null;
const node=(tag,value,cls)=>{let x=document.createElement(tag);if(value!==undefined)x.textContent=String(value);if(cls)x.className=cls;return x};
function table(id,values){const body=$(id);body.replaceChildren();for(const row of values){const tr=node("tr");for(const value of row){const td=node("td");td.append(value instanceof Node?value:node("span",value));tr.append(td)}body.append(tr)}}
const badge=s=>node("span",s,"badge "+s);
function ruleLabel(title,detail){let d=node("div",title);d.append(node("small",detail));return d}
function readiness(){if(!current)return;const filter=$("filter").value;table("readiness",current.readiness.filter(r=>filter==="all"||r.status===filter).map(r=>[ruleLabel(r.title,r.host+" · "+r.level),r.source,badge(r.status),r.reasons.join("; ")||"Fresh telemetry and passing tests"]))}
function render(r,mode){current=r;$("mode").textContent=mode;$("download").disabled=false;$("status").textContent="Audit complete · "+new Date(r.as_of).toLocaleString()+" · "+r.events+" events"+(r.future_events?" · "+r.future_events+" future events excluded":"");
const metrics=$("metrics");metrics.replaceChildren();for(const [label,value] of [["Detection readiness",r.health_score===null?"N/A":r.health_score+"%"],["Blocked instances",r.total-r.ready],["Monitored hosts",r.hosts.length],["Passing tests",r.tests.filter(t=>t.status==="pass").length+"/"+r.tests.length]]){let item=node("div",undefined,"metric");item.append(node("span",label),node("strong",value));metrics.append(item)}
table("telemetry",r.telemetry.map(t=>[ruleLabel(t.source,t.host),badge(t.status),t.age_minutes===null?"—":t.age_minutes+" min",t.events]));
const coverage=$("coverage");coverage.replaceChildren();for(const [tag,c] of Object.entries(r.coverage)){let row=node("div",undefined,"barrow"),track=node("div",undefined,"track"),fill=node("div",undefined,"fill");fill.style.width=100*c.ready/c.total+"%";track.append(fill);row.append(node("span",tag.replace("attack.","").toUpperCase()),track,node("span",c.ready+"/"+c.total));coverage.append(row)}
readiness();table("tests",r.tests.map(t=>[t.title,badge(t.status),t.tp,t.fp,t.fn,t.tn]));$("invalid").textContent=r.invalid_rules.map(e=>e.file+": "+e.error).join("; ")}
async function request(url,options,mode){$("status").textContent="Running audit…";$("run").disabled=$("import").disabled=true;try{const res=await fetch(url,options);const data=await res.json();if(!res.ok)throw Error(data.detail||"Request failed");render(data,mode)}catch(e){$("status").textContent="Audit failed: "+e.message}finally{$("run").disabled=$("import").disabled=false}}
$("run").onclick=()=>request("/api/demo/"+$("scenario").value,{},"Synthetic lab");
$("filter").onchange=readiness;
$("import").onclick=async()=>{const f=$("file").files[0];if(!f){$("status").textContent="Choose a normalized JSONL file first.";return}if(f.size>4_500_000){$("status").textContent="File is too large.";return}try{await request("/api/audit",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({jsonl:await f.text(),hosts:$("hosts").value.split(",").map(s=>s.trim()).filter(Boolean)})},"Imported telemetry")}catch(e){$("status").textContent=e.message}};
$("download").onclick=()=>{if(!current)return;const url=URL.createObjectURL(new Blob([JSON.stringify(current,null,2)],{type:"application/json"}));const a=node("a");a.href=url;a.download="blindspot-report.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)};
$("run").click();
