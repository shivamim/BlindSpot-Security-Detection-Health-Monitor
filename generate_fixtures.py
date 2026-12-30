"""Create the original, labeled synthetic lab data and restricted Sigma rules."""
from pathlib import Path
import json
import uuid
import yaml
R=Path(__file__).resolve().parent
# Each rule tests an observable record, not proof of compromise.
SPECS=[
("Failed interactive sign-in","security",4625,"logon_type",2,3,"t1110","medium"),
("New local user","security",4720,"__none__",None,None,"t1136.001","medium"),
("Local administrators membership change","security",4732,"group_sid","S-1-5-32-544","S-1-5-32-545","t1098","high"),
("Security audit log cleared","security",1102,"__none__",None,None,"t1070.001","high"),
("Audit policy changed","security",4719,"__none__",None,None,"t1562.002","medium"),
("Scheduled task created","security",4698,"__none__",None,None,"t1053.005","medium"),
("Remote interactive sign-in","security",4624,"logon_type",10,2,"t1021.001","medium"),
("Service installed","security",4697,"__none__",None,None,"t1543.003","medium"),
("PowerShell process observed","sysmon",1,"image|endswith","powershell.exe","notepad.exe","t1059.001","low"),
("Remote desktop network connection","sysmon",3,"destination_port",3389,443,"t1021.001","medium"),
("Sysmon service stopped","sysmon",4,"state","Stopped","Started","t1562.001","high"),
("Run key registry modification","sysmon",13,"target_object|endswith","CurrentVersion/Run","CurrentVersion/Other","t1547.001","medium"),
("PowerShell script logging observed","powershell",4104,"__none__",None,None,"t1059.001","low"),
("PowerShell engine stopped","powershell",403,"__none__",None,None,"t1562.002","medium"),
("DNS query to lab test domain","dns",22,"query_name","test.invalid","example.org","t1071.004","low"),
]
def main():
    events=[]
    for i,(title,source,eid,field,positive,negative,tech,level) in enumerate(SPECS,1):
        rid=str(uuid.uuid5(uuid.NAMESPACE_DNS,f"blindspot-rule-{i}"))
        selection={"event_id":eid}
        if field!="__none__": selection[field]=positive
        rule={"title":title,"id":rid,"status":"experimental","description":"Lab signal; requires analyst context and environment-specific tuning.","author":"BlindSpot","logsource":{"product":"windows","service":source},"detection":{"selection":selection,"condition":"selection"},"falsepositives":["Legitimate administrative activity or expected application behavior"],"level":level,"tags":[f"attack.{tech}"]}
        (R/"rules"/f"{i:02}.yml").write_text(yaml.safe_dump(rule,sort_keys=False))
        for match in (True,False):
            e={"case":f"{i:02}-{'match' if match else 'nonmatch'}","timestamp":"2025-01-01T00:00:00Z","host":"LAB-01","source":source,"event_id":eid if match or field!="__none__" else 9999,"expected":[rid] if match else []}
            if field!="__none__":e[field.split("|")[0]]=positive if match else negative
            events.append(e)
    (R/"data/fixtures.jsonl").write_text("".join(json.dumps(e)+"\n" for e in events))
if __name__=="__main__":main()
