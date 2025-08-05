import os
import re
import urllib3
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from firemon_api.core.api import FiremonAPI
import cohere
from functools import lru_cache
import time

# === Disable SSL warnings ===
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# === Templates and Static ===
app = FastAPI(title="FireMon Natural Prompt API with LLM")
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

# === CORS ===
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# === Cohere LLM setup ===
COHERE_API_KEY = os.getenv("COHERE_API_KEY")
cohere_client = cohere.Client(COHERE_API_KEY) if COHERE_API_KEY else None

# === FireMon API config ===
FIREMON_HOST = os.getenv("FIREMON_HOST", "https://116.86.10.122:10001")
FIREMON_USER = os.getenv("FIREMON_USER", "bt")
FIREMON_PASS = os.getenv("FIREMON_PASS", "firemon")

# === Utility ===
def extract_days_from_query(prompt: str, default: int = 90) -> int:
    match = re.search(r'(\d+)\s*days', prompt.lower())
    return int(match.group(1)) if match else default

# === Core Class ===
class FireMonPromptAnalyzer:
    def __init__(self, cohere_client: Optional[cohere.Client] = None):
        self.cohere = cohere_client
        self.firemon = FiremonAPI(host=FIREMON_HOST, verify=False).auth(FIREMON_USER, FIREMON_PASS)

    def prompt_to_siql_llm(self, prompt: str, device_id: int, domain_id: int, days: int) -> Optional[str]:
        siql_examples = self.get_siql_examples()
        user_prompt = f"{siql_examples}\n\nUser: {prompt} (use {days} days if relevant)\nReturn only the SIQL:"
        if not self.cohere:
            return None
        try:
            response = self.cohere.chat(
                model="command-r-plus",
                message=user_prompt,
                temperature=0.3,
                max_tokens=300
            )
            siql = response.text.strip().split('\n')[0]
            siql = siql.replace("<DEVICE_ID>", str(device_id)).replace("<DOMAIN_ID>", str(domain_id))
            siql = re.sub(r"today - \d+ days", f"today - {days} days", siql)
            if "fields(" not in siql:
                siql += " fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
            return siql
        except Exception:
            return None

    def prompt_to_siql_keyword(self, prompt: str, device_id: int, domain_id: int, days: int) -> Optional[str]:
        prompt = prompt.lower()
        ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', prompt)
        if ip_match:
            ip = ip_match.group(0)
            if "across domain" in prompt or "all devices" in prompt:
                return f"device{{id={device_id}}} and rule{{source.name='{ip}'}} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
            return f"device{{id={device_id}}} and rule{{source.name='{ip}'}} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
        if "any to any" in prompt:
            return (
                f"device{{id={device_id}}} AND rule{{ "
                f"(action = 'ACCEPT' or action = 'ACCEPT_DECISIVELY') "
                f"AND (destination.any = true) AND (service.any = true) AND (source.any = true) "
                f"}} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
            )
        if "unused" in prompt:
            return f"device{{id={device_id}}} and rule{{lastuseddate < date('today - {days} days')}} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
        if "pci dss" in prompt:
            return f"device{{id={device_id}}} and device{{id={device_id}}} and assessment{{id='e8cb6666-c20c-4818-b4db-88df98d4070a'}} and device{{sci >= 8}} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
        if "shadowed" in prompt:
            return f"device{{id={device_id}}} and rule{{shadowed=true}} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
        if "redundant" in prompt:
            return f"device{{id={device_id}}} and rule{{redundant=true}} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
        if "database subnet" in prompt:
            return (
                f"device{{id={device_id}}} and device{{id={device_id}}} and rule{{"
                f"source.zone='Untrust' and destination.zone='DB_subnet' and action='ACCEPT'}} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
            )
        if "redundant" in prompt or "shadowed" in prompt:
            ip_match = re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', prompt)
            if ip_match:
                ip = ip_match.group(0).replace('.', '\\.')
                return (
                    f"device{{id={device_id}}} and rule{{redundant=true and source.name='{ip}'}} "
                    f"fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
                )
            else:
                return (
                    f"device{{id={device_id}}} and rule{{shadowed=true and source.name='{ip}'}} "
                    f"fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"
                )
        return None

    def get_siql_examples(self) -> str:
        return """1. All firewall rules from a specific IP
   SIQL: device{id=<DEVICE_ID>} and rule{source.name='192.168.200.40'} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
2. Rules for specific IP across domain
   SIQL: domain{id=<DOMAIN_ID>} and rule{source.name='192.168.200.40'} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
3. ANY service
   SIQL: device{id=<DEVICE_ID>} and rule{service.name='ANY'} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
4. Disabled rules
   SIQL: device{id=<DEVICE_ID>} and rule{enabled=false} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
5. Unused rules (90 days)
   SIQL: device{id=<DEVICE_ID>} and rule{lastuseddate < date('today - 90 days')} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
6. Shadowed rules
   SIQL: device{id=<DEVICE_ID>} and rule{shadowed=true} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
7. Redundant rules
   SIQL: device{id=<DEVICE_ID>} and rule{redundant=true} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
8. Hit count > 1000
   SIQL: device{id=<DEVICE_ID>} and rule{hitcount > 1000} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
9. Rules in last 7 days
   SIQL: device{id=<DEVICE_ID>} and rule{createddate > date('today - 7 days')} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
10. PCI DSS non-compliant
   SIQL: domain{id=<DOMAIN_ID>} and device{id=<DEVICE_ID>} and assessment{id='e8cb6666-c20c-4818-b4db-88df98d4070a'} and device{sci>= 8} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)
11. Untrusted to DB subnet
   SIQL: domain{id=<DOMAIN_ID>} and device{id=<DEVICE_ID>} and rule{source.zone='Untrust' and destination.zone='DB_subnet' and action='ACCEPT'} fields(ruleName, ruleNumber, ruleOrder, position, sources, destinations, services, action)"""
    
    @lru_cache(maxsize=128)
    def analyze_prompt(self, prompt: str, days: int) -> Dict[str, Any]:
        domains = self.firemon.sm.request(key="domain").get()
        if not domains:
            return {"status": "error", "message": "No domains found.", "results": []}
        results = []
        query_valid = False
        for domain in domains:
            domain_id = domain["id"]
            self.firemon.domain_id = domain_id
            devices = self.firemon.sm.devices.all()
            if not devices:
                continue
            for device in devices:
                device_id = device.id
                siql = self.prompt_to_siql_llm(prompt, device_id, domain_id, days)
                if not siql:
                    siql = self.prompt_to_siql_keyword(prompt, device_id, domain_id, days)
                if not siql:
                    continue
                query_valid = True
                try:
                    rules = self.firemon.sm.siql.secrule(siql)
                    rule_list = self.format_rules(rules, device_id)
                    if rule_list:
                        results.append({
                            "device_id": device_id,
                            "device_name": getattr(device, "name", ""),
                            "siql_query": siql,
                            "rule_count": len(rule_list),
                            "rules": rule_list
                        })
                except Exception as e:
                    print(f"Error analyzing device {device_id}: {e}")
                    continue
        if query_valid and not results:
            return {"status": "message", "message": f"No results for '{prompt}'.", "results": []}
        elif not query_valid:
            return {"status": "error", "message": f"Invalid query: '{prompt}'. Please rephrase.", "results": []}
        return {
            "status": "success",
            "message": f"Found {sum(r['rule_count'] for r in results)} matching rules.",
            "results": results
        }

    def format_rules(self, rules: List[Any], device_id: int) -> List[Dict[str, Any]]:
        formatted = []
        for idx, rule in enumerate(rules, start=1):
            raw_action = (
                getattr(rule, "displayAction", None)
                or getattr(rule, "normalizedAction", None)
                or getattr(rule, "ruleAction", None)
                or getattr(rule, "action", "")
            )
            action = raw_action.upper() if raw_action else "UNKNOWN"
            rule_number = (
                getattr(rule, "ruleNumber", None)
                or getattr(rule, "rule_num", None)
                or getattr(rule, "position", None)
                or getattr(rule, "order", None)
                or idx
            )
            formatted.append({
                "device_id": device_id,
                "rule_name": getattr(rule, "ruleName", None),
                "rule_number": rule_number,
                "source": ", ".join([s.get("name", "Any") for s in getattr(rule, "sources", [])]),
                "destination": ", ".join([d.get("name", "Any") for d in getattr(rule, "destinations", [])]),
                "service": ", ".join([srv.get("name", "Any") for srv in getattr(rule, "services", [])]),
                "action": action
            })
        return formatted
    
# === FastAPI Endpoints ===
print("Starting FireMonPromptAnalyzer initialization...")
start = time.time()
analyzer = FireMonPromptAnalyzer(cohere_client=cohere_client)
end = time.time()
print(f"FireMonPromptAnalyzer initialized in {end - start:.2f} seconds")

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

@app.get("/analyze")
def analyze(query: str = Query(..., description="Your natural language prompt")):
    days = extract_days_from_query(query)
    return analyzer.analyze_prompt(prompt=query, days=days)