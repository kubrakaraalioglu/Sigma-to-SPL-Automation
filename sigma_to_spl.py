import requests, time, csv, yaml
import xml.etree.ElementTree as ET
from urllib.parse import urlencode
from requests.auth import HTTPBasicAuth

# Splunk connection info (you can enter your info)
SPLUNK_HOST = "https://192.168.1.27:8089"
USERNAME = "*****"
PASSWORD = "*********"

# Simple keyword → SPL fragment mapping
KEYWORD_MAP = {
    "CopyFromScreen": '"CopyFromScreen"',
    "System.Windows.Forms": '"System.Windows.Forms"',
    "System.Drawing.Bitmap": '"System.Drawing.Bitmap"',
    "System.IO.MemoryStream": '"System.IO.MemoryStream"',
    "ImageCodecInfo": '"ImageCodecInfo"',
    "GetImageEncoders": '"GetImageEncoders"',
    "ToBase64String": '"ToBase64String"',
    "ZnVuY3Rpb24 gR2V0LU9iamVjdGl2ZQ": '"ZnVuY3Rpb24 gR2V0LU9iamVjdGl2ZQ"'
}

def sigma_to_spl(rule):
    """Sigma rule → SPL query çevirici"""
    logsource = rule.get("logsource", {})
    if logsource.get("service") == "Microsoft-Windows-PowerShell/Operational":
        base = 'index=powershell EventCode=4104 '
    elif logsource.get("category") == "process_creation":
        base = '(index=sysmon EventCode=1 OR index=winevent EventCode=4688) '
    else:
        base = 'index=* '

    det = rule.get("detection", {})
    terms = []
    for k, v in det.items():
        if k.startswith("sel"):
            msg = v.get("ScriptBlockText|contains") or v.get("CommandLine|contains")
            if isinstance(msg, list):
                for term in msg:
                    terms.append(KEYWORD_MAP.get(term, f'"{term}"'))
            elif isinstance(msg, str):
                terms.append(KEYWORD_MAP.get(msg, f'"{msg}"'))

    condition = " AND ".join([t for t in terms if t])
    spl = f'{base}{condition} | table _time host UserID ComputerName EventCode CommandLine Message'
    return spl

def splunk_login():
    """Splunk REST API login (with XML parsing)"""
    r = requests.post(
        f"{SPLUNK_HOST}/services/auth/login",
        data={"username": USERNAME, "password": PASSWORD},
        verify=False
    )
    r.raise_for_status()
    # XML cevaptan sessionKey çek
    root = ET.fromstring(r.text)
    session_key = root.findtext("./sessionKey")
    return session_key

def run_search(session_key, spl):
    """SPL query’yi çalıştırma ve ham çıktıyı bastırma"""
    data = {
        "search": f"search {spl}",
        "exec_mode": "blocking",
        "output_mode": "json"
    }
    r = requests.post(
        f"{SPLUNK_HOST}/services/search/jobs/export",
        headers={"Authorization": f"Splunk {session_key}"},
        data=data,
        verify=False
    )
    r.raise_for_status()
    print("\nDEBUG RAW RESPONSE:\n", r.text[:1000], "\n--- END OF RESPONSE ---")  # İlk 1000 karakterini göster
    try:
        return r.json()
    except:
        return {}

def save_csv(rows, filename):
    """Sonuçları CSV’ye kaydetme"""
    if not rows:
        return
    keys = sorted({k for row in rows for k in row.get('result', {}).keys()})
    with open(filename, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=keys)
        w.writeheader()
        for row in rows:
            w.writerow(row.get('result', {}))

if __name__ == "__main__":
    session = splunk_login()
    with open("rules.yaml", "r", encoding="utf-8") as f:
        rules = list(yaml.safe_load_all(f))

    for rule in rules:
        spl = sigma_to_spl(rule)
        print("\n[Running SPL]\n", spl)
        res = run_search(session, spl)
        entries = res.get('results') or res.get('messages') or []
        if entries:
            print(f"Results: {len(entries)}")
            save_csv(entries, f"{rule.get('id','rule')}.csv")
        else:
            print("No hits (veya JSON parse edilemedi)")
