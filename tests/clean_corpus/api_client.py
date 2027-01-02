import json, urllib.request
def fetch(url):
    with urllib.request.urlopen(url, timeout=10) as r:
        return json.loads(r.read().decode())
print(fetch("https://api.example.com/status")["ok"])
