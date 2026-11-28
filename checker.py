import json, subprocess, time, urllib.request
from urllib.parse import urlparse, parse_qs

SOURCES = [
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/githubmirror/clean/vless.txt",
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/output/vless.txt",
]
TOP_N = 3        # сколько серверов оставить (поставь 1, если хочешь один)
MAX_CHECK = 150
PORT = 10808

def fetch(url):
    try:
        return urllib.request.urlopen(url, timeout=30).read().decode("utf-8", "ignore")
    except Exception:
        return ""

def outbound(link):
    u = urlparse(link.strip())
    q = parse_qs(u.query)
    g = lambda k, d="": q.get(k, [d])[0]
    net = g("type", "tcp")
    if net not in ("tcp", "ws"):
        return None
    sec = g("security", "none")
    st = {"network": net, "security": sec}
    if sec == "reality":
        st["realitySettings"] = {"serverName": g("sni"), "fingerprint": g("fp", "chrome"),
                                 "publicKey": g("pbk"), "shortId": g("sid")}
    elif sec == "tls":
        st["tlsSettings"] = {"serverName": g("sni", u.hostname)}
    if net == "ws":
        st["wsSettings"] = {"path": g("path", "/"), "headers": {"Host": g("host", u.hostname)}}
    return {"protocol": "vless",
            "settings": {"vnext": [{"address": u.hostname, "port": u.port or 443,
                "users": [{"id": u.username, "encryption": "none", "flow": g("flow")}]}]},
            "streamSettings": st}

def check(link):
    ob = outbound(link)
    if not ob:
        return None
    cfg = {"log": {"loglevel": "none"},
           "inbounds": [{"listen": "127.0.0.1", "port": PORT, "protocol": "socks"}],
           "outbounds": [ob]}
    with open("test.json", "w") as f:
        json.dump(cfg, f)
    p = subprocess.Popen(["./xray", "run", "-c", "test.json"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1)
        r = subprocess.run(["curl", "-x", f"socks5h://127.0.0.1:{PORT}", "-m", "6",
                            "-s", "-o", "/dev/null", "-w", "%{time_total}",
                            "https://www.gstatic.com/generate_204"],
                           capture_output=True, text=True, timeout=10)
        if r.returncode == 0:
            return float(r.stdout.strip())
    except Exception:
        pass
    finally:
        p.terminate()
    return None

links, seen = [], set()
for s in SOURCES:
    for l in fetch(s).splitlines():
        l = l.strip()
        if l.startswith("vless://") and l not in seen:
            seen.add(l); links.append(l)
print("Найдено ключей:", len(links))

good = []
for l in links[:MAX_CHECK]:
    t = check(l)
    if t is not None:
        good.append((t, l)); print("OK", round(t, 2))
    if len(good) >= TOP_N * 5:
        break

good.sort()
best = [l for _, l in good[:TOP_N]]
open("sub.txt", "w").write("\n".join(best) + "\n")
print("Оставлено:", len(best))
