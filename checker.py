import base64
import concurrent.futures
import html
import json
import os
import re
import subprocess
import time
import urllib.request
from urllib.parse import parse_qs, unquote, urlparse

SOURCES = [
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/githubmirror/clean/vless.txt",
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/output/vless.txt",
    "https://raw.githubusercontent.com/mahdi-ashtari1380/V2rayz/main/V2ray-VLESS/TLS",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vless",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
]

TOP_N = 3
MAX_CHECK = 300
WORKERS = 10
BASE_PORT = 20800
MAX_MS = 400  # максимальный пинг в мс


def fetch(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        return urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "ignore")
    except Exception:
        return ""


def clean(line):
    line = html.unescape(line.strip())
    return re.sub(r"\s*\|\s*[\d.]+\s*ms\s*$", "", line).strip()


def is_spam(link):
    upper = link.upper()
    for m in ("TELEGRAM", "WANGCAI", "MARAMBASHI", "PUB", "FREE", "TEST", "CELEGRAM"):
        if m in upper:
            return True
    return False


def build_outbound(link):
    try:
        u = urlparse(link)
        if not u.hostname or not u.username:
            return None
        port = u.port or 443
    except Exception:
        return None

    q = parse_qs(u.query)
    g = lambda k, d="": q.get(k, [d])[0]

    net = g("type", "tcp")
    if net == "splithttp":
        net = "xhttp"
    if net not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade", "raw"):
        return None
    if net == "raw":
        net = "tcp"

    sec = g("security", "none")
    if sec in ("false", ""):
        sec = "none"

    st = {"network": net, "security": sec}

    if sec == "reality":
        pbk = g("pbk")
        if not pbk:
            return None
        st["realitySettings"] = {
            "serverName": g("sni"),
            "fingerprint": g("fp", "chrome") or "chrome",
            "publicKey": pbk,
            "shortId": g("sid"),
            "spiderX": unquote(g("spx", "/")),
        }
    elif sec == "tls":
        tls_set = {
            "serverName": g("sni") or g("host") or u.hostname,
            "fingerprint": g("fp", "chrome") or "chrome",
            "allowInsecure": g("allowInsecure", "0").lower() in ("1", "true")
            or g("insecure", "0").lower() in ("1", "true"),
        }
        alpn = unquote(g("alpn"))
        if alpn:
            tls_set["alpn"] = [a.strip() for a in alpn.split(",") if a.strip()]
        st["tlsSettings"] = tls_set

    path = unquote(g("path", "/"))
    host = g("host") or u.hostname

    if net == "ws":
        st["wsSettings"] = {"path": path, "headers": {"Host": host}}
    elif net == "grpc":
        st["grpcSettings"] = {
            "serviceName": unquote(g("serviceName", "")),
            "multiMode": g("mode") == "multi",
        }
    elif net == "xhttp":
        xhttp_set = {"path": path, "host": host, "mode": g("mode", "auto")}
        extra_raw = unquote(g("extra", ""))
        if extra_raw:
            try:
                xhttp_set["extra"] = json.loads(extra_raw)
            except Exception:
                pass
        st["xhttpSettings"] = xhttp_set
    elif net == "httpupgrade":
        st["httpupgradeSettings"] = {"path": path, "host": host}
    elif net == "tcp" and g("headerType") == "http":
        st["tcpSettings"] = {
            "header": {
                "type": "http",
                "request": {
                    "path": [path],
                    "headers": {"Host": [host]},
                },
            }
        }

    user = {
        "id": unquote(u.username),
        "encryption": g("encryption", "none"),
    }
    flow = g("flow")
    if flow:
        user["flow"] = flow

    return {
        "protocol": "vless",
        "settings": {
            "vnext": [{"address": u.hostname, "port": port, "users": [user]}]
        },
        "streamSettings": st,
    }


def check_worker(args):
    idx, link = args
    ob = build_outbound(link)
    if not ob:
        return None

    port = BASE_PORT + idx
    cfg_file = f"test_{idx}.json"
    cfg = {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks"}],
        "outbounds": [ob],
    }
    with open(cfg_file, "w", encoding="utf-8") as f:
        json.dump(cfg, f)

    p = subprocess.Popen(
        ["./xray", "run", "-c", cfg_file],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        time.sleep(0.6)
        r = subprocess.run(
            [
                "curl",
                "-x",
                f"socks5h://127.0.0.1:{port}",
                "-m",
                "6",
                "-s",
                "-o",
                "/dev/null",
                "-w",
                "%{http_code} %{time_total}",
                "https://www.gstatic.com/generate_204",
            ],
            capture_output=True,
            text=True,
            timeout=9,
        )
        parts = r.stdout.split()
        if r.returncode == 0 and len(parts) == 2 and parts[0] == "204":
            return (float(parts[1]), link)
    except Exception:
        pass
    finally:
        p.terminate()
        try:
            p.wait(timeout=2)
        except Exception:
            p.kill()
        if os.path.exists(cfg_file):
            os.remove(cfg_file)
    return None


def main():
    links, seen = [], set()
    for s in SOURCES:
        for line in fetch(s).splitlines():
            line = clean(line)
            if not line.startswith("vless://"):
                continue
            base = line.split("#", 1)[0]
            if "..." in base:
                continue
            if is_spam(line):
                continue
            try:
                u = urlparse(base)
                key = (u.hostname, u.port or 443, u.username, u.query)
            except Exception:
                continue
            if key not in seen:
                seen.add(key)
                links.append(line)

    print("Найдено уникальных ключей:", len(links))

    good = []
    batch = list(enumerate(links[:MAX_CHECK]))

    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as executor:
        for res in executor.map(check_worker, batch):
            if res is not None:
                t, l = res
                good.append((t, l))
                tag = unquote(l.split("#", 1)[-1]) if "#" in l else "no-tag"
                print(f"OK {t*1000:.0f}ms | {tag[:35]}")

    good.sort(key=lambda x: x[0])
    best = [l for t, l in good[:TOP_N] if t * 1000 <= MAX_MS]
    
    payload = "\n".join(best)
    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write(base64.b64encode(payload.encode()).decode())
    
    print(f"Рабочих найдено: {len(good)}. Сохранено лучших: {len(best)}")


if __name__ == "__main__":
    main()
