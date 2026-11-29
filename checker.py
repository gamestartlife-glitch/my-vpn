import base64
import concurrent.futures
import html
import json
import os
import random
import re
import socket
import statistics
import subprocess
import time
import urllib.request
from urllib.parse import parse_qs, quote, unquote, urlparse

SOURCES = [
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/githubmirror/clean/vless.txt",
    "https://raw.githubusercontent.com/kort0881/vpn-vless-configs-russia/main/output/vless.txt",
    "https://raw.githubusercontent.com/mahdi-ashtari1380/V2rayz/main/V2ray-VLESS/TLS",
    "https://raw.githubusercontent.com/yebekhe/TelegramV2rayCollector/main/sub/normal/vless",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
]

MAX_CHECK = 1500   # сколько ключей проверять максимум
WORKERS = 30
BASE_PORT = 20800
MAX_MS = 400       # максимальный пинг в мс
REQUIRED = ["NL", "DE"]  # обязательные страны (Нидерланды, Германия)
EXCLUDE = {"US"}   # страны, которые не нужны (с раннера GitHub они кажутся быстрыми)
MAX_TOTAL = None   # лимит серверов в подписке; None = без лимита, брать все быстрые
RECHECK_ROUNDS = 0  # сколько раз перепроверять отобранные серверы (0 = выключить)
RECHECK_DELAY = 20  # пауза перед каждой перепроверкой, сек
PREFER_RU_SNI = False   # серверы с русским SNI (.ru и т.п.) идут в списке первыми
ONLY_RU_SNI = False    # True = в подписку только серверы с русским SNI (меньше, но чаще рабочие)
RU_SNI_WORDS = ("yandex", "vk.com", "vkontakte", "mail.ru", "sber", "gosuslugi", "avito",
                "ozon", "wildberries", "2gis", "rutube", "kinopoisk", "okcdn", "userapi")

def flag_of(cc):
    """Флаг-эмодзи для любого двухбуквенного кода страны (NL -> 🇳🇱); для '??' — глобус."""
    if len(cc) == 2 and cc.isalpha() and cc.isupper():
        return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in cc)
    return "🌐"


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


def wait_port(port, timeout=4.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def curl_proxy(port, url, repeat=1, timeout=8):
    """Один процесс curl, одно соединение (keep-alive), repeat запросов подряд.
    Возвращает (тело первого ответа, [время каждого запроса в сек])."""
    out_file = f"body_{port}.txt"
    cmd = [
        "curl", "-x", f"socks5h://127.0.0.1:{port}", "-m", str(timeout), "-s",
        "-o", out_file, "-w", "%{http_code} %{time_total}\n",
    ]
    for i in range(repeat):
        if i:
            cmd.append("--next")
            cmd += ["-x", f"socks5h://127.0.0.1:{port}", "-m", str(timeout), "-s",
                    "-o", "/dev/null", "-w", "%{http_code} %{time_total}\n"]
        cmd.append(url)
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout * repeat + 2)
        body = open(out_file, encoding="utf-8", errors="ignore").read() if os.path.exists(out_file) else ""
    except Exception:
        return "", []
    finally:
        if os.path.exists(out_file):
            os.remove(out_file)
    times = []
    for ln in r.stdout.splitlines():
        p = ln.split()
        if len(p) == 2 and p[0] == "200":
            times.append(float(p[1]))
    return body, times


def check_worker(args):
    """Возвращает (пинг_мс, страна, ссылка) или None."""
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

    p = subprocess.Popen(["./xray", "run", "-c", cfg_file],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        if not wait_port(port):
            return None
        # Cloudflare trace: тот же запрос даёт и страну выходного IP (loc=NL),
        # и пинг. 4 запроса в одном соединении: первый прогревает туннель
        # (TCP+TLS+REALITY), остальные меряют чистый RTT через сервер.
        body, times = curl_proxy(port, "https://www.cloudflare.com/cdn-cgi/trace", repeat=4)
        if len(times) < 3:
            return None
        m = re.search(r"^loc=([A-Z]{2})", body, re.M)
        country = m.group(1) if m else "??"
        ping_ms = statistics.median(times[1:]) * 1000
        return (ping_ms, country, link)
    except Exception:
        return None
    finally:
        p.terminate()
        try:
            p.wait(timeout=2)
        except Exception:
            p.kill()
        if os.path.exists(cfg_file):
            os.remove(cfg_file)


def ru_sni(link):
    """True, если SNI/host сервера — русский домен (.ru, .su, .рф) или известный российский сервис."""
    try:
        q = parse_qs(urlparse(link).query)
        name = (q.get("sni") or q.get("host") or [""])[0].lower().strip(".")
    except Exception:
        return False
    return bool(name) and (name.endswith((".ru", ".su", ".рф", ".xn--p1ai"))
                           or any(w in name for w in RU_SNI_WORDS))


def sort_key(g):
    return (not ru_sni(g[2]) if PREFER_RU_SNI else False, g[0])


def rename(link, country, ping_ms):
    base = link.split("#", 1)[0]
    return f"{base}#{quote(f'{flag_of(country)} {country} {ping_ms:.0f}ms')}"


def recheck(cands):
    """Оставляет только серверы, которые отвечают каждый раз: если на перепроверке
    сервер ответил (пусть с другим пингом, лучше или хуже) — он остаётся, если не ответил
    совсем — убирается. Пинг в названии берётся из первой проверки."""
    for rnd in range(1, RECHECK_ROUNDS + 1):
        if not cands:
            break
        time.sleep(RECHECK_DELAY)
        batch = [(i, c[2]) for i, c in enumerate(cands)]
        kept = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as executor:
            for old, res in zip(cands, executor.map(check_worker, batch)):
                if res is not None and res[1] == old[1]:
                    kept.append(old)
        print(f"Перепроверка {rnd}/{RECHECK_ROUNDS}: осталось {len(kept)} из {len(cands)}")
        cands = kept
    return cands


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
    random.shuffle(links)  # чтобы не проверять всегда одни и те же первые ключи

    good = []
    batch = list(enumerate(links[:MAX_CHECK]))
    with concurrent.futures.ThreadPoolExecutor(max_workers=WORKERS) as executor:
        for res in executor.map(check_worker, batch):
            if res is not None:
                good.append(res)
                print(f"OK {res[0]:.0f}ms {res[1]}")

    good.sort(key=lambda x: x[0])
    fast = [g for g in good if g[0] <= MAX_MS]
    print(f"Рабочих: {len(good)}, из них <= {MAX_MS}ms: {len(fast)}")

    first_pass = [g for g in fast if g[1] not in EXCLUDE]
    fast = recheck(first_pass) if RECHECK_ROUNDS else first_pass

    for cc in REQUIRED:
        if not any(g[1] == cc for g in fast):
            # стабильных нет: берём лучший из первой проверки, чтобы страна не пропала
            spare = [g for g in first_pass if g[1] == cc]
            if spare:
                fast.append(spare[0])
                print(f"ВНИМАНИЕ: нет стабильного сервера {cc}, взят лучший из первой проверки")
            else:
                print(f"ВНИМАНИЕ: нет рабочего сервера {cc} с пингом <= {MAX_MS}ms")

    if ONLY_RU_SNI:
        ru = [g for g in fast if ru_sni(g[2])]
        print(f"С русским SNI: {len(ru)} из {len(fast)}")
        for cc in REQUIRED:  # обязательные страны не теряем
            if not any(g[1] == cc for g in ru):
                spare = [g for g in fast if g[1] == cc]
                if spare:
                    ru.append(spare[0])
                    print(f"ВНИМАНИЕ: нет {cc} с русским SNI, взят лучший обычный")
        fast = ru
    fast.sort(key=sort_key)

    best = fast  # без исключённых стран; русский SNI первым (если включено), дальше по пингу
    if MAX_TOTAL:
        # при лимите обязательные страны всегда попадают в подписку
        must = [next(g for g in fast if g[1] == cc) for cc in REQUIRED
                if any(g[1] == cc for g in fast)]
        rest = [g for g in fast if g not in must]
        best = must + rest[:max(0, MAX_TOTAL - len(must))]

    if not best:
        print("Ничего не найдено — оставляю прошлый sub.txt без изменений")
        return

    best.sort(key=sort_key)
    payload = "\n".join(rename(l, c, t) for t, c, l in best)
    with open("sub.txt", "w", encoding="utf-8") as f:
        f.write(base64.b64encode(payload.encode()).decode())
    print("Сохранено:", ", ".join(f"{c} {t:.0f}ms" for t, c, _ in best))


if __name__ == "__main__":
    main()
    
