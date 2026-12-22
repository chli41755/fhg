#!/usr/bin/env python3
"""Fetch public free node subscriptions, filter alive nodes, grade exit-IP
purity (A/B/C) and generate a Clash/Mihomo config.

The test machine is not in China, so measured latency is never used to rank
or cut nodes: we only filter aliveness, exit region and purity, keep enough
candidates per region, and let the phone's url-test groups rank by speed.

Only benign test requests go through the proxies: generate_204 delay checks,
ip-api.com exit lookup, and an unauthenticated OpenAI models request
(401 = region reachable).
"""
import concurrent.futures
import copy
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta
from pathlib import Path

import requests
import yaml

ROOT = Path(__file__).resolve().parent
MIHOMO_URL = ("https://github.com/MetaCubeX/mihomo/releases/download/"
              "v1.19.35/mihomo-linux-amd64-compatible-v1.19.35.gz")
MIXED_PORT = int(os.environ.get("MIXED_PORT", "17890"))
CTRL_PORT = int(os.environ.get("CTRL_PORT", "19090"))
CTRL = f"http://127.0.0.1:{CTRL_PORT}"
PROXY = {"http": f"http://127.0.0.1:{MIXED_PORT}",
         "https": f"http://127.0.0.1:{MIXED_PORT}"}

# (name, url) — order is preference when trimming; lemonnova is tested from
# inside China (Hangzhou), so it wins ties.
SOURCES = [
    ("lemonnova", "https://raw.githubusercontent.com/lemonnova/free-clash-nodes/main/sub/nodes.yaml"),
    ("f0rc3run", "https://raw.githubusercontent.com/F0rc3Run/F0rc3Run/refs/heads/main/Best-Results/clash.yaml"),
    ("free18", "https://raw.githubusercontent.com/free18/v2ray/main/c.yaml"),
    ("jiedianshouce", "https://jiedianshouce.com/free-nodes/latest.yaml"),
    ("shaoyouvip", "https://raw.githubusercontent.com/shaoyouvip/free/refs/heads/main/all.yaml"),
    ("xrayvip", "https://www.xrayvip.com/free.yaml"),
    ("vless-app", "https://sod2.psjch.xyz/yaml/free.yaml"),
    ("zhuhaiuk", "https://raw.githubusercontent.com/zhuhaiuk/free-nodes/main/clash_config.yaml"),
    ("haiwanai", "https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.yaml"),
    ("passionsu", "https://raw.githubusercontent.com/passionsu-su/free-nodes/main/clashmi/clashmi.yaml"),
    ("awesome-vpn", "https://raw.githubusercontent.com/awesome-vpn/awesome-vpn/master/clash.yaml"),
    ("proxypool", "https://proxypool.link/clash/proxies"),
    ("clashfree", "https://clashfree.cc/sub/clash.yaml"),
    ("freenode", "https://freenode.biz/api/featured?format=clash"),
]

REGION_PATTERNS = [
    ("HK", r"香港|🇭🇰|\bHK\b|Hong Kong"),
    ("TW", r"台湾|台灣|🇹🇼|\bTW\b|Taiwan"),
    ("SG", r"新加坡|🇸🇬|\bSG\b|Singapore"),
    ("JP", r"日本|🇯🇵|\bJP\b|Japan"),
    ("US", r"美国|美國|🇺🇸|\bUS\b|United States|America"),
    ("KR", r"韩国|韓國|🇰🇷|\bKR\b|Korea"),
    ("GB", r"英国|英國|🇬🇧|\bGB\b|\bUK\b|United Kingdom"),
    ("DE", r"德国|德國|🇩🇪|\bDE\b|Germany"),
    ("NL", r"荷兰|荷蘭|🇳🇱|\bNL\b|Netherlands"),
    ("CA", r"加拿大|🇨🇦|\bCA\b|Canada"),
    ("AU", r"澳大利亚|澳洲|🇦🇺|\bAU\b|Australia"),
]
REGION_LABEL = {"US": "🇺🇸美国", "SG": "🇸🇬新加坡", "JP": "🇯🇵日本",
                "TW": "🇹🇼台湾", "HK": "🇭🇰香港", "KR": "🇰🇷韩国",
                "GB": "🇬🇧英国", "DE": "🇩🇪德国", "NL": "🇳🇱荷兰",
                "CA": "🇨🇦加拿大", "AU": "🇦🇺澳大利亚"}
# Candidates kept per region (exit region if known, else name region).
CAPS = {"US": 20, "SG": 12, "JP": 12, "TW": 12, "HK": 8}
OTHER_CAP = 12
AI_REGIONS = {"US", "SG", "JP", "TW"}

INFO_RE = re.compile(
    r"剩余|到期|过期|流量|官网|套餐|重置|电报|加群|防止失联|订阅地址|"
    r"每天更新|节点日期|更新日期|高速节点[:：]|t\.me/|防范|公告|通知|"
    r"^\s*日期[:：]|^\s*更新[:：]", re.I)
CRED_FIELDS = ("uuid", "password", "auth", "auth-str", "psk", "token")


def detect_region(name):
    for code, pat in REGION_PATTERNS:
        if re.search(pat, name, re.I):
            return code
    return None


def speed_hint(name):
    """Rough quality hint from the source's own label (not our latency)."""
    if "10+MB/s" in name:
        return 0
    if "6-10MB/s" in name:
        return 1
    if "3-6MB/s" in name:
        return 2
    if "1-3MB/s" in name:
        return 3
    return 4


def fetch_sources():
    nodes, counts = [], {}
    for prio, (src, url) in enumerate(SOURCES):
        try:
            r = requests.get(url, timeout=30,
                             headers={"User-Agent": "clash.meta"})
            r.raise_for_status()
            cfg = yaml.safe_load(r.content.decode("utf-8", "ignore")) or {}
            proxies = cfg.get("proxies") or []
        except Exception as e:
            print(f"[fetch] {src}: FAILED {e}")
            counts[src] = 0
            continue
        counts[src] = len(proxies)
        print(f"[fetch] {src}: {len(proxies)}")
        for p in proxies:
            if not isinstance(p, dict):
                continue
            name = str(p.get("name", "")).strip()
            server, port, ptype = p.get("server"), p.get("port"), p.get("type")
            if not name or not server or not port or not ptype:
                continue
            if INFO_RE.search(name):
                continue
            q = copy.deepcopy(p)
            q["_source"] = src
            q["_prio"] = prio
            q["_region"] = detect_region(name)
            nodes.append(q)
    return nodes, counts


def dedupe(nodes):
    seen, out = set(), []
    for p in nodes:  # already in source-preference order
        cred = tuple(str(p.get(f, "")) for f in CRED_FIELDS)
        key = (str(p["server"]).lower(), str(p["port"]),
               str(p["type"]).lower(), cred)
        if key in seen:
            continue
        seen.add(key)
        out.append(p)
    # Unique internal names for mihomo.
    used = {}
    for p in out:
        base = str(p["name"])
        if base in used:
            used[base] += 1
            p["name"] = f"{base} #{used[base]}"
        else:
            used[base] = 1
    return out


def ensure_mihomo():
    cand = os.environ.get("MIHOMO") or str(ROOT / "mihomo")
    if Path(cand).exists():
        return cand
    found = shutil.which("mihomo")
    if found:
        return found
    print("[mihomo] downloading…")
    data = requests.get(MIHOMO_URL, timeout=120).content
    Path(cand).write_bytes(gzip.decompress(data))
    os.chmod(cand, 0o755)
    return cand


def _test_config(nodes):
    proxies = [{k: v for k, v in p.items() if not k.startswith("_")}
               for p in nodes]
    # Optional front egress proxy (some sandboxes have no direct outbound).
    # Credentials come only from the environment, never from the repo.
    # GitHub Actions runners have direct internet and don't set this.
    offset = 0
    egress = os.environ.get("EGRESS_PROXY")
    if egress:
        u = urllib.parse.urlparse(egress)
        front = {"name": "__egress__", "type": "http",
                 "server": u.hostname, "port": u.port or 3128}
        if u.username:
            front["username"] = urllib.parse.unquote(u.username)
        if u.password:
            front["password"] = urllib.parse.unquote(u.password)
        for p in proxies:
            p["dialer-proxy"] = "__egress__"
        proxies = [front] + proxies
        offset = 1
    cfg = {
        "mixed-port": MIXED_PORT, "allow-lan": False, "mode": "rule",
        "log-level": "warning", "ipv6": False,
        "external-controller": f"127.0.0.1:{CTRL_PORT}",
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "nameserver": ["https://223.5.5.5/dns-query",
                               "https://1.1.1.1/dns-query"]},
        "proxies": proxies,
        "proxy-groups": [{"name": "ALL", "type": "select",
                          "proxies": [p["name"] for p in proxies]}],
        "rules": ["MATCH,ALL"],
    }
    return cfg, offset


def start_mihomo(binary, nodes, workdir):
    """Validate the test config with mihomo itself before starting it.

    One malformed node from a free source (e.g. vmess cipher "tls") makes
    mihomo refuse the whole config, which used to kill the entire run.
    Drop each node mihomo rejects and re-validate, so a few bad nodes
    can never take down the screening. `nodes` is filtered in place.
    """
    cfg_path = Path(workdir) / "test.yaml"
    for _ in range(200):
        cfg, offset = _test_config(nodes)
        cfg_path.write_text(yaml.safe_dump(cfg, allow_unicode=True,
                                           sort_keys=False))
        check = subprocess.run(
            [binary, "-d", workdir, "-f", str(cfg_path), "-t"],
            capture_output=True, text=True, timeout=60)
        if check.returncode == 0:
            break
        m = re.search(r"proxy (\d+):", check.stdout + check.stderr)
        idx = int(m.group(1)) - offset if m else -1
        if not 0 <= idx < len(nodes):
            tail = (check.stdout + check.stderr).strip()[-2000:]
            raise RuntimeError(f"mihomo rejected test config:\n{tail}")
        bad = nodes.pop(idx)
        print(f"[validate] dropping invalid node from {bad['_source']}: "
              f"{bad['name']} ({bad['type']})")
    else:
        raise RuntimeError("too many invalid nodes; giving up")
    log_path = Path(workdir) / "mihomo.log"
    with open(log_path, "wb") as log:
        proc = subprocess.Popen([binary, "-d", workdir, "-f", str(cfg_path)],
                                stdout=log, stderr=log)
    for _ in range(60):
        try:
            urllib.request.urlopen(CTRL + "/version", timeout=2).read()
            return proc
        except Exception:
            if proc.poll() is not None:
                tail = log_path.read_text(errors="ignore")[-2000:]
                raise RuntimeError(
                    f"mihomo exited during startup:\n{tail}")
            time.sleep(0.5)
    raise RuntimeError("mihomo controller did not come up")


def delay_test(nodes):
    def test(p):
        q = urllib.parse.urlencode(
            {"url": "https://www.gstatic.com/generate_204", "timeout": 5000})
        u = f"{CTRL}/proxies/{urllib.parse.quote(p['name'], safe='')}/delay?{q}"
        try:
            with urllib.request.urlopen(u, timeout=8) as r:
                return p, json.load(r).get("delay")
        except Exception:
            return p, None

    alive = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as ex:
        for p, delay in ex.map(test, nodes):
            if delay:
                p["_delay"] = delay
                alive.append(p)
    return alive


def shortlist(alive):
    """Region-capped candidates; source preference + source speed label,
    never our measured latency."""
    alive = sorted(alive, key=lambda p: (p["_prio"], speed_hint(p["name"])))
    kept, other = [], 0
    per = {}
    for p in alive:
        region = p["_region"]
        if region in CAPS:
            if per.get(region, 0) >= CAPS[region]:
                continue
            per[region] = per.get(region, 0) + 1
        else:
            if other >= OTHER_CAP:
                continue
            other += 1
        kept.append(p)
    return kept


_last_ipapi = 0.0


def probe(p):
    """Switch exit to node p; return (ipinfo dict, openai status code)."""
    global _last_ipapi
    req = urllib.request.Request(
        CTRL + "/proxies/ALL",
        data=json.dumps({"name": p["name"]}).encode(), method="PUT",
        headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=5).read()
    time.sleep(0.4)
    # ip-api free tier: 45 req/min — pace to ~1 per 1.4s.
    wait = 1.4 - (time.time() - _last_ipapi)
    if wait > 0:
        time.sleep(wait)
    _last_ipapi = time.time()
    ipinfo = {}
    try:
        r = requests.get(
            "http://ip-api.com/json?fields=status,countryCode,isp,org,as,"
            "proxy,hosting,query", proxies=PROXY, timeout=15)
        ipinfo = r.json()
    except Exception:
        pass
    openai_code = None
    try:
        r = requests.get("https://api.openai.com/v1/models",
                         proxies=PROXY, timeout=15)
        openai_code = r.status_code
    except Exception:
        pass
    return ipinfo, openai_code


def grade(p, ipinfo, openai_code):
    exit_cc = ipinfo.get("countryCode") if ipinfo.get("status") == "success" else None
    p["_exit"] = exit_cc
    reachable = openai_code == 401
    mismatch = bool(exit_cc and p["_region"] and exit_cc != p["_region"])
    if not reachable or mismatch or not exit_cc:
        return "C"
    if ipinfo.get("proxy"):
        return "C"
    if ipinfo.get("hosting"):
        return "B"
    return "A"


def build_config(kept, stats):
    proxies, used = [], set()
    for p in kept:
        region = p.get("_exit") or p["_region"]
        base = re.sub(r"\s+#\d+$", "", str(p["name"]))
        if not p["_region"] and region in REGION_LABEL:
            base = f"{REGION_LABEL[region]} {base}"
        name = f"[{p['_grade']}] {base}"
        n = 2
        while name in used:
            name = f"[{p['_grade']}] {base} #{n}"
            n += 1
        used.add(name)
        q = {k: v for k, v in p.items() if not k.startswith("_")}
        q["name"] = name
        proxies.append(q)
        p["_final_name"] = name
        p["_final_region"] = region

    def names(pred):
        return [p["_final_name"] for p in kept if pred(p)]

    ai = names(lambda p: p["_grade"] in "AB"
               and p["_final_region"] in AI_REGIONS)
    all_names = [p["_final_name"] for p in kept]
    groups = [
        {"name": "节点选择", "type": "select",
         "proxies": ["日常-自动最快", "AI-固定优选", "美国-自动",
                     "新加坡-自动", "日本-自动", "台湾-自动", "香港-自动",
                     "DIRECT"]},
        {"name": "AI-固定优选", "type": "select",
         "proxies": ai or all_names},
        {"name": "日常-自动最快", "type": "url-test", "proxies": all_names,
         "url": "https://www.gstatic.com/generate_204", "interval": 600,
         "tolerance": 80, "lazy": True},
    ]
    for code, gname in [("US", "美国-自动"), ("SG", "新加坡-自动"),
                        ("JP", "日本-自动"), ("TW", "台湾-自动"),
                        ("HK", "香港-自动")]:
        members = names(lambda p, c=code: p["_final_region"] == c)
        groups.append({"name": gname, "type": "url-test",
                       "proxies": members or all_names,
                       "url": "https://www.gstatic.com/generate_204",
                       "interval": 600, "tolerance": 80, "lazy": True})

    cfg = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule",
        "log-level": "info", "ipv6": False,
        "dns": {
            "enable": True, "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "nameserver": ["https://223.5.5.5/dns-query",
                           "https://119.29.29.29/dns-query"],
            "fallback": ["https://1.1.1.1/dns-query",
                         "https://8.8.8.8/dns-query"],
            "fallback-filter": {"geoip": True, "geoip-code": "CN"},
        },
        "proxies": proxies,
        "proxy-groups": groups,
        "rules": [
            "DOMAIN-SUFFIX,openai.com,AI-固定优选",
            "DOMAIN-SUFFIX,chatgpt.com,AI-固定优选",
            "DOMAIN-SUFFIX,oaistatic.com,AI-固定优选",
            "DOMAIN-SUFFIX,oaiusercontent.com,AI-固定优选",
            "DOMAIN-SUFFIX,anthropic.com,AI-固定优选",
            "DOMAIN-SUFFIX,claude.ai,AI-固定优选",
            "DOMAIN-SUFFIX,gemini.google.com,AI-固定优选",
            "DOMAIN-SUFFIX,generativelanguage.googleapis.com,AI-固定优选",
            "DOMAIN-SUFFIX,ai.google.dev,AI-固定优选",
            "GEOIP,CN,DIRECT",
            "MATCH,日常-自动最快",
        ],
    }
    header = (
        f"# Updated {stats['date']} (Beijing) | fetched {stats['fetched']} "
        f"deduped {stats['deduped']} alive {stats['alive']} "
        f"kept {stats['kept']}\n"
        f"# Grades: A={stats['grades'].get('A', 0)} "
        f"B={stats['grades'].get('B', 0)} C={stats['grades'].get('C', 0)} "
        f"| A/B in AI group, C daily only\n")
    return header + yaml.safe_dump(cfg, allow_unicode=True, sort_keys=False)


def main():
    nodes, counts = fetch_sources()
    fetched = sum(counts.values())
    nodes = dedupe(nodes)
    print(f"[dedupe] fetched={fetched} deduped={len(nodes)}")
    if len(nodes) < 50:
        print("Too few nodes fetched; aborting without overwriting config.")
        return 1

    binary = ensure_mihomo()
    with tempfile.TemporaryDirectory() as workdir:
        proc = start_mihomo(binary, nodes, workdir)
        try:
            alive = delay_test(nodes)
            print(f"[alive] {len(alive)}/{len(nodes)}")
            if len(alive) < 10:
                print("Too few alive nodes; aborting.")
                return 1
            kept = shortlist(alive)
            print(f"[shortlist] {len(kept)} candidates to probe")
            for i, p in enumerate(kept):
                try:
                    ipinfo, code = probe(p)
                except Exception:
                    ipinfo, code = {}, None
                p["_grade"] = grade(p, ipinfo, code)
                print(f"[probe {i+1}/{len(kept)}] [{p['_grade']}] "
                      f"{p['name']} exit={p.get('_exit')} "
                      f"hosting={ipinfo.get('hosting')} "
                      f"proxy={ipinfo.get('proxy')} openai={code}")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except Exception:
                proc.kill()

    beijing = datetime.now(timezone(timedelta(hours=8)))
    grades = {}
    regions = {}
    for p in kept:
        grades[p["_grade"]] = grades.get(p["_grade"], 0) + 1
        r = p.get("_exit") or p["_region"] or "OTHER"
        regions[r] = regions.get(r, 0) + 1
    stats = {"date": beijing.strftime("%Y-%m-%d %H:%M"),
             "fetched": fetched, "deduped": len(nodes),
             "alive": len(alive), "kept": len(kept),
             "grades": grades, "regions": regions, "sources": counts}
    (ROOT / "config.yaml").write_text(build_config(kept, stats))
    (ROOT / "status.json").write_text(
        json.dumps(stats, ensure_ascii=False, indent=1))
    print("[done]", json.dumps(stats, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
