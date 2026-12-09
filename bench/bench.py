#!/usr/bin/env python3
"""Baseline benchmark: the original Python implementation of each op.

Run with the upstream repo on sys.path so we time the *real* tamper scripts:

    python3 bench/bench.py --repo ../sqlmap-xbibz --n 20000
"""
import argparse
import importlib.util
import os
import re
import statistics
import string
import sys
import time

PAYLOADS = [
    "1 UNION SELECT 1,2,3",
    "1 AND 1=1",
    "1' OR '1'='1",
    "-1 UNION ALL SELECT username,password FROM users",
    "1; WAITFOR DELAY '0:0:5'",
    "1 AND SLEEP(5)",
] * 20  # 120 payloads per iteration

WAF_SIGNATURES = [
    ("cloudflare", re.compile(r"cloudflare", re.I)),
    ("modsecurity", re.compile(r"mod_security|not acceptable", re.I)),
    ("akamai", re.compile(r"akamai|reference #", re.I)),
    ("imperva", re.compile(r"incapsula", re.I)),
    ("bigip", re.compile(r"big-ip|requested url was rejected", re.I)),
    ("sucuri", re.compile(r"sucuri", re.I)),
    ("wordfence", re.compile(r"wordfence", re.I)),
    ("fortiweb", re.compile(r"fortiweb", re.I)),
    ("barracuda", re.compile(r"barracuda", re.I)),
    ("aws", re.compile(r"aws waf|request blocked", re.I)),
]

URLS = [
    f"https://shop.example.com/product.php?id={i}&cat={i%7}&utm_source=fb"
    for i in range(2000)
]


def load_tamper(repo, name):
    path = os.path.join(repo, "tamper", name + ".py")
    if not os.path.exists(path):
        return None
    sys.path.insert(0, repo)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except Exception as e:  # pragma: no cover
        print(f"  ! could not import {name}: {e}", file=sys.stderr)
        return None
    return mod


def timeit(fn, repeat=5):
    samples = []
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t)
    return statistics.median(samples)


def bench_tamper(repo):
    mods = []
    # Only scripts that work without sqlmap's globals (kb, logger) — the engine
    # chains the same four transforms the Rust benchmark uses.
    for name in ("space2comment", "apostrophemask", "charencode", "percentage"):
        m = load_tamper(repo, name)
        if m:
            mods.append((name, m))
    if not mods:
        print("tamper: skipped (upstream repo not found)")
        return

    def run():
        for p in PAYLOADS:
            cur = p
            for _, m in mods:
                cur = m.tamper(cur)

    t = timeit(run)
    total = len(PAYLOADS) * len(mods)
    print(f"tamper chain  : {t*1000:8.2f} ms per pass  ({total} ops, {t/total*1e9:8.1f} ns/op)")


def bench_waf():
    body = "<html><body>Access denied. ModSecurity blocked your request. " + "x" * 4000 + "</body></html>"

    def run():
        for _ in range(2000):
            for _, rx in WAF_SIGNATURES:
                rx.search(body)

    t = timeit(run)
    print(f"waf scan      : {t*1000:8.2f} ms per 2000 scans  ({t/2000/len(WAF_SIGNATURES)*1e9:8.1f} ns/sig)")


def bench_params():
    rx_q = re.compile(r"[?&]([a-zA-Z_][a-zA-Z0-9_\-]{0,40})=")
    high = {"id", "pid", "uid", "product", "cat", "productid", "catid", "item", "itemid"}

    def run():
        out = []
        seen = set()
        for u in URLS:
            names = rx_q.findall(u)
            if not names:
                continue
            shape = (u.split("?")[0], tuple(sorted(names)))
            if shape in seen:
                continue
            seen.add(shape)
            score = sum(60 if n in high else 15 for n in names)
            out.append((score, u))
        out.sort(reverse=True)

    t = timeit(run)
    print(f"param ranking : {t*1000:8.2f} ms per {len(URLS)} urls ({t/len(URLS)*1e6:8.1f} ns/url)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="../sqlmap-xbibz")
    ap.add_argument("--n", type=int, default=0, help="unused: iterations are fixed")
    a = ap.parse_args()
    print("== Python (upstream implementation) ==")
    bench_tamper(a.repo)
    bench_waf()
    bench_params()


if __name__ == "__main__":
    main()
