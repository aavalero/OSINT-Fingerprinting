#!/usr/bin/env python3
import argparse
import json
import os
import hashlib
from datetime import datetime, timezone
from http import HTTPStatus
import requests
from flask import Flask, request, Response

SECURITY_HEADERS = [
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "feature-policy",
    "expect-ct",
    "x-xss-protection",
    "cross-origin-embedder-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
]

app = Flask(__name__)

def write_jsonl(filepath, obj):
    path = os.path.abspath(filepath)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(obj, ensure_ascii=False) + "\n")

def fetch_security_headers(target_url, timeout=10):
    try:
        resp = requests.get(target_url, timeout=timeout, allow_redirects=True)
    except requests.RequestException as e:
        return {"error": str(e), "url": target_url}
    headers = {k.lower(): v for k, v in resp.headers.items()}
    found = {}
    for name in SECURITY_HEADERS:
        if name in headers:
            found[name] = headers[name]
    snapshot = {}
    for key in ("server", "via"):
        if key in headers:
            snapshot[key] = headers[key]
    return {
        "url": target_url,
        "status_code": resp.status_code,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "security_headers": found,
        "other_headers_snapshot": snapshot,
    }

def real_ip_from_request(req):
    xfwd = req.headers.get("X-Forwarded-For", "")
    if xfwd:
        return xfwd.split(",")[0].strip()
    return req.remote_addr

def anonymize_ip(ip):
    if not ip:
        return ""
    return hashlib.sha256(ip.encode()).hexdigest()[:16]

PIXEL = (
    b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01'
    b'\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89'
    b'\x00\x00\x00\nIDATx\x9cc`\x00\x00\x00\x02\x00\x01'
    b'\xe2!\xbc\x33\x00\x00\x00\x00IEND\xaeB`\x82'
)

@app.route("/track.png")
def track_png():
    return Response(PIXEL, mimetype="image/png")

@app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
def catch_all(path):
    if path == "favicon.ico" or request.path.endswith("favicon.ico"):
        return Response("", status=204)
    ip = real_ip_from_request(request)
    if app.config.get("ANON_IP"):
        ip_to_log = anonymize_ip(ip)
    else:
        ip_to_log = ip
    ua = request.headers.get("User-Agent", "")
    referer = request.headers.get("Referer", "")
    host = request.headers.get("Host", "")
    entry = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "ip": ip_to_log,
        "method": request.method,
        "path": "/" + path,
        "query": request.query_string.decode(errors="ignore"),
        "user_agent": ua,
        "referer": referer,
        "host": host,
    }
    outfile = app.config.get("OUTFILE", "capture_log.jsonl")
    try:
        write_jsonl(outfile, entry)
    except Exception:
        app.logger.exception("Error escribiendo log")
    print(f"[{entry['timestamp']}] {ip_to_log} {entry['method']} {entry['path']} UA='{ua[:80]}'")
    return Response("OK", status=HTTPStatus.OK, mimetype="text/plain")

def parse_args():
    p = argparse.ArgumentParser()
    p.add_argument("--target", "-t", required=True)
    p.add_argument("--port", "-p", type=int, default=8080)
    p.add_argument("--host", default="0.0.0.0")
    p.add_argument("--outfile", "-o", default="logs/captura_cabeceras.jsonl")
    p.add_argument("--no-server", action="store_true")
    p.add_argument("--anon-ip", action="store_true")
    return p.parse_args()

def main():
    args = parse_args()
    app.config["OUTFILE"] = args.outfile
    app.config["ANON_IP"] = args.anon_ip
    os.makedirs(os.path.dirname(os.path.abspath(app.config["OUTFILE"])), exist_ok=True)
    print("==> Fetching security headers for:", args.target)
    sec = fetch_security_headers(args.target)
    sec_outfile = args.outfile + ".resumen.json"
    try:
        with open(sec_outfile, "w", encoding="utf-8") as f:
            json.dump(sec, f, indent=2, ensure_ascii=False)
        print(f"Saved security headers snapshot to: {sec_outfile}")
    except Exception as e:
        print("Could not save security snapshot:", e)
    if "error" in sec:
        print("Error fetching target:", sec["error"])
    else:
        print("Status:", sec.get("status_code"))
        if sec.get("security_headers"):
            print("Security headers found:")
            for k, v in sec.get("security_headers", {}).items():
                print(f"  - {k}: {v}")
        else:
            print("No security headers found (empty set).")
    if args.no_server:
        print("Flag --no-server set: exiting after fetch.")
        return
    print(f"\n==> Starting HTTP server on {args.host}:{args.port}")
    print("Expose it with ngrok (example):  ngrok http %d" % args.port)
    print("Incoming requests will be appended to:", args.outfile)
    app.run(host=args.host, port=args.port, debug=False, use_reloader=False)

if __name__ == "__main__":
    main()
