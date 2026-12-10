#!/usr/bin/env python3
# Header-injecting loopback proxy: Rex plain-HTTP -> Cloudflare Access (service token) -> tunnel origin.
# Why: the rex CLI cannot send CF-Access headers, and `cloudflared access tcp`
# websocket service-token auth is broken on current builds (verified 2026.12.0
# and 2026.5.1, both "websocket: bad handshake"), while HTTPS header auth works.
# This proxy adds the headers on the initial request, then relays raw bytes
# both ways (WebSocket upgrades pass through untouched after injection).
# Usage: cf-access-proxy.py --host <hostname> [--listen 127.0.0.1:7297] [--env ~/.cloudflared/rex-cli.env]
import argparse, os, select, socket, ssl, sys, threading

def load_env(path):
    vals = {}
    with open(os.path.expanduser(path)) as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                vals[k.strip()] = v.strip()
    return vals

def relay(a, b):
    try:
        while True:
            data = a.recv(65536)
            if not data:
                break
            b.sendall(data)
    except OSError:
        pass
    finally:
        try: b.shutdown(socket.SHUT_WR)
        except OSError: pass

def handle(client, host, cid, secret):
    try:
        client.settimeout(10)
        buf = b""
        while b"\r\n\r\n" not in buf and len(buf) < 65536:
            chunk = client.recv(4096)
            if not chunk:
                return
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        lines = head.decode("iso-8859-1").split("\r\n")
        request = lines[0]
        headers = []
        for l in lines[1:]:
            if not l:
                continue
            low = l.lower()
            if low.startswith("proxy-connection:") or low.startswith("connection:"):
                continue
            if low.startswith("host:"):
                headers.append(f"Host: {host}")
            else:
                headers.append(l)
        if not any(h.lower().startswith("host:") for h in headers):
            headers.insert(0, f"Host: {host}")
        injected = headers + [
            f"CF-Access-Client-Id: {cid}",
            f"CF-Access-Client-Secret: {secret}",
            "Connection: keep-alive",
        ]
        raw = ("\r\n".join([request] + injected) + "\r\n\r\n").encode("iso-8859-1") + rest
        ctx = ssl.create_default_context()
        upstream = ctx.wrap_socket(socket.create_connection((host, 443), timeout=10), server_hostname=host)
        upstream.sendall(raw)
        print(f"[cf-access-proxy] {request} -> https://{host}", file=sys.stderr, flush=True)
        t = threading.Thread(target=relay, args=(client, upstream), daemon=True)
        t.start()
        relay(upstream, client)
        client.close(); upstream.close()
    except Exception as exc:
        print(f"[cf-access-proxy] error: {exc}", file=sys.stderr, flush=True)
        try: client.close()
        except OSError: pass

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--listen", default="127.0.0.1:7297")
    ap.add_argument("--env", default="~/.cloudflared/rex-cli.env")
    args = ap.parse_args()
    env = load_env(args.env)
    cid = env.get("TUNNEL_SERVICE_TOKEN_ID", "")
    secret = env.get("TUNNEL_SERVICE_TOKEN_SECRET", "")
    if not cid or not secret:
        sys.exit("service token id/secret missing in env file")
    bind_host, bind_port = args.listen.rsplit(":", 1)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, int(bind_port)))
    srv.listen(16)
    print(f"[cf-access-proxy] listening on {args.listen} -> https://{args.host}", file=sys.stderr, flush=True)
    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle, args=(client, args.host, cid, secret), daemon=True).start()

if __name__ == "__main__":
    main()