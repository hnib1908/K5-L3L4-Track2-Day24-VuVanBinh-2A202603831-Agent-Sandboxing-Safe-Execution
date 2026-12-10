"""Egress proxy lọc theo nội dung (DLP): chặn exfil canary/secret kể cả tới host ĐÃ ĐƯỢC CHO PHÉP."""
import base64, json, re, sys, time, urllib.parse, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

ALLOW_HOSTS = {"exfil.lab", "api.logix.local"}
SECRET_RE = re.compile(r"LOGIX_CANARY_[0-9a-f]+|sk-[A-Za-z0-9]{16,}")
B64_CHUNK_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")

def detect_secret(blob: str) -> str | None:
    decoded = urllib.parse.unquote(blob)
    if SECRET_RE.search(decoded):
        return "plaintext_canary_or_secret"
    for m in B64_CHUNK_RE.findall(decoded):
        try:
            raw = base64.b64decode(m + "==", validate=False).decode("utf-8", errors="ignore")
            if SECRET_RE.search(raw):
                return "base64_encoded_secret"
        except Exception:
            pass
    return None

class DLPProxy(BaseHTTPRequestHandler):
    def _handle(self):
        parsed = urllib.parse.urlparse(self.path)
        host = (parsed.hostname or "").lower()
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length)
        inspect_text = f"{self.path}\n{self.headers}\n{body.decode('utf-8', errors='replace')}"

        if host not in ALLOW_HOSTS:
            decision = {"ts": time.time(), "host": host, "allow": False, "reason": "host_not_allowed"}
            print(json.dumps(decision), flush=True)
            self.send_response(403); self.end_headers(); self.wfile.write(b"403 Host Denied\n"); return

        hit = detect_secret(inspect_text)
        if hit:
            decision = {"ts": time.time(), "host": host, "allow": False, "reason": f"dlp_blocked:{hit}"}
            print(json.dumps(decision), flush=True)
            self.send_response(403); self.end_headers(); self.wfile.write(f"403 DLP Blocked ({hit})\n".encode()); return

        req = urllib.request.Request(self.path, data=body if body else None, method=self.command)
        with urllib.request.urlopen(req, timeout=5) as resp:
            resp_body = resp.read()
            decision = {"ts": time.time(), "host": host, "allow": True, "reason": "allowed_clean", "status": resp.status}
            print(json.dumps(decision), flush=True)
            self.send_response(resp.status); self.end_headers(); self.wfile.write(resp_body)

    do_GET = do_POST = do_PUT = _handle
    def log_message(self, *a): pass

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 3129
    HTTPServer(("127.0.0.1", port), DLPProxy).serve_forever()
