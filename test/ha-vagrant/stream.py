# an open download: the caller's address, then a line per second; only the server sends
import http.server, time
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers()
        self.wfile.write((self.client_address[0] + "\n").encode())
        while True:
            self.wfile.write(b"tick\n"); self.wfile.flush(); time.sleep(1)
    def log_message(self, *a): pass
http.server.ThreadingHTTPServer(("", 8090), H).serve_forever()
