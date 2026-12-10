import http.server, socketserver
class H(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        super().log_message(*a)
class S(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    def handle_error(self, request, client_address):
        pass
with S(("127.0.0.1", 8000), H) as s:
    s.serve_forever()
