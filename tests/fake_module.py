"""A stand-in for the faucet's ZentriOS Wi-Fi module HTTP API, for tests.

Response shapes copied from a real DELTA1-VOICE-2.1.2.0 / ZentriOS-WL-1.5.0.13 module:
  POST /command {"flags":0,"command":"ver"} -> {"id":1,"flags":0,"code":0,"response":"...\\r\\n"}
  fcr -o <name> <size>   -> "2\\r\\n" (stream handle); write <h> <n> + "data" -> "Success\\r\\n"
  GET /<file>            -> file contents
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeModule:
    def __init__(self, device_id: str, files: dict, hub_ip: str = "20.44.8.224"):
        self.device_id = device_id
        self.files = dict(files)
        self.hub_ip = hub_ip
        self.streams: dict = {}
        self.next_handle = 2
        self.commands: list = []
        self.reboots = 0
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, ctype="application/json"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                name = self.path.lstrip("/")
                if name in fake.files:
                    self._send(200, fake.files[name], "application/octet-stream")
                else:
                    self._send(404, b"not found", "text/plain")

            def do_POST(self):
                n = int(self.headers.get("Content-Length", 0))
                req = json.loads(self.rfile.read(n))
                code, resp = fake.handle(req["command"], req.get("data"))
                # same layout as the real module: one field per line, " : " separators
                body = ('{"id" : %d,\n"flags" : 0,\n"code" : %d,\n"response" : %s}'
                        % (len(fake.commands), code, json.dumps(resp + "\r\n"))).encode()
                self._send(200, body)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.ip = f"127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self):
        self.server.shutdown()

    def handle(self, command: str, data):
        self.commands.append(command)
        a = command.split()
        c = a[0]
        if c == "ver":
            return 0, "DELTA1-VOICE-2.1.2.0, 2019-08-02T18:03:48Z, ZentriOS-WL-1.5.0.13, Board:N/A"
        if c == "get" and a[1:] == ["wl.mac"]:
            d = self.device_id
            return 0, ":".join(d[i:i + 2] for i in range(0, 12, 2))
        if c == "ls":
            return 0, "\r\n".join(f"# {i} {len(v)} 1.0.0 {k}" for i, (k, v) in enumerate(self.files.items()))
        if c == "list":
            return 0, "! # Type  Info"
        if c == "fde":
            if a[1] in self.files:
                del self.files[a[1]]
                return 0, "Success"
            return 5, "File not found"
        if c == "fcp":
            if a[1] not in self.files:
                return 5, "File not found"
            self.files[a[2]] = self.files[a[1]]
            return 0, "Success"
        if c == "fcr":            # fcr -o <name> <size>
            name, size = a[2], int(a[3])
            if name in self.files:
                return 6, "File already exists"
            h = self.next_handle
            self.next_handle += 1
            self.streams[h] = [name, size, b""]
            return 0, str(h)
        if c == "write":
            h, n = int(a[1]), int(a[2])
            if h not in self.streams or data is None or len(data) != n:
                return 7, "Command failed"
            if n > 512:
                return 7, "Command failed"
            st = self.streams[h]
            st[2] += data.encode("latin-1")
            if len(st[2]) >= st[1]:
                self.files[st[0]] = st[2]
                del self.streams[h]
            return 0, "Success"
        if c == "nlo":
            return 0, self.hub_ip
        if c == "reboot":
            self.reboots += 1
            return 0, "Rebooting"
        return 3, "Unknown command"
