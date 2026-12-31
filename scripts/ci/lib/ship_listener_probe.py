#!/usr/bin/env python3
"""Verify a SHiP listener completes WebSocket upgrade and serves its ABI."""

import base64
import hashlib
import json
import os
import pathlib
import socket
import socketserver
import sys
import threading

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class ProbeError(Exception):
    pass


def read_exact(stream, size):
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.read(size - len(chunks))
        if not chunk:
            raise ProbeError("SHiP ended the connection before its ABI frame completed")
        chunks.extend(chunk)
    return bytes(chunks)


def probe(port, timeout=3):
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        request = (
            "GET / HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        sock.sendall(request.encode("ascii"))
        stream = sock.makefile("rb")
        status = stream.readline().decode("ascii", "replace").strip()
        headers = {}
        while True:
            line = stream.readline()
            if line in (b"\r\n", b"\n", b""):
                break
            name, separator, value = line.decode("ascii", "replace").partition(":")
            if separator:
                headers[name.lower()] = value.strip()
        expected = base64.b64encode(hashlib.sha1((key + GUID).encode("ascii")).digest()).decode("ascii")
        if not status.startswith("HTTP/1.1 101 ") or headers.get("sec-websocket-accept") != expected:
            raise ProbeError(f"invalid SHiP WebSocket handshake: {status}")
        first, second = read_exact(stream, 2)
        if first & 0x0F != 1:
            raise ProbeError("SHiP did not send its ABI as a text WebSocket frame")
        length = second & 0x7F
        if length == 126:
            length = int.from_bytes(read_exact(stream, 2), "big")
        elif length == 127:
            length = int.from_bytes(read_exact(stream, 8), "big")
        abi = json.loads(read_exact(stream, length))
        if not isinstance(abi, dict) or not isinstance(abi.get("types"), list):
            raise ProbeError("SHiP's first WebSocket message was not its ABI")
        return {"serving": True, "abi_types": len(abi["types"])}


def fake_server(bad_accept=False, binary_abi=False):
    ready = threading.Event()
    state = {}

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            lines = []
            while True:
                line = self.rfile.readline()
                if line in (b"\r\n", b"\n", b""):
                    break
                lines.append(line.decode("ascii", "replace"))
            key = next((line.split(":", 1)[1].strip() for line in lines
                        if line.lower().startswith("sec-websocket-key:")), "")
            accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
            if bad_accept:
                accept = "invalid"
            self.wfile.write(("HTTP/1.1 101 Switching Protocols\r\n"
                              "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                              f"Sec-WebSocket-Accept: {accept}\r\n\r\n").encode())
            payload = json.dumps({"types": [{"new_type_name": f"type{i}"} for i in range(32)]}).encode()
            opcode = 2 if binary_abi else 1
            if len(payload) < 126:
                header = bytes([0x80 | opcode, len(payload)])
            elif len(payload) < 65536:
                header = bytes([0x80 | opcode, 126]) + len(payload).to_bytes(2, "big")
            else:
                header = bytes([0x80 | opcode, 127]) + len(payload).to_bytes(8, "big")
            self.wfile.write(header + payload)
            ready.set()

    class Server(socketserver.TCPServer):
        allow_reuse_address = True

    server = Server(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.handle_request, daemon=True)
    thread.start()
    return server, thread, ready


def self_test():
    server, thread, ready = fake_server()
    report = probe(server.server_address[1])
    ready.wait(1)
    server.server_close()
    thread.join(timeout=1)
    assert report == {"serving": True, "abi_types": 32}
    print("self-test ok: SHiP WebSocket handshake returns a text ABI")

    for label, kwargs in (("bad accept hash", {"bad_accept": True}),
                          ("binary ABI frame", {"binary_abi": True})):
        server, thread, _ = fake_server(**kwargs)
        try:
            probe(server.server_address[1])
        except (ProbeError, OSError, json.JSONDecodeError):
            pass
        else:
            raise ProbeError(f"self-test regression: accepted {label}")
        finally:
            server.server_close()
            thread.join(timeout=1)
        print(f"self-test ok: rejects {label}")
    print("SHiP listener probe self-test passed")


def main(argv):
    if argv == ["--self-test"]:
        self_test()
        return 0
    if len(argv) != 1 or not argv[0].isdigit() or int(argv[0]) < 1:
        print(f"usage: {pathlib.Path(sys.argv[0]).name} PORT | --self-test", file=sys.stderr)
        return 2
    try:
        print(json.dumps(probe(int(argv[0]))))
    except (OSError, ProbeError, json.JSONDecodeError) as error:
        print(f"SHiP listener probe: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
