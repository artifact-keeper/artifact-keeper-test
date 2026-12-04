#!/usr/bin/env python3
"""A TCP relay that splits what the client sends into small writes (#6754).

It stands in for the middlebox path: between the backend and the rediss://
edge, every client write is forwarded in RELAY_CHUNK-byte pieces, each its own
TCP segment (TCP_NODELAY and a short pause between them), so a ClientHello
larger than one piece reaches the TLS server split across segments. A
hybrid post-quantum ClientHello (an X25519MLKEM768 key share is 1,216
bytes) no longer fits in one; a classical one does.

For every connection it logs the first TLS record it saw from the client:
    conn=<n> clienthello_bytes=<record length + 5> chunks=<pieces>
to stdout, which the oracle reads with `docker logs`.
"""
import os
import socket
import threading
import time

LISTEN = int(os.environ.get("RELAY_LISTEN", "6390"))
TARGET = os.environ.get("RELAY_TARGET", "tls-edge:6380")
CHUNK = int(os.environ.get("RELAY_CHUNK", "256"))
HOST, PORT = TARGET.rsplit(":", 1)
counter = {"n": 0}
lock = threading.Lock()


def pump(src, dst, split, tag):
    first = split
    seen = b""
    pieces = 0
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            if split:
                for i in range(0, len(data), CHUNK):
                    dst.sendall(data[i:i + CHUNK])
                    pieces += 1
                    time.sleep(0.005)
            else:
                dst.sendall(data)
            if first:
                seen += data
                if len(seen) >= 5:
                    want = 5 + int.from_bytes(seen[3:5], "big")
                    if len(seen) >= want:
                        print(f"conn={tag} clienthello_bytes={want} chunks={pieces}", flush=True)
                        first = False
    except OSError:
        pass
    finally:
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle(client):
    with lock:
        counter["n"] += 1
        tag = counter["n"]
    upstream = socket.create_connection((HOST, int(PORT)))
    for s in (client, upstream):
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    threading.Thread(target=pump, args=(client, upstream, True, tag), daemon=True).start()
    threading.Thread(target=pump, args=(upstream, client, False, tag), daemon=True).start()


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", LISTEN))
    srv.listen(64)
    print(f"relay listening on {LISTEN} -> {TARGET} in {CHUNK}-byte pieces", flush=True)
    while True:
        client, _ = srv.accept()
        threading.Thread(target=handle, args=(client,), daemon=True).start()


if __name__ == "__main__":
    main()
