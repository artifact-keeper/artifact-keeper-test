#!/usr/bin/env python3
"""Hold connections to the backend and report when the server closes them.

Stdlib only.

  hold.py PORT SILENT HALF USED SECS
      open SILENT connections that send nothing, HALF that send half a
      request head, and USED that send one GET /livez, read its 200 and then
      idle. Prints "holding" once all are open, then "closed KIND EPOCH_MS"
      for each connection the server closes and "open KIND" for each still
      open SECS seconds after "holding".
"""
import selectors
import socket
import sys
import time


def main():
    port, silent, half, used, secs = (int(a) for a in sys.argv[1:6])
    conns = []
    for kind, count in (("silent", silent), ("half", half), ("used", used)):
        for _ in range(count):
            sock = socket.create_connection(("127.0.0.1", port), timeout=10)
            if kind == "half":
                sock.sendall(b"GET /livez HTTP/1.1\r\nHost: x\r\n")
            if kind == "used":
                sock.sendall(b"GET /livez HTTP/1.1\r\nHost: x\r\n\r\n")
                if b" 200 " not in sock.recv(65536):
                    print("used connection got no 200", flush=True)
                    return 2
            conns.append((kind, sock))
    print("holding", flush=True)

    sel = selectors.DefaultSelector()
    for kind, sock in conns:
        sock.setblocking(False)
        sel.register(sock, selectors.EVENT_READ, kind)
    deadline = time.monotonic() + secs
    while sel.get_map():
        left = deadline - time.monotonic()
        if left <= 0:
            break
        for key, _ in sel.select(left):
            try:
                data = key.fileobj.recv(65536)
            except (ConnectionResetError, BrokenPipeError):
                data = b""
            if not data:
                print(f"closed {key.data} {int(time.time() * 1000)}", flush=True)
                sel.unregister(key.fileobj)
                key.fileobj.close()
    for key in list(sel.get_map().values()):
        print(f"open {key.data}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
