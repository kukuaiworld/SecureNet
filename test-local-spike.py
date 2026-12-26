"""Manual demonstration. No IDS API calls or external connections."""
import socket
import time
from contextlib import ExitStack

import psutil


def count():
    return sum(c.status == "ESTABLISHED" and bool(c.raddr)
               for c in psutil.net_connections("tcp"))


if __name__ == "__main__":
    print("Before:", count(), flush=True)
    with ExitStack() as stack:
        server = stack.enter_context(socket.socket())
        server.bind(("127.0.0.1", 0))
        server.listen(2)
        server.settimeout(2)
        for _ in range(32):
            stack.enter_context(socket.create_connection(server.getsockname(), timeout=2))
            stack.enter_context(server.accept()[0])
        print("During:", count(), "Start:", time.time(), flush=True)
        time.sleep(25)
    print("After:", count(), "End:", time.time(), flush=True)
