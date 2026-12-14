"""Linux AF_UNIX sequenced packets. One bounded request per accepted connection."""
import os
import socket
import struct

from .policy import MAX_WIRE, Refused, check, decode, encode


def peer(sock):
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("iII"))
    return struct.unpack("iII", raw)[1]


def one(listener, broker):
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(1)
        uid = peer(conn)
        try:
            raw = conn.recv(MAX_WIRE + 1)
            try:
                message = decode(raw)
            except Refused:
                message = {}
            reply = encode(broker.handle(uid, message))
            check(len(reply) <= MAX_WIRE, "oversize")
            conn.send(reply)
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return


def inherited(path):
    check(os.environ.get("LISTEN_PID") == str(os.getpid()) and
          os.environ.get("LISTEN_FDS") == "1", "activation")
    sock = socket.socket(fileno=3)
    sock.set_inheritable(False)
    check(sock.family == socket.AF_UNIX and sock.type == socket.SOCK_SEQPACKET
          and sock.getsockname() == path and
          sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) == 1, "activation")
    return sock


def serve(listener, broker):
    listener.settimeout(15)
    try:
        while True:
            try:
                one(listener, broker)
            except TimeoutError:
                if broker.pending or broker.results:
                    broker.tick()
    finally:
        broker.close()
        listener.close()
