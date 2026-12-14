"""Development server. No execution adapter is enabled here."""
import os
from pathlib import Path
import socket
import stat
import sys

from .broker import Broker, initialize
from .client import cli
from .policy import check
from .transport import serve


def main(args):
    if len(args) < 2:
        raise SystemExit("Usage: python3 -m authd PRIVATE_DIRECTORY init|serve|status|--help")
    directory = Path(args[0]).absolute()
    uid = os.getuid()
    check(uid != 0, "use_an_unprivileged_account")
    os.umask(0o077)
    meta = directory.lstat()
    check(stat.S_ISDIR(meta.st_mode) and meta.st_uid == uid and not meta.st_mode & 0o077)
    db = directory / "ledger"
    endpoint = str(directory / "socket")
    if args[1:] == ["init"]:
        initialize(db)
        return 0
    if args[1:] == ["serve"]:
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        listener.bind(endpoint)
        try:
            listener.listen(16)
            serve(listener, Broker(db, uid))
        finally:
            os.unlink(endpoint)
        return 0
    return cli(args[1:], endpoint, uid)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
