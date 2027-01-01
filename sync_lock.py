"""Nonblocking, process-owned lock for the local NVD synchronization worker."""
import errno
import sys
from contextlib import contextmanager


def _try_lock(file):
    if sys.platform == 'win32':
        import msvcrt

        # Windows permits locking a region beyond EOF, including on an empty file.
        file.seek(0)
        try:
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            if exc.errno == errno.EACCES:
                return False
            raise
    else:
        import fcntl

        try:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                return False
            raise
    return True


@contextmanager
def try_sync_lock(path):
    """Yield ownership immediately. Closing the file releases either OS lock."""
    # Keep the path stable: unlinking it could let another worker lock a new file.
    with open(path, 'a+b') as file:
        yield _try_lock(file)
