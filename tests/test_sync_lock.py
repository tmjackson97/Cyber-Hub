import errno
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import sync_lock
import sync_nvd


class SyncLockTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / 'watch.sqlite3'
        self.path = Path(str(self.db) + '.sync.lock')
        self.path.touch()  # Existing installations can have an empty lock file.

    def test_platform_backends(self):
        for platform in ('linux', 'darwin', 'win32'):
            with self.subTest(platform=platform):
                windows = platform == 'win32'
                api = Mock(LOCK_EX=2, LOCK_NB=4, LK_NBLCK=2)
                lock = api.locking if windows else api.flock
                modules = {'msvcrt': api, 'fcntl': None} if windows else {'msvcrt': None, 'fcntl': api}
                with patch.dict(sys.modules, modules), patch.object(sys, 'platform', platform):
                    with sync_lock.try_sync_lock(self.path) as acquired:
                        self.assertTrue(acquired)
                        fd, *args = lock.call_args.args
                        self.assertEqual(args, [2, 1] if windows else [6])
                        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
                    lock.side_effect = OSError(errno.EACCES if windows else errno.EAGAIN, 'busy')
                    with sync_lock.try_sync_lock(self.path) as acquired:
                        self.assertFalse(acquired)
                    lock.side_effect = OSError(errno.EBADF, 'bad descriptor')
                    with self.assertRaises(OSError):
                        with sync_lock.try_sync_lock(self.path):
                            pass

    def test_contention_and_recovery_after_process_exit(self):
        program = (
            "import sys\nfrom sync_lock import try_sync_lock\n"
            "with try_sync_lock(sys.argv[1]) as acquired:\n"
            " print(acquired, flush=True)\n sys.stdin.readline()\n"
        )
        with subprocess.Popen([sys.executable, '-c', program, str(self.path)],
                              cwd=Path(sync_lock.__file__).parent,
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as child:
            try:
                self.assertEqual(child.stdout.readline().strip(), 'True')
                with sync_lock.try_sync_lock(self.path) as acquired:
                    self.assertFalse(acquired)
                with patch.object(sync_nvd.storage, 'DB', self.db), \
                        patch.object(sync_nvd, 'step', side_effect=AssertionError('duplicate worker')) as step, \
                        patch.object(sync_nvd, 'sleep', side_effect=AssertionError('unexpected wait')):
                    sync_nvd.run(None)
                    step.assert_not_called()
            finally:
                child.kill()
                child.wait(timeout=5)
        with sync_lock.try_sync_lock(self.path) as acquired:
            self.assertTrue(acquired)
