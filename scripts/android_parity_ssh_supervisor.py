"""Own one Android test sshd and all of its sessions, even across setsid()."""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time


def _drain_sessions():
    """After the listener exits, only its adopted descendants can be our children."""
    deadline = time.monotonic() + 5
    reaped = 0
    signalled = {}
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return reaped
        if pid:
            reaped += 1
            signalled.pop(pid, None)
            continue
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("SSH sessions did not exit")
        action = signal.SIGTERM if left > 3 else signal.SIGKILL
        for entry in Path("/proc/thread-self/children").read_text().split():
            pid = int(entry)
            if signalled.get(pid) == action:
                continue
            try:
                fd = os.pidfd_open(pid)
                try:
                    # A PID from procfs alone is never signal authority. Check
                    # waitability and send through the same kernel handle.
                    if os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None:
                        signal.pidfd_send_signal(fd, action)
                        signalled[pid] = action
                finally:
                    os.close(fd)
            except (ProcessLookupError, ChildProcessError):
                continue
        time.sleep(0.01)


def _supervise(command):
    # Only this fresh, single-purpose Linux process adopts orphaned sessions.
    PR_SET_CHILD_SUBREAPER = 36
    if ctypes.CDLL(None, use_errno=True).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "Cannot supervise SSH sessions")
    listener = subprocess.Popen(command, start_new_session=True, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                env={"PATH": "/usr/bin:/bin", "LANG": "C"})
    try:
        fd = os.pidfd_open(listener.pid)
        try:
            events = select.poll()
            events.register(fd, select.POLLIN)
            events.register(sys.stdin, select.POLLIN)
            print(listener.pid, flush=True)
            events.poll()  # Listener exit or EOF from the fixture owner.
        finally:
            os.close(fd)
    finally:
        if listener.poll() is None:
            listener.terminate()
            try:
                listener.wait(timeout=8)
            except subprocess.TimeoutExpired:
                listener.kill()
                listener.wait(timeout=2)
        reaped = _drain_sessions()
    print(listener.returncode, reaped, flush=True)


class SupervisedSshd:
    """Keep the actual listener PID for the existing log generation and actor proof."""

    def __init__(self, command, *, stdin, stdout, stderr, start_new_session):
        if not start_new_session or (stdin, stdout, stderr) != (subprocess.DEVNULL,) * 3:
            raise ValueError("Expected isolated SSH server")
        self._worker = subprocess.Popen([sys.executable, "-ISB", __file__, *command],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0,
                                        start_new_session=True, env={"PATH": "/usr/bin:/bin", "LANG": "C"})
        try:
            self._events = select.poll()
            self._events.register(self._worker.stdout, select.POLLIN)
            if not self._events.poll(10000):
                raise TimeoutError("SSH supervisor did not report a listener")
            line = self._worker.stdout.readline(32)
            if not line.endswith(b"\n") or not line[:-1].isdigit():
                raise RuntimeError("SSH supervisor failed to start a listener")
            self.pid = int(line)
            self._listener = os.pidfd_open(self.pid)
            self._events.register(self._listener, select.POLLIN)
        except BaseException:
            self._worker.communicate(timeout=18)
            raise

    def poll(self):
        # The listener can be gone while the supervisor is still draining.
        return 1 if self._events.poll(0) else None

    def terminate(self):
        if self._worker.stdin is not None:
            self._worker.stdin.close()
            self._worker.stdin = None

    def close(self):
        try:
            # EOF asks the supervisor to shut down the listener and reap
            # every session before returning the listener's real status.
            result, _ = self._worker.communicate(timeout=18)
        finally:
            os.close(self._listener)
        if self._worker.returncode:
            raise RuntimeError("Could not confirm shutdown of all SSH sessions")
        code, reaped = map(int, result.split())
        return code, reaped


if __name__ == "__main__":
    _supervise(sys.argv[1:])
