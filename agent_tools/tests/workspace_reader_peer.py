"""Native IO test boundary only; no Windows/native evidence or replacement policy.

WorkspaceReaderPeer.attach(existing_native) routes only the exact workspace
directory/primary/recovery names and its own handles; endpoint/process peers keep
their existing implementation. Patch the tested module's _off_last_error with
peer.get_last_error in non-Windows tests, never the reader's decision functions.
"""
from copy import deepcopy
from pathlib import PureWindowsPath

BASE_TICKS = 134368653065000000


def entry(raw, *, ticks=BASE_TICKS, index=10):
    return {"raw": raw, "lastWriteFileTime": str(ticks), "fileIndex": index}


class WorkspaceReaderPeer:
    def __init__(self, workspace, sid, files=None, *, absent_error=2):
        self.workspace, self.sid = str(workspace), sid
        self.files = {"primary": None, "recovery": None, **(files or {})}
        self.absent_error = absent_error
        self.handles, self.history, self.counts = {}, [], {}
        self.next_handle, self.error = 20000, 0
        self.open_errors, self.fail_close = {}, set()
        self.on_open = self.on_read = None
        self.close_outcomes, self.close_attempts = {}, []
        self.generations, self.handle_generation = {}, {}
        self.next_generation = 0
        self.reuse_successful_handle_values = False
        self.reuse_pool = []
        self.directory_identity = {"volumeSerial": 1, "fileIndex": 100, "attributes": 16}
        self.k = self

    def role(self, path):
        normalized = str(PureWindowsPath(path)).casefold()
        if normalized == str(PureWindowsPath(self.workspace)).casefold():
            return "directory"
        for name, leaf in (("primary", "workspace.json"), ("recovery", "workspace-recovery.json")):
            if normalized == str(PureWindowsPath(self.workspace) / leaf).casefold():
                return name
        return None

    def get_last_error(self):
        self.history.append(("last-error", self.error))
        return self.error

    def CreateFileW(self, path, access, share, security, disposition, flags, template):
        role = self.role(path)
        assert role is not None, ("unexpected workspace path", path)
        assert (access, share, security, disposition, flags, template) == (0x80020000, 7, None, 3, 0x02200000, None)
        self.counts[role] = self.counts.get(role, 0) + 1
        self.history.append(("open", role, self.counts[role]))
        if self.on_open:
            self.on_open(self, role, self.counts[role])
        if role in self.open_errors:
            self.error = self.open_errors[role]
            return -1
        item = self.directory_identity if role == "directory" else self.files[role]
        if item is None:
            self.error = self.absent_error
            return -1
        if self.reuse_successful_handle_values and self.reuse_pool:
            handle = self.reuse_pool.pop(0)
        else:
            self.next_handle += 1
            handle = self.next_handle
        self.next_generation += 1
        self.generations[self.next_generation] = {"generation": self.next_generation, "handle": handle,
                                                   "role": role, "openOrdinal": self.counts[role]}
        self.handle_generation[handle] = self.next_generation
        # A real handle retains its original file object even when the path changes.
        self.handles[handle] = (role, item)
        self.error = 0
        return handle

    def CloseHandle(self, handle):
        generation = self.handle_generation.get(handle)
        info = self.generations.get(generation, {"generation": None, "handle": handle, "role": "unowned", "openOrdinal": None})
        self.history.append(("close", info["role"], handle))
        self.close_attempts.append(dict(info))
        if handle not in self.handles:
            return 0
        outcome = self.close_outcomes.get((info["role"], info["openOrdinal"]), "success")
        if handle in self.fail_close or outcome == "false":
            return 0
        if outcome == "throw":
            raise OSError("synthetic native close outcome unknown")
        if outcome == "throw-after":
            del self.handles[handle]
            raise OSError("synthetic close acknowledgement lost")
        assert outcome == "success", outcome
        del self.handles[handle]
        if self.reuse_successful_handle_values:
            self.reuse_pool.append(handle)
        return 1

    def identity(self, handle, directory=False):
        role, item = self.handles[handle]
        self.history.append(("identity", role, handle))
        if directory:
            assert role == "directory"
            return deepcopy(item)
        assert role != "directory"
        return {"volumeSerial": 1, "fileIndex": item["fileIndex"], "attributes": 128,
                "sizeBytes": len(item["raw"]), "links": 1,
                "creationFileTime": str(BASE_TICKS - 1000), "lastWriteFileTime": item["lastWriteFileTime"]}

    def security(self, handle):
        assert self.handles[handle][0] == "directory"
        return {"ownerSid": self.sid}

    def read_blocks(self, handle):
        role, item = self.handles[handle]
        self.history.append(("read", role, handle))
        if self.on_read:
            self.on_read(self, role, handle)
        yield item["raw"]

    def attach(self, fallback_native):
        peer = self
        class Kernel:
            def CreateFileW(self, path, *args):
                if peer.role(path) is not None:
                    return peer.CreateFileW(path, *args)
                return fallback_native.k.CreateFileW(path, *args)
            def CloseHandle(self, handle):
                if handle in peer.handle_generation:
                    return peer.CloseHandle(handle)
                return fallback_native.k.CloseHandle(handle)
            def __getattr__(self, key):
                return getattr(fallback_native.k, key)
        class Native:
            k = Kernel()
            def identity(self, handle, directory=False):
                if handle in peer.handles:
                    return peer.identity(handle, directory=directory)
                return fallback_native.identity(handle, directory=True) if directory else fallback_native.identity(handle)
            def security(self, handle):
                return peer.security(handle) if handle in peer.handles else fallback_native.security(handle)
            def read_blocks(self, handle):
                return peer.read_blocks(handle) if handle in peer.handles else fallback_native.read_blocks(handle)
            def __getattr__(self, key):
                return getattr(fallback_native, key)
        return Native()
