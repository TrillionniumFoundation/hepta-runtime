"""Create-only local request ownership and read-only terminal reconciliation."""
import os
from pathlib import Path
import stat
from support import (Conflict, Indeterminate, basename, canonical, child_dir, keys, need,
                     open_dir, parse, read_at, sha, write_new_at)

MAX_FILES = 256
MAX_TOTAL = 16777216
MAX_FILE = 2097152


class Journal:
    def __init__(self, root, session_id, request_id):
        self.root = Path(root)
        self.session_id, self.request_id = session_id, request_id
        self.path = self.root / basename(session_id) / basename(request_id)
        self.fd = None
        self.sequence = 0
        self.previous_event = "0" * 64

    def _open(self, create):
        root_fd = open_dir(str(self.root), private=True)
        session_fd = None
        try:
            if create:
                try:
                    os.mkdir(self.session_id, 0o700, dir_fd=root_fd)
                    os.fsync(root_fd)
                except FileExistsError:
                    pass
            session_fd = child_dir(root_fd, self.session_id)
            created = False
            if create:
                try:
                    os.mkdir(self.request_id, 0o700, dir_fd=session_fd)
                    os.fsync(session_fd)
                    created = True
                except FileExistsError:
                    pass
            self.fd = child_dir(session_fd, self.request_id)
            return created
        finally:
            if session_fd is not None:
                os.close(session_fd)
            os.close(root_fd)

    def reserve(self, request_raw, identity):
        need(self.fd is None, "JOURNAL_OPEN_ONCE")
        if not self._open(True):
            try:
                old = read_at(self.fd, "REQUEST.json", 65536, owned=True)
            except FileNotFoundError as error:
                raise Indeterminate("CLAIM_EXISTS_WITHOUT_COMPLETE_REQUEST") from error
            if old != request_raw:
                raise Conflict("REQUEST_ID_ALREADY_HAS_DIFFERENT_BYTES")
            return False
        # A crash anywhere after mkdir leaves a permanent ownership claim.
        # Absence of later files never permits dispatch again.
        write_new_at(self.fd, "REQUEST.json", request_raw)
        write_new_at(self.fd, "CLAIM.json", canonical({
            "schema": "wsp-local-hia-original-claim-v1", "identity": identity,
            "request_sha256": sha(request_raw), "pid": os.getpid(),
            "process_liveness_or_quiescence_claim": False, "retry_permitted": False}))
        return True

    def event(self, phase, details):
        need(self.fd is not None, "JOURNAL_NOT_OPEN")
        self.sequence += 1
        need(self.sequence <= 64, "HOST_EVENT_BUDGET")
        raw = canonical({"schema": "wsp-local-hia-host-event-v1", "sequence": self.sequence,
                         "previous_sha256": self.previous_event, "phase": phase, "details": details})
        write_new_at(self.fd, f"EVENT_{self.sequence:03d}.json", raw)
        self.previous_event = sha(raw)

    def write(self, name, raw):
        need(self.fd is not None and len(raw) <= MAX_FILE, "JOURNAL_OUTPUT_LIMIT")
        write_new_at(self.fd, name, raw)

    def _members(self):
        """Never follow a symlink while collecting the original private tree."""
        answer, total, directories = {}, 0, 0
        stack = [(self.fd, "", False)]
        try:
            while stack:
                fd, prefix, close = stack.pop()
                try:
                    for name in sorted(os.listdir(fd)):
                        basename(name)
                        s = os.stat(name, dir_fd=fd, follow_symlinks=False)
                        rel = prefix + name
                        if stat.S_ISDIR(s.st_mode):
                            directories += 1
                            need(directories <= MAX_FILES, "JOURNAL_DIRECTORY_BUDGET")
                            nxt = child_dir(fd, name)
                            stack.append((nxt, rel + "/", True))
                            continue
                        need(stat.S_ISREG(s.st_mode) and s.st_nlink == 1, "NONREGULAR_JOURNAL_MEMBER")
                        if rel in ("MANIFEST.json", "COMPLETE.json"):
                            continue
                        raw = read_at(fd, name, MAX_FILE, owned=True)
                        total += len(raw)
                        need(total <= MAX_TOTAL and len(answer) < MAX_FILES, "JOURNAL_TREE_BUDGET")
                        answer[rel] = {"bytes": len(raw), "sha256": sha(raw)}
                finally:
                    if close:
                        os.close(fd)
            return answer
        finally:
            for fd, _, close in stack:
                if close:
                    os.close(fd)

    def _sync_directories(self):
        """Persist nested legacy-store entries before publishing COMPLETE."""
        stack = [(self.fd, False, False)]
        count = 0
        try:
            while stack:
                fd, visited, close = stack.pop()
                if visited:
                    try:
                        os.fsync(fd)
                    finally:
                        if close:
                            os.close(fd)
                    continue
                stack.append((fd, True, close))
                for name in sorted(os.listdir(fd)):
                    s = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if stat.S_ISDIR(s.st_mode):
                        count += 1
                        need(count <= MAX_FILES, "JOURNAL_DIRECTORY_BUDGET")
                        stack.append((child_dir(fd, name), False, True))
        finally:
            for fd, _, close in stack:
                if close:
                    os.close(fd)

    def finish(self, result):
        need(self.fd is not None, "JOURNAL_NOT_OPEN")
        result_raw = canonical(result)
        self.write("RESULTS.json", result_raw)
        manifest_raw = canonical({"schema": "wsp-local-hia-journal-manifest-v1",
                                  "files": self._members()})
        self.write("MANIFEST.json", manifest_raw)
        self._sync_directories()
        # Final publication occurs only after exact output and manifest bytes
        # have been fsynced; the directory was never an adoption pointer.
        self._publish_complete(canonical({"schema": "wsp-local-hia-complete-v1",
            "manifest_sha256": sha(manifest_raw), "results_sha256": sha(result_raw)}))
        return self.read_complete(sha(read_at(self.fd, "REQUEST.json", 65536)), None)

    def terminal_visible(self):
        """Any visible COMPLETE, even malformed, prohibits further effects."""
        need(self.fd is not None, "JOURNAL_NOT_OPEN")
        try:
            os.stat("COMPLETE.json", dir_fd=self.fd, follow_symlinks=False)
        except FileNotFoundError:
            return False
        return True

    def _publish_complete(self, raw):
        # The permanent claim has one writer. The trusted directory is not
        # concurrently renamed/deleted/replaced by another same-UID actor.
        # Under that invariant, rename publishes complete fsynced bytes
        # atomically without overwriting a prior terminal.
        need(not self.terminal_visible(), "TERMINAL_ALREADY_PRESENT")
        self.write("COMPLETE_PENDING.json", raw)
        need(not self.terminal_visible(), "TERMINAL_ALREADY_PRESENT")
        os.rename("COMPLETE_PENDING.json", "COMPLETE.json",
                  src_dir_fd=self.fd, dst_dir_fd=self.fd)
        os.fsync(self.fd)

    def read_complete(self, expected_request_sha, expected_identity):
        if self.fd is None:
            try:
                self._open(False)
            except FileNotFoundError as error:
                raise Indeterminate("NO_OBSERVED_LOCAL_REQUEST") from error
        try:
            raw = read_at(self.fd, "REQUEST.json", 65536, owned=True)
            need(sha(raw) == expected_request_sha, "QUERY_REQUEST_IDENTITY")
            claim = parse(read_at(self.fd, "CLAIM.json", 65536, owned=True))
            keys(claim, ("schema", "identity", "request_sha256", "pid",
                         "process_liveness_or_quiescence_claim", "retry_permitted"))
            need(claim["schema"] == "wsp-local-hia-original-claim-v1" and
                 claim["request_sha256"] == expected_request_sha and
                 claim["process_liveness_or_quiescence_claim"] is False and
                 claim["retry_permitted"] is False and type(claim["pid"]) is int and claim["pid"] > 0,
                 "ORIGINAL_CLAIM_IDENTITY")
            if expected_identity is not None:
                need(claim["identity"] == expected_identity, "QUERY_SCOPE_OR_PROFILE_CHANGED")
            terminal_raw = read_at(self.fd, "COMPLETE.json", 65536, owned=True)
            terminal = parse(terminal_raw)
            keys(terminal, ("schema", "manifest_sha256", "results_sha256"))
            need(terminal["schema"] == "wsp-local-hia-complete-v1", "TERMINAL_SCHEMA")
            manifest_raw = read_at(self.fd, "MANIFEST.json", 262144, owned=True)
            need(sha(manifest_raw) == terminal["manifest_sha256"], "TERMINAL_MANIFEST_IDENTITY")
            manifest = parse(manifest_raw)
            keys(manifest, ("schema", "files"))
            need(manifest["schema"] == "wsp-local-hia-journal-manifest-v1" and
                 manifest["files"] == self._members(), "COMPLETE_MEMBER_READBACK")
            result_raw = read_at(self.fd, "RESULTS.json", MAX_FILE, owned=True)
            need(sha(result_raw) == terminal["results_sha256"], "TERMINAL_RESULT_IDENTITY")
            return {"result": parse(result_raw, MAX_FILE), "complete_sha256": sha(terminal_raw),
                    "manifest_sha256": sha(manifest_raw), "reexecuted": False}
        except (OSError, ValueError) as error:
            raise Indeterminate("INCOMPLETE_OR_UNVERIFIED_ORIGINAL_REQUEST") from error

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
