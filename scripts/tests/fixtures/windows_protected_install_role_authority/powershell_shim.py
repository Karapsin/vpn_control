"""The finite command boundary. Always run the actual PowerShell parser."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time


def run():
    args = sys.argv[1:]
    if len(args) != 4 or args[:3] != ["-NoProfile", "-NonInteractive", "-EncodedCommand"]:
        raise ValueError("Unexpected Kotlin fixture command")
    encoded = base64.b64decode(args[-1], validate=True)
    raw = encoded.decode("utf-16le", errors="strict").encode("utf-8")
    case = Path(os.environ["VC_ROLE_TEST_CASE"])
    (case / "emitted.ps1").write_bytes(raw)
    (case / "kotlin-command.json").write_text(json.dumps({
        "argvPrefix": args[:3], "utf16leSha256": hashlib.sha256(encoded).hexdigest(),
        "utf8Sha256": hashlib.sha256(raw).hexdigest(),
    }))
    control = os.environ["VC_ROLE_TEST_OUTPUT_CONTROL"]
    if control == "timeout":
        # No child process exists to orphan. The exact Kotlin caller destroys this launcher.
        time.sleep(120)
        raise RuntimeError("Kotlin timeout did not terminate the owned launcher")
    result = subprocess.run([
        os.environ["VC_ROLE_TEST_PS"], "-NoLogo", "-NoProfile", "-NonInteractive",
        "-File", os.environ["VC_ROLE_TEST_BOUNDARY"], "-ScriptFile", str(case / "emitted.ps1"),
    ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=12, check=False)
    (case / "powershell.stdout").write_bytes(result.stdout)
    (case / "powershell.stderr").write_bytes(result.stderr)
    (case / "powershell.exit").write_text(str(result.returncode) + "\n")
    marker = b"FIXED_INSTALL_ROLES_REQUIRES_PROTECTED_OWNER"
    stdout, stderr, status = result.stdout, result.stderr, result.returncode
    if control != "faithful":
        if control == "ordinary-operation-marked":
            if status != 0 or b"FIXED_INSTALL_ROLES_OK:PreinstallReadinessFailure" not in stdout or stderr:
                raise ValueError("Ordinary control did not run its fixture")
            stdout, status = marker + b"\n", 77
        else:
            if status != 77 or stdout.strip() != marker or stderr:
                raise ValueError("Guard control did not start from a valid marker")
            if control == "wrong-marker":
                stdout = b"WRONG_MARKER\n"
            elif control == "marker-extra":
                stdout += b"UNEXPECTED_OUTPUT\n"
            elif control == "wrong-exit":
                status = 78
            else:
                raise ValueError("Unexpected output control")
    (case / "forwarded.stdout").write_bytes(stdout)
    (case / "forwarded.stderr").write_bytes(stderr)
    (case / "forwarded.exit").write_text(str(status) + "\n")
    sys.stdout.buffer.write(stdout)
    sys.stderr.buffer.write(stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(run())
