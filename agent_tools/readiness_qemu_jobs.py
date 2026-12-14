"""Fixed ordinary-user POSIX guest job namespace and fail-closed idle projection.

The builders perform no effects. Providers execute their captured source only
through an admitted ordinary-account executor. A persisted namespace pin must
survive clients and boots; its disappearance is never proof of an idle guest.
"""
import hashlib
import inspect
import json
import math

from . import durable_remote_job as jobs

ROOT = "/var/tmp/vc-recovery-jobs"
DARWIN_ROOT = "/private/var/tmp/vc-recovery-jobs"


def _spec(count, interval_seconds):
    if (type(count) is not int or not 1 <= count <= 120
            or type(interval_seconds) not in (int, float)
            or not math.isfinite(interval_seconds) or not .01 <= interval_seconds <= 1):
        raise ValueError("guest_sentinel_spec")
    return {"count": count, "intervalSeconds": interval_seconds}


def _packet(value, *, guest_platform=None):
    roots = {"linux": ROOT, "darwin": DARWIN_ROOT}
    if guest_platform is not None and (type(guest_platform) is not str or guest_platform not in roots):
        raise ValueError("guest_namespace_platform")
    permitted_roots = set(roots.values()) if guest_platform is None else {roots[guest_platform]}
    fields = {"schemaVersion", "root", "generation", "admissionGeneration", "target", "machine", "actualMachineId", "account", "ownerSourceSha256"}
    if (type(value) is not dict or set(value) != fields or value["schemaVersion"] != 1
            or type(value["root"]) is not str or value["root"] not in permitted_roots or type(value["generation"]) is not list
            or len(value["generation"]) != 2
            or any(type(n) is not int or n <= 0 for n in value["generation"])
            or type(value["admissionGeneration"]) is not list or len(value["admissionGeneration"]) != 2
            or any(type(n) is not int or n <= 0 for n in value["admissionGeneration"])
            or value["ownerSourceSha256"] != hashlib.sha256(jobs.owner_source()).hexdigest()):
        raise ValueError("guest_namespace_packet")
    jobs.MachineBinding(value["target"], value["machine"], "namespace", value["account"])
    jobs._token(value["actualMachineId"])
    if not value["account"].isdigit() or int(value["account"]) <= 0:
        raise ValueError("guest_namespace_account")
    return value


def _main():
    import base64, hashlib, json, os, pathlib, pwd, sys, types
    module = types.ModuleType("fixed_guest_owner")
    sys.modules[module.__name__] = module
    exec(compile(OWNER, "<verified-guest-owner>", "exec"), module.__dict__)
    module.owner_source = lambda: OWNER
    def need(condition, reason):
        if not condition:
            raise ValueError(reason)
    guest_platform = "linux" if sys.platform.startswith("linux") else "darwin" if sys.platform == "darwin" else None
    need(guest_platform is not None, "guest_namespace_platform")
    # Enrollment chooses the actual guest platform before touching a path.
    # Existing namespaces always keep their original root and generations.
    selected_root = NAMESPACE_ROOTS[guest_platform]
    mode = PARAMETERS["mode"]
    root = pathlib.Path(selected_root if mode == "enroll" else PARAMETERS["root"])
    need(str(root) == selected_root, "guest_namespace_platform_root")
    def publish_admission(path, value):
        # Each contender cleans only its own private stage, including a lost
        # create-only hardlink race. Foreign/incomplete stages remain blockers.
        import uuid
        temporary = path.parent / (".admission-" + str(uuid.uuid4()))
        module._create(temporary, json.dumps(value, sort_keys=True, separators=(",", ":")).encode())
        try:
            os.link(temporary, path, follow_symlinks=False)
            module._sync_directory(path.parent)
        finally:
            temporary.unlink()
    account = pwd.getpwuid(os.geteuid())
    need(os.geteuid() > 0 and str(os.geteuid()) == PARAMETERS["account"], "guest_namespace_account")
    marker = {key: PARAMETERS[key] for key in ("target", "machine", "actualMachineId", "account", "ownerSourceSha256")}
    if sys.platform.startswith("linux"):
        machines = {pathlib.Path("/etc/machine-id").read_text().strip().lower()}
        product = pathlib.Path("/sys/class/dmi/id/product_uuid")
        if product.exists():
            try:
                machines.add(product.read_text().strip().lower())
            except PermissionError:
                pass
    elif sys.platform == "darwin":
        import plistlib, subprocess
        rows = plistlib.loads(subprocess.check_output(["/usr/sbin/ioreg", "-rd1", "-c", "IOPlatformExpertDevice", "-a"], timeout=3))
        machines = {rows[0]["IOPlatformUUID"].lower()}
    else:
        raise ValueError("guest_namespace_platform")
    need(marker["actualMachineId"].lower() in machines, "guest_namespace_machine")
    need(hashlib.sha256(OWNER).hexdigest() == marker["ownerSourceSha256"], "guest_owner_source")
    if mode == "enroll":
        created = False
        try:
            root.mkdir(mode=0o700)
            created = True
        except FileExistsError:
            pass
        module._root(root)
        path = root / "namespace.json"
        if not path.exists() and not path.is_symlink():
            # An incomplete or foreign existing root cannot be adopted.
            need(created and not list(root.iterdir()), "guest_namespace_foreign")
            (root / "admissions").mkdir(mode=0o700)
            marker["admissionGeneration"] = list(module.root_generation(root / "admissions"))
            module._publish(path, marker)
        original_marker = module._record(path)
        admission_generation = list(module.root_generation(root / "admissions"))
        need(original_marker == {**marker, "admissionGeneration": admission_generation}, "guest_namespace_changed")
        marker = original_marker
        packet = {"schemaVersion": 1, "root": str(root), "generation": list(module.root_generation(root)), **marker}
        print(json.dumps({"namespace": packet}))
        return
    module._root(root, tuple(PARAMETERS["generation"]))
    marker["admissionGeneration"] = PARAMETERS["admissionGeneration"]
    need(module._record(root / "namespace.json") == marker, "guest_namespace_changed")
    admissions = module._root(root / "admissions", tuple(PARAMETERS["admissionGeneration"]))
    binding = module.current_binding(marker["target"], marker["machine"])
    if mode == "inventory":
        rows = []
        for path in sorted(root.iterdir()):
            if path.name in {"namespace.json", "admissions"}:
                continue
            need(len(rows) < 1024, "guest_job_visibility")
            operation = module._uuid(path.name)
            module._private(path, directory=True)
            original = module.MachineBinding.from_dict(module._record(path / "intent.json")["binding"])
            admission = module._record(admissions / (operation + ".json"))
            admitted_intent = module._intent(path, operation, original)
            need(admission == {"operationId": operation, "binding": module.asdict(original),
                               "programSha256": admitted_intent["programSha256"]}, "guest_job_admission_changed")
            need((original.target, original.machine, original.account) ==
                 (binding.target, binding.machine, binding.account), "guest_job_binding")
            status = module.observe(root, operation, original, generation=tuple(PARAMETERS["generation"]))
            if status["state"] == "terminal":
                module.collect(root, operation, original, generation=tuple(PARAMETERS["generation"]))
            rows.append(status)
        indexed = sorted(admissions.iterdir())
        need(len(indexed) == len(rows), "guest_job_admission_lost")
        for path in indexed:
            need(path.name.endswith(".json") and module._uuid(path.name[:-5]) in {row["operationId"] for row in rows},
                 "guest_job_admission_lost")
        print(json.dumps({"visibilityComplete": True, "jobs": rows,
                          "idle": all(row["state"] == "terminal" for row in rows)}))
        return
    operation = PARAMETERS["operationId"]
    original = module.MachineBinding.from_dict(PARAMETERS["binding"])
    need((original.target, original.machine, original.account) ==
         (binding.target, binding.machine, binding.account), "guest_job_binding")
    operation_path = root / operation
    admission_path = admissions / (operation + ".json")
    absent = not operation_path.exists() and not operation_path.is_symlink()
    indexed = admission_path.exists() or admission_path.is_symlink()
    if absent and indexed:
        print(json.dumps({"status": module._base(operation, "unknown", "original_admission_lost"),
                          "admissionConsumed": True}))
        return
    if mode == "observe" and absent and not indexed:
        # Absence is established on the same pinned namespace, using the
        # actual current boot. Existing admissions always retain their original
        # binding below, including UNKNOWN work from a previous boot.
        status = module.observe(root, operation, binding, generation=tuple(PARAMETERS["generation"]))
        need(status["state"] == "unsubmitted" and status["reason"] == "admission_absent", "guest_absence_unresolved")
        print(json.dumps({"status": status, "admissionConsumed": False,
                          "unsubmittedProof": {"operationId": operation, "root": str(root),
                                               "generation": PARAMETERS["generation"],
                                               "admissionGeneration": PARAMETERS["admissionGeneration"],
                                               "binding": module.asdict(binding)}}))
        return
    if not absent and not indexed:
        print(json.dumps({"status": module._base(operation, "unknown", "original_admission_index_missing"),
                          "admissionConsumed": True}))
        return
    if mode == "submit":
        need(binding == original, "guest_job_boot_changed")
        source = ("import os,sys,time\n"
                  "descriptor=os.open(" + repr(str(root / operation / "counter.txt")) +
                  ",os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)\n"
                  "with os.fdopen(descriptor,'w') as counter:\n"
                  " counter.write('execution\\n');counter.flush();os.fsync(counter.fileno())\n"
                  " for n in range(" + repr(PARAMETERS["count"]) + "):\n"
                  "  counter.write(str(n)+'\\n');counter.flush();os.fsync(counter.fileno())\n"
                  "  print(n,flush=True);time.sleep(" + repr(PARAMETERS["intervalSeconds"]) + ")\n"
                  "sys.stderr.write('guest sentinel retained stderr\\n')\n").encode()
        program = module.Program("registered-guest-sentinel-v1", source, 8192)
        admission = {"operationId": operation, "binding": module.asdict(original), "programSha256": program.digest}
        if not indexed:
            try:
                publish_admission(admission_path, admission)
            except FileExistsError:
                # The winner fsyncs before unlinking its private stage. Wait only
                # for that inode to lose its second link. Never read a linked
                # record, remove a foreign stage or retry the submission.
                import time
                initial = current = os.lstat(admission_path)
                deadline = time.monotonic() + .5
                while current.st_nlink == 2 and time.monotonic() < deadline:
                    time.sleep(.01)
                    current = os.lstat(admission_path)
                    need(os.path.samestat(initial, current), "guest_job_admission_changed")
                need(module._record(admission_path) == admission, "guest_job_admission_changed")
        else:
            need(module._record(admission_path) == admission, "guest_job_admission_changed")
        module.submit(root, operation, original, program,
                      generation=tuple(PARAMETERS["generation"]))
    admitted = module._record(admission_path)
    try:
        intent = module._intent(operation_path, operation, original)
    except module.DurableJobError:
        print(json.dumps({"status": module.observe(root, operation, original,
                          generation=tuple(PARAMETERS["generation"])), "admissionConsumed": True}))
        return
    need(admitted == {"operationId": operation, "binding": module.asdict(original),
                      "programSha256": intent["programSha256"]}, "guest_job_admission_changed")
    status = module.observe(root, operation, original, generation=tuple(PARAMETERS["generation"]))
    reply = {"status": status, "admissionConsumed": True}
    if status["state"] == "terminal":
        _, stdout, stderr = module.collect(root, operation, original, generation=tuple(PARAMETERS["generation"]))
        reply.update(stdout=base64.b64encode(stdout).decode(), stderr=base64.b64encode(stderr).decode())
        reply["counter"] = base64.b64encode(module._read(root / operation / "counter.txt", 8192)).decode()
    print(json.dumps(reply))


def _program(parameters):
    return ("PARAMETERS=" + repr(parameters) + "\nOWNER=" + repr(jobs.owner_source()) +
            "\nNAMESPACE_ROOTS=" + repr({"linux": ROOT, "darwin": DARWIN_ROOT}) + "\n" +
            inspect.getsource(_main) + "\n_main()\n")


def enroll_program(target, machine, expected_uid, *, actual_machine_id=None):
    jobs.MachineBinding(target, machine, "namespace", str(expected_uid))
    if type(expected_uid) is not int or expected_uid <= 0:
        raise ValueError("guest_namespace_account")
    return _program({"mode": "enroll", "root": ROOT, "target": target, "machine": machine,
                     "actualMachineId": jobs._token(machine if actual_machine_id is None else actual_machine_id),
                     "account": str(expected_uid), "ownerSourceSha256": hashlib.sha256(jobs.owner_source()).hexdigest()})


def observe_program(namespace):
    return _program({**_packet(namespace), "mode": "inventory"})


def operation_program(namespace, operation, binding, *, submit=False, count=10, interval_seconds=.1):
    namespace = _packet(namespace)
    operation = jobs._uuid(operation)
    parsed = jobs.MachineBinding.from_dict(binding)
    if (parsed.target, parsed.machine, parsed.account) != (namespace["target"], namespace["machine"], namespace["account"]):
        raise ValueError("guest_job_binding")
    return _program({**namespace, "mode": "submit" if submit else "observe", "operationId": operation,
                     "binding": binding, **_spec(count, interval_seconds)})


def stdin_command(source):
    """Small fixed Python carrier; source bytes travel only via verified stdin."""
    raw = source.encode("utf-8")
    if not 0 < len(raw) <= 262144:
        raise ValueError("guest_source_bound")
    gate = ("import hashlib,sys;raw=sys.stdin.buffer.read(262145);"
            "assert len(raw)==" + str(len(raw)) + " and hashlib.sha256(raw).hexdigest()==" +
            repr(hashlib.sha256(raw).hexdigest()) + ", 'guest_source_changed';"
            "exec(compile(raw,'<registered-guest-job>','exec'),{'__name__':'__main__'})")
    return ("python3", "-I", "-B", "-c", gate), raw
