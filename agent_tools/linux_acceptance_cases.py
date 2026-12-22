"""Closed Linux case table and its guest command and receipt contracts."""
from __future__ import annotations

from dataclasses import dataclass
from types import ModuleType
from pathlib import Path, PurePosixPath
import uuid

from . import linux_acceptance_arch as arch
from . import linux_acceptance_deb_update as deb_update
from . import linux_acceptance_inventory as inventory
from . import linux_acceptance_rpm as rpm
from . import linux_acceptance_suite as suite
from .linux_acceptance_stage import require, path_name
from scripts.integration import linux_acceptance_desktop_contract as desktop
from scripts.integration import linux_acceptance_runtime_contract as runtime
from scripts.integration import linux_acceptance_terminal_contract as terminal


STAGE = PurePosixPath("/var/lib/vpn-control-test")
ALL = (*inventory.CASES, "S01", "S02")
GUESTS = {"rpm": "fedora", "arch": "arch", "deb": "ubuntu"}

# The dispatch source scanner follows named resources from agent_tools.
# These imports and resources originate in standalone guest or suite scripts.
SCRIPT_DEPENDENCIES = (
    "scripts/integration/LinuxTerminalProbe.java",
    "scripts/integration/linux_acceptance_desktop_cases.py",
    "scripts/integration/linux_acceptance_desktop_contract.py",
    "scripts/integration/linux_acceptance_desktop_dns.py",
    "scripts/integration/linux_acceptance_desktop_gui.py",
    "scripts/integration/linux_acceptance_desktop_session.py",
    "scripts/integration/linux_acceptance_runtime_cases.py",
    "scripts/integration/linux_acceptance_runtime_contract.py",
    "scripts/integration/linux_acceptance_runtime_gui.py",
    "scripts/integration/linux_acceptance_runtime_owner.py",
    "scripts/integration/linux_acceptance_runtime_search.py",
    "scripts/integration/linux_acceptance_runtime_service.py",
    "scripts/integration/linux_acceptance_sni.py",
    "scripts/integration/linux_acceptance_ssh.py",
    "scripts/integration/linux_acceptance_ssh_peer.py",
    "scripts/integration/linux_acceptance_suite.gradle",
    "scripts/integration/linux_acceptance_suite_bundle.py",
    "scripts/integration/linux_acceptance_terminal_contract.py",
    "scripts/integration/linux_acceptance_tray.py",
    "scripts/integration/linux_acceptance_ubuntu_install.py",
    "scripts/integration/linux_acceptance_ubuntu_seat.sh",
)


@dataclass(frozen=True)
class Driver:
    family: str
    entry: str
    contract: ModuleType

    @property
    def payload(self):
        return self.contract.PAYLOAD if self.entry else ()

    def argv(self, request, phase):
        require(self.entry and self.contract.validate_request(request, phase) == request,
                "Not an admitted guest procedure")
        run_id = request["correlationId"]
        script = STAGE / run_id / "source" / self.entry
        return ["/usr/bin/python3", "-IB", str(script), "--run-id", run_id, "--phase", phase]


_DRIVERS = (
    Driver("arch", "scripts/integration/linux_acceptance_arch.py", arch),
    Driver("rpm", "scripts/integration/linux_acceptance_rpm.py", rpm),
    Driver("deb", "scripts/integration/linux_acceptance_deb_update.py", deb_update),
    Driver("deb", "scripts/integration/linux_acceptance_desktop.py", desktop),
    Driver("deb", "scripts/integration/linux_acceptance_runtime.py", runtime),
    Driver("deb", "scripts/integration/linux_acceptance_terminal.py", terminal),
    Driver("host", "", suite),
)


def resolve(case_id: str) -> Driver:
    require(type(case_id) is str and case_id in ALL, "Unknown Linux case")
    matches = [d for d in _DRIVERS if case_id in d.contract.CASES]
    require(len(matches) == 1, "Missing or ambiguous Linux driver")
    driver, = matches
    expected = {"S01": "host", "S02": "deb"}.get(case_id) or inventory.family(case_id)
    require(driver.family == expected, "Wrong guest family")
    return driver


def stages(case_id):
    resolve(case_id)
    return ("before-reboot", "after-reboot") if case_id in inventory.REBOOTS else ("run",)


def audit(repo: Path):
    """Every case has a unique implementation, validator and complete checked-in payload."""
    seen, payload = set(), set()
    for d in _DRIVERS:
        for key in d.contract.CASES:
            require(key not in seen and resolve(key) is d, "Conflicting Linux case")
            seen.add(key)
        if d.entry:
            require(d.entry in d.payload and len(d.payload) == len(set(d.payload)), "Incomplete Linux driver")
            for item in d.payload:
                path = repo / path_name(item)
                require(path.is_file() and path.resolve() == path, "Missing Linux guest file")
                payload.add(item)
    require(seen == set(ALL), "Incomplete Linux sweep")
    require(all((repo / path).is_file() for path in SCRIPT_DEPENDENCIES), "Missing Linux script dependency")
    return sorted(payload)


def uuid4(value):
    require(type(value) is str and str(uuid.UUID(value, version=4)) == value, "Expected canonical UUID4")
    return value


def request_for(case_id: str, run_id: str, route: str, frozen: dict, deployment: dict,
                boot_id: str, host_boot_id: str, *, classpath=None):
    """The pair comes from the qualification receipt, never from client inputs."""
    driver = resolve(case_id)
    request = dict(schemaVersion=1, caseId=case_id, route=route, sourceSha=frozen["build"]["sourceSha"],
                   correlationId=uuid4(run_id), deploymentId=uuid4(deployment["deploymentId"]))
    require(deployment["sourceSha"] == request["sourceSha"] and deployment["hostBootId"] == host_boot_id
            and deployment["distribution"] == GUESTS.get(driver.family, "host"), "Wrong deployment")
    if case_id == "S01":
        request["hostBootId"] = uuid4(host_boot_id)
    else:
        pair = frozen["families"][driver.family]
        request.update(bootId=uuid4(boot_id), family=driver.family, runtimeSha256=frozen["runtimeSha256"],
                       baseSha256=pair["base"]["sha256"], targetSha256=pair["target"]["sha256"])
    require((classpath is not None) == (case_id == "S02"), "Missing or unsolicited suite input")
    if classpath is not None:
        require(classpath["sourceSha"] == request["sourceSha"] and classpath["route"] == route
                and classpath["hostBootId"] == host_boot_id and classpath["caseId"] == "S01"
                and classpath["status"] == "passed", "Mismatched host suite")
        request.update(suiteRunId=uuid4(classpath["correlationId"]), classpathSha256=classpath["classpathSha256"])
    for phase in stages(case_id):
        require(driver.contract.validate_request(request, phase) == request, "Wrong Linux request")
    return request
