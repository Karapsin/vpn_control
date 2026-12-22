"""Ubuntu update and download acceptance on the disposable x86-64 desktop."""
if __package__:
    from . import linux_acceptance_rpm as shared
else:
    import linux_acceptance_rpm as shared


CASES = ("C15", "I02", "I03", "I04")
PACKAGES = (
    "openjdk-17-jdk", "pkexec", "policykit-1-gnome", "xdotool", "x11-utils",
    "imagemagick", "libcap2-bin", "iproute2", "curl", "openssl", "util-linux", "procps",
)
PAYLOAD = shared.PAYLOAD + (
    "agent_tools/linux_acceptance_deb_update.py",
    "scripts/integration/linux_acceptance_deb_update.py",
)
uuid4 = shared.uuid4


def validate_request(request, phase):
    return shared.validate_input(request, phase, "deb", CASES)


def validate_result(result, request, phase):
    case = validate_request(request, phase)["caseId"]
    flags = {"verified", "privateState", "quiet", "savedState"}
    ids = {"controllerId", "operationId"}
    if case in ("I02", "I03"):
        ids.update({"jobId", "originControllerId"})
        flags.update({"recovered", "ready"})
    else:
        flags.update({"cancelled", "noTransaction", "dismissed", "gui"})
    if case in ("I02", "C15"):
        flags.add("waiterLoss")
    if case == "I02":
        flags.add("singleDownload")
    if case == "C15":
        flags.update({"cliCancelled", "ready"})
        ids.update({"cliOperationId", "readyOperationId"})
    if case == "I03":
        flags.update({"tunTraffic", "gui", "authorized", "controlledStop", "delayedResolver"})
    return shared.validate_observations(result, request, phase, validate_request, flags, ids)


def verify_stage(stage, phase):
    return shared.verify_pair(stage, phase, validate_request, PAYLOAD)
