#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

script="scripts/arch_install.sh"

bash -n "$script"

generated_launcher_raw="$(mktemp)"
generated_launcher="$(mktemp)"
trap 'rm -f "$generated_launcher_raw" "$generated_launcher"' EXIT
awk '
  $0 == "sudo tee \"$launcher_path\" >/dev/null <<EOF" { in_block = 1; next }
  in_block && $0 == "EOF" { exit }
  in_block { print }
' "$script" >"$generated_launcher_raw"
sed 's/\\\$/\$/g' "$generated_launcher_raw" >"$generated_launcher"
if [[ ! -s "$generated_launcher" ]]; then
  echo "arch_install.sh generated launcher wrapper could not be extracted" >&2
  exit 1
fi
bash -n "$generated_launcher"

# Exercise the actual installer heredoc while a legacy launcher holds the
# workspace lock. Both GUI activation and CLI forwarding belong to the app.
python3 - "$generated_launcher_raw" <<'PY'
import sys

if sys.platform == "win32":
    print("Skipping the Arch launcher lock check on Windows (requires POSIX flock).")
    sys.exit(0)

import fcntl
import json
import os
from pathlib import Path
import subprocess
import tempfile

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    app = root / "installed image" / "bin" / "vpn-control"
    app.parent.mkdir(parents=True)
    app.write_text("#!/usr/bin/env bash\n" + '''
printf '%s\\0' "$VPN_CONTROL_SING_BOX" "$@"
exit 37
''')
    app.chmod(0o700)
    launcher = root / "launcher"
    env = dict(os.environ, install_dir=str(app.parent.parent), HOME=str(root))
    with launcher.open("w") as out:
        subprocess.run(["bash"], input="cat <<EOF\n" + Path(sys.argv[1]).read_text() + "EOF\n",
                       stdout=out, env=env, text=True, check=True)
    launcher.chmod(0o700)
    for state, options in ((root / ".vpn-control-desktop", []),
                           (root / "custom 東京", ["--state-dir", str(root / "custom 東京")])):
        state.mkdir()
        env["VPN_CONTROL_STATE_DIR"] = str(state)
        (state / "activation.port").write_text(json.dumps({
            "schemaVersion": 1, "port": 12345, "controllerId": "0" * 32, "token": "9" * 32}))
        with (state / "launcher.lock").open("w") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            for args in (options, [*options, "--json", "status"], [*options, "gui", "show"]):
                result = subprocess.run([launcher, *args], env=env, capture_output=True, timeout=10)
                expected = b"".join(os.fsencode(value) + b"\0" for value in [app.with_name("sing-box"), *args])
                if result.returncode != 37 or result.stdout != expected or result.stderr:
                    raise SystemExit(f"Arch launcher swallowed or changed the app invocation: {args!r}")
PY

python3 - <<'PY'
import pathlib
import re
import sys

script = pathlib.Path("scripts/arch_install.sh")
text = script.read_text(encoding="utf-8")

required_snippets = [
    'stop_running_instance()',
    'terminate_pids()',
    'kill -KILL "${still_running[@]}"',
    'start_installed_app()',
    'nohup "$launcher_path"',
    '--no-start',
    'ensure_linux_tun_available()',
    'modules_dir="/lib/modules/$current_kernel"',
    'if [[ ! -d "$modules_dir" ]]; then',
    'find /lib/modules -maxdepth 1 -mindepth 1 -type d',
    'modprobe_output="$(sudo modprobe tun 2>&1)"',
    'installed_sing_box="$install_dir/bin/sing-box"',
    'sudo setcap cap_net_admin,cap_net_raw+ep "$installed_sing_box"',
    'installed_caps="$(getcap "$installed_sing_box" || true)"',
    '"cap_net_admin"',
    '"cap_net_raw"',
    'cleanup_legacy_user_systemd_autostart()',
    'systemctl --user disable vpn-control.service',
    'removed legacy user systemd autostart',
    'report_legacy_systemd_autostart_for_other_users()',
    'inspect_other_user_legacy_systemd_autostart()',
    'path_exists_or_symlink_sudo()',
    '/var/lib/systemd/linger',
    'found legacy user systemd autostart entries outside the current user',
    'these files were not removed because they belong to another user',
    'sudo -u %q XDG_RUNTIME_DIR=/run/user/%s systemctl --user disable vpn-control.service || true',
    'sudo rm -f %q %q',
    'sudo loginctl disable-linger %q',
    'state_dir="\\${VPN_CONTROL_STATE_DIR:-\\$HOME/.vpn-control-desktop}"',
    'autostart_log="\\$state_dir/autostart.log"',
    'i3_config_file="$user_config_home/i3/config"',
    'i3_autostart_begin="# VPN Control autostart: begin"',
    'i3_autostart_end="# VPN Control autostart: end"',
    'user_autostart_enabled=false',
    'is_i3_session()',
    'quote_i3_shell_arg()',
    'remove_managed_i3_autostart_block()',
    'install_i3_autostart_fallback()',
    'sh -c \'exec \\"\\$1\\" --autostart\' vpn-control-i3',
    'cat "$rendered_file" >"$i3_config_file"',
    'updated i3 autostart fallback',
    'AUTOSTART_MAX_ATTEMPTS=3',
    'AUTOSTART_RETRY_DELAY_SECONDS=5',
    'AUTOSTART_STARTUP_WINDOW_SECONDS=20',
    'AUTOSTART_DESKTOP_WAIT_SECONDS=20',
    'is_autostart_launch()',
    'log_autostart()',
    'desktop_session_ready()',
    'wait_for_desktop_session()',
    'run_autostart_app_once()',
    'run_autostart_app_with_retries()',
    'run_autostart_app_with_retries "\\$@"',
]
missing = [snippet for snippet in required_snippets if snippet not in text]
if missing:
    print("arch_install.sh is missing required capability-install checks:", file=sys.stderr)
    for snippet in missing:
        print(f" - {snippet}", file=sys.stderr)
    sys.exit(1)

setcap_match = re.search(r'sudo setcap cap_net_admin,cap_net_raw\+ep "\$installed_sing_box"', text)
verify_match = re.search(r'installed_caps="\$\(getcap "\$installed_sing_box" \|\| true\)"', text)
if not setcap_match or not verify_match or verify_match.start() < setcap_match.end():
    print("arch_install.sh must verify installed_sing_box with getcap after setcap.", file=sys.stderr)
    sys.exit(1)

old_guidance = "sudo setcap cap_net_admin,cap_net_raw+ep $(command -v sing-box)"
if old_guidance in text:
    print("arch_install.sh must not direct users to capability-fix a PATH sing-box.", file=sys.stderr)
    sys.exit(1)

old_refusal = "refusing to replace $install_dir while VPN Control is running"
if old_refusal in text:
    print("arch_install.sh must restart the running instance instead of refusing replacement.", file=sys.stderr)
    sys.exit(1)

for legacy in ("launcher.lock", "activation.port", "request_existing_instance()"):
    if legacy in text:
        print("The installed binary must handle workspace activation.", file=sys.stderr)
        sys.exit(1)

launcher_exec = text.rfind('exec "$install_dir/bin/vpn-control" "\\$@"')
autostart_retry = text.find('run_autostart_app_with_retries "\\$@"')
if autostart_retry < 0 or autostart_retry > launcher_exec:
    print("arch_install.sh launcher wrapper must run retrying autostart before the normal exec path.", file=sys.stderr)
    sys.exit(1)

autostart_log = text.find('autostart_log="\\$state_dir/autostart.log"')
autostart_wait = text.find('wait_for_desktop_session')
autostart_run = text.find('run_autostart_app_once')
if not (0 < autostart_log < autostart_wait < autostart_run < launcher_exec):
    print("arch_install.sh launcher wrapper must log, wait for desktop readiness, and retry autostart in order.", file=sys.stderr)
    sys.exit(1)

forbidden_systemd_autostart = [
    'ExecStart=$launcher_path --autostart',
    'WantedBy=default.target',
    'ln -sf ../vpn-control.service',
]
for snippet in forbidden_systemd_autostart:
    if snippet in text:
        print("arch_install.sh must not install user systemd GUI autostart entries.", file=sys.stderr)
        print(f"found forbidden snippet: {snippet}", file=sys.stderr)
        sys.exit(1)

forbidden_cross_user_cleanup = [
    'sudo rm -f "$service" "$wants"',
    'systemctl --user disable --now vpn-control.service',
]
for snippet in forbidden_cross_user_cleanup:
    if snippet in text:
        print("arch_install.sh must not directly remove or stop another user's legacy autostart.", file=sys.stderr)
        print(f"found forbidden snippet: {snippet}", file=sys.stderr)
        sys.exit(1)

forbidden_i3_config_replacement = [
    'mv "$rendered_file" "$i3_config_file"',
    'exec --no-startup-id %s --autostart',
]
for snippet in forbidden_i3_config_replacement:
    if snippet in text:
        print("arch_install.sh must preserve valid managed i3 autostart behavior.", file=sys.stderr)
        print(f"found forbidden snippet: {snippet}", file=sys.stderr)
        sys.exit(1)

current_cleanup = text.rfind("\ncleanup_legacy_user_systemd_autostart\n")
other_user_report = text.rfind("\nreport_legacy_systemd_autostart_for_other_users\n")
if current_cleanup < 0 or other_user_report < 0 or other_user_report < current_cleanup:
    print("arch_install.sh must clean the current user and then report other-user legacy autostart entries.", file=sys.stderr)
    sys.exit(1)

i3_fallback_function = text.find("install_i3_autostart_fallback()")
user_autostart_flag = text.find("user_autostart_enabled=false")
i3_fallback_call = text.rfind("\n  install_i3_autostart_fallback\n")
if i3_fallback_function < 0 or user_autostart_flag < 0 or i3_fallback_call < user_autostart_flag:
    print("arch_install.sh must refresh the i3 fallback only after confirming user autostart is enabled.", file=sys.stderr)
    sys.exit(1)

stop_call = text.rfind("\nstop_running_instance\n")
install_call = text.find('sudo rm -rf "$install_dir"')
start_call = text.rfind("start_installed_app")
success_call = text.find('echo "[vpn-control] installed successfully"')
if stop_call < 0 or install_call < 0 or stop_call > install_call:
    print("arch_install.sh must stop the running instance before replacing install_dir.", file=sys.stderr)
    sys.exit(1)
if start_call < 0 or success_call < 0 or start_call < success_call:
    print("arch_install.sh must start the newly installed app after a successful install.", file=sys.stderr)
    sys.exit(1)

tun_call = text.find("ensure_linux_tun_available")
setcap_call = text.find('sudo setcap cap_net_admin,cap_net_raw+ep "$installed_sing_box"')
if tun_call < 0 or setcap_call < 0 or tun_call > setcap_call:
    print("arch_install.sh must validate TUN support before declaring install capabilities complete.", file=sys.stderr)
    sys.exit(1)
PY

echo "[vpn-control] arch install hygiene passed"
