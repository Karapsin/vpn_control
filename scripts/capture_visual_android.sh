#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
target="${VPN_CONTROL_VISUAL_VM_TARGET:-}"
if [[ "${1:-}" == "--target" ]]; then
  [[ $# -ge 2 ]] || { echo "Android capture requires --target android:<avd>." >&2; exit 2; }
  [[ -z "$target" || "$target" == "$2" ]] || { echo "Android capture target inputs disagree." >&2; exit 2; }
  target="$2"
  shift 2
fi
[[ "$target" == android:* && -n "${target#android:}" && "$target" != *$'\n'* && "$target" != *$'\r'* ]] || {
  echo "Android capture requires an explicit --target android:<avd>." >&2; exit 2;
}
output_dir="${1:-$repo_root/build/visual-actual/android}"
scene_csv="${2:-}"
device_dir="/data/local/tmp/vpn-control-visual"
provider="${VPN_CONTROL_VISUAL_PROVIDER:-local}"
expected_avd_name="${target#android:}"
if [[ "$provider" == "hosted" ]]; then
  emulator_serial="${ANDROID_SERIAL:?Android hosted visual capture requires ANDROID_SERIAL}"
fi
sdk_root="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}"
if [[ -z "$sdk_root" && -f "$repo_root/local.properties" ]]; then
  sdk_root="$(sed -n 's/^sdk\.dir=//p' "$repo_root/local.properties" | head -n 1)"
fi
adb_bin="$(command -v adb || true)"
if [[ -z "$adb_bin" && -n "$sdk_root" && -x "$sdk_root/platform-tools/adb" ]]; then
  adb_bin="$sdk_root/platform-tools/adb"
fi
if [[ "$provider" == "hosted" && -z "$adb_bin" ]]; then
  echo "Android adb was not found." >&2; exit 1
fi
readiness_operation=""
readiness_check() {
  if [[ -n "$readiness_operation" ]]; then
    # This is observation of the original admission. It cannot unlock, wake,
    # or admit a replacement packet after a boot/session change.
    (cd "$repo_root" && python3 -m agent_tools.readiness_entrypoints check \
      --operation-id "$readiness_operation") >/dev/null || return 2
  fi
}
finish_readiness() {
  if [[ -n "$readiness_operation" ]]; then
    local finish_reply
    finish_reply="$(cd "$repo_root" && python3 -m agent_tools.readiness_entrypoints finish \
      --operation-id "$readiness_operation")" || {
      printf '%s\n' "$finish_reply" >&2
      return 2
    }
  fi
}
# Bash 3.2 with nounset rejects an empty array. Keep the explicit
# serial in both targets, including hosted captures with no server flag.
if [[ "$provider" == "hosted" ]]; then
  adb_target=(-s "$emulator_serial")
else
  readiness_reply="$(cd "$repo_root" && python3 -m agent_tools.readiness_entrypoints admit \
    --surface capture_visual_android --entry-action run --target "$target")" || {
    printf '%s\n' "$readiness_reply" >&2
    exit 2
  }
  IFS=$'\t' read -r readiness_operation adb_bin emulator_serial expected_avd_name adb_server_port < <(python3 -c '
import json,sys
value=json.load(sys.stdin); binding=value["binding"]
print("\t".join((value["operationId"],binding["adb"],binding["serial"],binding["avd"],str(binding["serverPort"]))))
' <<< "$readiness_reply" | tr -d '\r')
  [[ -n "$readiness_operation" && -n "$adb_server_port" ]] || exit 2
  export ANDROID_ADB_SERVER_PORT="$adb_server_port"
  export ADB_SERVER_SOCKET="tcp:127.0.0.1:$adb_server_port"
  adb_target=(-H127.0.0.1 -s "$emulator_serial")
  trap finish_readiness EXIT
fi
adb() {
  readiness_check || return 2
  "$adb_bin" "${adb_target[@]}" "$@"
}

if [[ "$provider" == "hosted" || -n "$readiness_operation" ]]; then
  # On older Bash, filtering inside a substitution can hide a failed ADB
  # command. Check each read directly before using any part of its reply.
  avd_reply="$(adb emu avd name 2>/dev/null)" || {
    echo "Could not verify the Android emulator name." >&2
    exit 1
  }
  avd_name="$(sed '/^OK$/d' <<< "$avd_reply" | head -n 1 | tr -d '\r')"
  [[ "$avd_name" == "$expected_avd_name" ]] || {
    echo "Local Android visual capture refuses non-isolated device: ${avd_name:-unknown}." >&2
    exit 1
  }
fi
# Reject stale first-boot SystemUI geometry before changing any device or capture state.
display_info="$(adb shell dumpsys window displays)" || {
  echo "Could not verify the Android display geometry." >&2
  exit 1
}
python3 "$repo_root/scripts/android_visual_geometry.py" <<< "$display_info"
cd "$repo_root"
mkdir -p "$output_dir"
restore_system_ui() {
  adb shell am broadcast -a com.android.systemui.demo -e command exit >/dev/null 2>&1 || true
}
cleanup_capture() {
  local capture_exit=$?
  restore_system_ui
  finish_readiness || return 2
  return "$capture_exit"
}
trap cleanup_capture EXIT
while IFS= read -r scene; do
  rm -f "$output_dir/$scene.png" "$output_dir/$scene.geometry.json"
done < <(python3 - "$repo_root/visual-tests/scenes.json" "$scene_csv" <<'PY' | tr -d '\r'
import json
import sys

selected = {value for value in sys.argv[2].split(",") if value}
for scene in json.load(open(sys.argv[1], encoding="utf-8"))["scenes"]:
    if "android" in scene["platforms"] and (not selected or scene["id"] in selected):
        print(scene["id"])
PY
)
adb shell settings put global sysui_demo_allowed 1
adb shell am broadcast -a com.android.systemui.demo -e command exit >/dev/null 2>&1 || true
adb shell rm -rf "$device_dir"
adb uninstall com.kardinal.vpncontrol >/dev/null 2>&1 || true
adb uninstall com.kardinal.vpncontrol.test >/dev/null 2>&1 || true
app_scenes="$(python3 scripts/select_visual_scenes.py \
  --manifest visual-tests/scenes.json --platform android --kind app --requested "$scene_csv" | tr -d '\r')"
native_scenes="$(python3 scripts/select_visual_scenes.py \
  --manifest visual-tests/scenes.json --platform android --kind native --requested "$scene_csv" | tr -d '\r')"

run_gradle_capture() {
  local selected_scenes="$1"
  readiness_check || return 2
  ANDROID_SERIAL="$emulator_serial" ./gradlew :app:connectedDebugAndroidTest \
    -Pandroid.testInstrumentationRunnerArguments.class=com.kardinal.vpncontrol.ui.VisualCaptureInstrumentedTest \
    -Pandroid.testInstrumentationRunnerArguments.visualManifest="$repo_root/visual-tests/scenes.json" \
    -Pandroid.testInstrumentationRunnerArguments.visualScenes="$selected_scenes"
}

pull_device_capture() {
  local rc
  adb pull "$device_dir/." "$output_dir/" || {
    rc=$?
    echo "ADB pull failed for $1. Capture incomplete. Verify the original guest before retrying." >&2
    return "$rc"
  }
}

native_packages_absent() {
  # A missing or truncated ADB reply must not look like an empty package list.
  local packages
  if packages="$(adb shell 'pm list packages com.kardinal.vpncontrol 2>&1 && echo complete')"; then
    packages="${packages//$'\r'/}"
    [[ "$packages" == complete ]] && return 0
    if grep -Eq '^package:com\.kardinal\.vpncontrol(\.test)?$' <<< "$packages"; then
      echo "$native_scene retained a VPN Control app or test package. Verify ownership before cleanup. No retry." >&2
      return 1
    fi
  fi
  echo "$native_scene package state is unknown. Check the original device and packages before retrying." >&2
  return 1
}

if [[ -n "$app_scenes" ]]; then
  run_gradle_capture "$app_scenes"
  pull_device_capture "app scenes"
fi

if [[ -n "$native_scenes" ]]; then
  IFS=',' read -r -a native_scene_ids <<< "$native_scenes"
  for native_scene in "${native_scene_ids[@]}"; do
    # The instrumentation fixture owns the complete demo-mode state. Leave any prior
    # invocation first so SystemUI cannot accumulate duplicate Wi-Fi/status icons.
    adb shell am broadcast -a com.android.systemui.demo -e command exit >/dev/null 2>&1 || true
    if [[ "$native_scene" == "android-system-bars" ]]; then
      run_gradle_capture "$native_scene"
      pull_device_capture "$native_scene"
      continue
    fi
    case "$native_scene" in
      android-vpn-consent) focus_pattern='com.android.vpndialogs' ;;
      android-open-document|android-create-document) focus_pattern='documentsui' ;;
      android-camera-qr) focus_pattern='QrCaptureActivity' ;;
      android-share-chooser) focus_pattern='ChooserActivity' ;;
      android-package-installer) focus_pattern='PackageInstallerActivity' ;;
      android-vpn-notification) focus_pattern='NotificationShade' ;;
      *) echo "Unknown Android native scene: $native_scene" >&2; exit 1 ;;
    esac
    framebuffer_capture="$output_dir/.$native_scene-framebuffer.png"
    max_capture_attempts=1
    [[ "$native_scene" == "android-camera-qr" ]] && max_capture_attempts=2
    gradle_exit=1
    native_window_ready=false
    for capture_attempt in $(seq 1 "$max_capture_attempts"); do
      rm -f "$framebuffer_capture"
      adb shell rm -f \
        "$device_dir/$native_scene.ready" \
        "$device_dir/$native_scene.captured" \
        "$device_dir/$native_scene.png" >/dev/null
      if [[ "$native_scene" == "android-camera-qr" ]]; then
        # DocumentsUI and other preceding native activities can leave an asynchronous
        # SystemUI visibility transaction queued for the scanner. Start each QR attempt
        # from a stopped app and exited demo mode; the activity then converges fullscreen.
        adb shell am force-stop com.kardinal.vpncontrol >/dev/null
        adb shell am broadcast -a com.android.systemui.demo -e command exit >/dev/null
        if (( capture_attempt > 1 )); then
          echo "Retrying $native_scene after its first fail-closed capture attempt." >&2
        fi
        sleep 1
      fi
      run_gradle_capture "$native_scene" &
      gradle_pid=$!
      native_window_ready=false
      # Keep the readiness lease until Gradle settles, even if ADB drops mid-handshake.
      failed_step=""
      for _ in $(seq 1 600); do
        capture_ready="$(adb shell "test -f '$device_dir/$native_scene.ready' && echo ready || true" 2>/dev/null)" \
          || { failed_step=ready; break; }
        window_dump="$(adb shell dumpsys window 2>/dev/null)" \
          || { failed_step=focus; break; }
        if [[ "${capture_ready//$'\r'/}" == "ready" ]] && grep -q "mCurrentFocus.*$focus_pattern" <<< "$window_dump"; then
          adb exec-out screencap -p > "$framebuffer_capture" || { failed_step=screencap; break; }
          if [[ -s "$framebuffer_capture" ]]; then
            adb shell touch "$device_dir/$native_scene.captured" || { failed_step=acknowledgement; break; }
            native_window_ready=true
            break
          fi
        fi
        if ! kill -0 "$gradle_pid" >/dev/null 2>&1; then
          break
        fi
        sleep 0.1
      done
      gradle_exit=0
      wait "$gradle_pid" || gradle_exit=$?
      if [[ -n "$failed_step" ]]; then
        echo "$native_scene ADB $failed_step failed. Package state is unknown. Verify the guest before retrying." >&2
      elif (( gradle_exit == 0 )) && [[ "$native_window_ready" == true ]]; then
        break
      elif native_packages_absent; then
        (( capture_attempt == max_capture_attempts )) || continue
        echo "$native_scene capture failed (Gradle exit $gradle_exit). No app or test package remains." >&2
      fi
      (( gradle_exit == 0 )) || exit "$gradle_exit"
      exit 1
    done
    [[ "$native_window_ready" == true ]] || {
      echo "$native_scene did not display its expected native surface." >&2
      exit 1
    }
    [[ -s "$framebuffer_capture" ]] || {
      echo "The emulator framebuffer did not capture $native_scene." >&2
      exit 1
    }
    # Gradle confirmed the acknowledgement. The final image is already
    # local, so revalidate the lease without fetching a second screenshot.
    readiness_check
    mv "$framebuffer_capture" "$output_dir/$native_scene.png"
  done
fi

python3 - "$repo_root/visual-tests/scenes.json" "$output_dir" "$scene_csv" <<'PY'
import json
import pathlib
import sys

manifest = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
output = pathlib.Path(sys.argv[2])
selected = {value for value in sys.argv[3].split(",") if value}
missing = []
for scene in manifest["scenes"]:
    if "android" not in scene["platforms"]:
        continue
    scene_id = scene["id"]
    if selected and scene_id not in selected:
        continue
    if not (output / f"{scene_id}.png").is_file():
        missing.append(f"{scene_id}.png")
    if scene.get("geometry_required", True) and not (output / f"{scene_id}.geometry.json").is_file():
        missing.append(f"{scene_id}.geometry.json")
if missing:
    raise SystemExit("Android visual capture is incomplete: " + ", ".join(missing))
PY

target_sha="${VPN_CONTROL_VISUAL_TARGET_SHA:-$(git rev-parse HEAD)}"
stamp=(python3 scripts/visual_platform.py stamp --platform android --target-sha "$target_sha" --provider "$provider" --output "$output_dir")
if [[ -n "$scene_csv" ]]; then
  IFS=',' read -r -a scenes <<< "$scene_csv"
else
  scenes=()
  while IFS= read -r scene; do
    scenes+=("$scene")
  done < <(python3 - "$repo_root/visual-tests/scenes.json" <<'PY' | tr -d '\r'
import json
import sys
for scene in json.load(open(sys.argv[1], encoding="utf-8"))["scenes"]:
    if "android" in scene["platforms"]:
        print(scene["id"])
PY
  )
fi
for scene in "${scenes[@]}"; do
  stamp+=(--scene "$scene")
done
"${stamp[@]}" >/dev/null
