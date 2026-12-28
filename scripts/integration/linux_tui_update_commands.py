"""Fixed guest programs for the Linux public updater cases.

These constants are data. Only the caller's separately admitted operator
may run the reviewed procedure.
"""

INIT = (
    'umask 077; sudo -n cloud-init status --wait; . /etc/os-release; printf "%s\\n" "$PRETTY_NAME"; df '
    '-h /; test ! -e /opt/vpn-control; test ! -e "$HOME/.vpn-control-desktop"; test -c /dev/net/tun; '
    'sudo -n true; test -z "$(ip -o link show type tun)"; command -v pkexec; systemctl is-active '
    'polkit; uname -m; id -un'
)

# Only the two native pacman network calls receive the root-owned seed value.
# Never source the file, export it into the session or change sudo's policy.
ARCH_PROXY = r"""
pacman_env=()
policy=/etc/fixture-pacman-proxy
if [[ -e "$policy" || -L "$policy" ]]; then
    [[ -f "$policy" && ! -L "$policy" ]] || exit 78
    [[ $(stat -c '%u:%g:%a:%h' "$policy") == 0:0:644:1 ]] || exit 78
    IFS= read -r endpoint < "$policy" || exit 78
    [[ $(stat -c %s "$policy") == $((${#endpoint} + 1)) ]] || exit 78
    [[ $endpoint =~ ^http://[0-9.]{7,15}:[1-9][0-9]{3,4}$ ]] || exit 78
    pacman_env=("http_proxy=$endpoint" "https_proxy=$endpoint")
fi
"""

ARCH = (
    'umask 077; test -z "$(ip -o link show type tun)"; test ! -f /var/lib/pacman/db.lck; test ! -e '
    '/opt/vpn-control; test ! -e /var/lib/vpn-control-install-jobs; if ps -C vpn-control -C sing-box '
    '-C pacman -C packagekitd -C pkexec -o comm=; then exit 78; fi; packages=(libcap '
    'desktop-file-utils hicolor-icon-theme xorg-server-xvfb xterm xorg-fonts-misc xdotool xorg-xauth '
    'xorg-xdpyinfo ttf-dejavu openssh util-linux python tar gzip gawk curl procps-ng iproute2 glibc '
    'findutils fontconfig mesa gtk3); test ! -f "deps-plan-deps"; pacman -Q >"deps-begin-deps"; '
    + ARCH_PROXY +
    'sudo -n env LC_ALL=C "${pacman_env[@]}" pacman -Syu --needed --noconfirm --print --print-format \'%n %v\' "${packages[@]}" '
    '>"deps-plan-deps" 2>"deps-plan-errors-deps"; if grep -Ei \'(^vpn-control '
    '|[Cc]onflict|[Ee]rror:|[Rr]eplac(e|ing) )\' "deps-plan-deps" "deps-plan-errors-deps"; then exit '
    '79; fi; sudo -n env LC_ALL=C "${pacman_env[@]}" pacman -Su --needed --noconfirm "${packages[@]}" >"deps-out-deps" '
    '2>&1; sudo -n pacman -Dk; pacman -Q "${packages[@]}" >"deps-end-deps"; command -v xterm Xvfb '
    'xdotool ssh-keygen setcap getcap script; test ! -e /opt/vpn-control; test ! -f '
    '/var/lib/pacman/db.lck; printf "%s\\n" \'dependencies verified\''
)

FEDORA = (
    'umask 077; packages=(xorg-x11-server-Xvfb xterm xdotool xorg-x11-fonts-misc xorg-x11-xauth '
    'util-linux-script openssh-clients xdg-utils); test ! -f "deps-plan-deps"; rc=0; sudo -n env '
    'LC_ALL=C dnf --assumeno install "${packages[@]}" >"deps-plan-deps" 2>&1 || rc=$?; test $rc -eq 1 '
    "|| test $rc -eq 0; if grep -Ei '([Nn]o "
    'match|^[[:space:]]*[Rr]emov(e|ing|als?):|[Ee]rasing|[Dd]owngrade|vpn-control|[Ff]ailed to '
    'resolve|[Cc]onflict)\' "deps-plan-deps"; then exit 78; fi; grep -qE \'Installing|Nothing to do\' '
    '"deps-plan-deps"; sudo -n env LC_ALL=C dnf -y install "${packages[@]}" >"deps-out-deps" 2>&1; '
    'sudo -n rpm --verifydb; test ! -e /opt/vpn-control; rpm -q xdg-utils; sudo -n dnf '
    "--disablerepo='*' --setopt=install_weak_deps=False install --help >/dev/null; command -v xterm "
    'Xvfb xdotool ssh-keygen script; printf "%s\\n" \'dependencies verified\''
)

UBUNTU = (
    'umask 077; packages=(xterm xfonts-base xvfb xdotool xauth x11-utils); test ! -f '
    '"$HOME/deps-plan-deps"; sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -s '
    '--no-install-recommends install "${packages[@]}" >"$HOME/deps-plan-deps" 2>&1; if grep -Eq '
    '\'^(Remv |Inst vpn-control )\' "$HOME/deps-plan-deps"; then exit 78; fi; sudo -n env '
    'DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends install "${packages[@]}" '
    '>"$HOME/deps-out-deps" 2>&1; sudo -n dpkg --audit; command -v xterm Xvfb xdotool; test -z "$(sudo '
    '-n dpkg --audit)"'
)

RPM_READINESS = (
    'umask 077; test ! -f boot-readiness.json; rc=0; export LC_ALL=C.UTF-8; /usr/bin/sudo -n '
    '/usr/bin/cloud-init status --long --format=json >boot-readiness.json || rc=$?; python3 -IB - '
    '"$rc" <<\'PY\'\n'
    r'''from pathlib import Path
import sys,platform,json,pwd,os
r=json.loads(Path('boot-readiness.json').read_bytes())
message='Failed to set the hostname to vpn-install-x86 (vpn-install-x86)'
if r.get('errors')!=[] or r.get('status')!='done' or r['datasource']!='nocloud' or r.get('stage')!=None:raise ValueError('initialization unfinished')
issues=r['recoverable_errors']
assert sys.argv[1] in ('0','2')
if sys.argv[1]=='2':
 assert r['extended_status']=='degraded done' and list(issues)==['WARNING'] and issues['WARNING'] and set(issues['WARNING'])=={message}
else:assert sys.argv[1]=='0' and not issues
s=platform.freedesktop_os_release()
assert (s['ID'],s['VERSION_ID'],s['VARIANT_ID'])==('fedora','44','cloud')
assert (platform.node(),platform.machine(),os.getuid(),os.getgid())==('vpn-install-x86','x86_64',1000,1000)
assert Path('/etc/hostname').read_text().strip()==platform.node()
print('Original init status confirmed against current static and running hostname')
PY
'''
    'test "$(hostnamectl hostname)" = vpn-install-x86; test ! -e /opt/vpn-control; test ! -e '
    '"$HOME/.vpn-control-desktop"; test -c /dev/net/tun; sudo -n true; test -z "$(ip -o link show type '
    'tun)"; command -v pkexec keytool rpm dnf; systemctl is-active polkit; uname -m; id -un; df -h /; '
    'rpm -q --whatprovides java-headless; sudo -n rpm --verifydb; for c in vpn-control sing-box pkexec '
    'apt dpkg dnf dnf5 rpm pacman packagekitd; do if pgrep -x "$c"; then exit 78; fi; done'
)

SETTLE = (
    'umask 077; test -z "$(ip -o link show type tun)"; test "$(passwd -S vpnfixture |cut -f2 -d\' \')" = '
    'L; test ! -f /var/lib/pacman/db.lck; if ps -C vpn-control -C sing-box -C pkexec -C pkttyagent -C '
    'apt -C apt-get -C dpkg -C dnf -C dnf5 -C pacman -C rpm -C xterm -C Xvfb -C trayer -o comm=;then '
    "exit 71;fi; sudo -n /usr/bin/python3 -IB - <<'PY'\n"
    r'''from pathlib import Path
import hashlib,sys,os,json
s=Path('/var/lib/vpn-control-parity/@ROLE@')
ready=s/'server-state/ready.json'
assert ready.stat().st_uid==0 and ready.is_file() and ready.resolve()==ready and hashlib.sha256(ready.read_bytes()).hexdigest()=='@READY@'
proc=Path('/proc/@PID@')
assert int((proc/'stat').read_bytes().rsplit(b') ',1)[1].split()[19])==@TICKS@
args=(proc/'cmdline').read_bytes().split(b'\0')
assert proc.stat().st_uid==0 and os.fsencode(s/'scripts/prepare_desktop_update_fixture.py') in args and b'serve' in args and os.fsencode(ready) in args
jobs=Path('/var/lib/vpn-control-install-jobs')
p,=jobs.glob('*/status.json')
r=json.loads(p.read_bytes())
assert r['phase']=='SUCCEEDED' and r['code']=='OK' and p.parent.name==r['jobId']
assert (jobs/'gate-linux').read_bytes()==bytes(17)
assert not any(Path('/home/vpnfixture').glob('case-install-*/**/private-fixture-auth'))
assert not any(Path('/home/vpnfixture').glob('case-*/**/activation.port'))
print('Original fixture server generation confirmed. One protected success, gate clear, no credential folder or workspace owner.')
PY
'''
    'for i in {0..180};do if ! ps -C packagekitd -o comm= >/dev/null;then echo idle;exit 0;fi;sleep '
    '2;done;exit 78'
)

SETTLED = (
    'Original fixture server generation confirmed. One protected success, gate clear, no credential '
    'folder or workspace owner.\n'
    'idle\n'
)

WAIT = r'''
import subprocess as sp,time,os
end=time.monotonic()+360
while True:
 actors=set(sp.check_output(["ps","-eo","comm="],stdin=sp.DEVNULL,text=True).split())
 assert actors and not actors.intersection("vpn-control sing-box pkexec pkttyagent apt apt-get dpkg rpm dnf dnf5 pacman xterm trayer".split())
 assert not sp.check_output(["ip","-o","link","show","type","tun"],stdin=sp.DEVNULL)
 assert not os.path.lexists("/var/lib/pacman/db.lck")
 if "packagekitd" not in actors:break
 assert time.monotonic()<end
 time.sleep(2)
'''
CLEAN = r'''
import os
for path in ("/opt/vpn-control","/var/lib/vpn-control-install-jobs","/var/lib/vpn-control-parity",
             "/home/vpnfixture/.vpn-control-desktop","/usr/local/bin/vpn-control","/usr/bin/vpn-control"):
 assert not os.path.lexists(path)
'''
BASE_CHECK = r'''
import sys,hashlib,os,json,stat
from pathlib import Path
for name,digest in json.loads(sys.argv[1]).items():
 p=Path(name)
 assert p.resolve(strict=True)==p
 s=p.lstat()
 assert stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022 and 0<s.st_size<=128<<20
 with p.open("rb") as f:assert hashlib.file_digest(f,"sha256").hexdigest()==digest
'''


# The frozen DEB/Arch worker creates its tree under the guarded 077 mask.
# Publish only the files needed by linux_tui_install.setup and the Arch base
# verifier after the worker succeeds. Never relax the mask around that worker.
PUBLIC_STAGE = r'''
import hashlib,json,os,stat,sys
from contextlib import ExitStack
from pathlib import Path
dist,correlation,digest=sys.argv[1:]
def check(ok):
    if not ok: raise ValueError("unqualified public stage")
check(os.geteuid()==0 and dist in ("ubuntu","arch"))
root=Path("/var/lib/vpn-control-parity")
stage=root/(dist+"-update")
folders=[root,stage,stage/"fixture"]
ext="deb" if dist=="ubuntu" else "tar.gz"
names=["fixture/fixture-receipt.json","base."+ext,"target."+ext]
if dist=="arch":
    folders.extend((stage/"fixture/packages",stage/"fixture/packages/base"))
    names.append("fixture/packages/base/vpn-control-arch-x86_64-2.3.19.tar.gz")
def trusted(p,mode):
    s=p.lstat()
    check(s.st_uid==0 and s.st_mode==mode and p.resolve(strict=True)==p)
    if stat.S_ISREG(s.st_mode): check(s.st_nlink==1)
    return s
def opened(p,mode,limit):
    s=trusted(p,stat.S_IFREG|mode)
    check(0<s.st_size<=limit)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    f=stack.enter_context(os.fdopen(fd,"rb"))
    check(os.path.samestat(s,os.fstat(fd)))
    return f
def publish(p,fd,mode):
    check(os.path.samestat(p.lstat(),os.fstat(fd)))
    os.fchmod(fd,stat.S_IMODE(mode))
    os.fsync(fd)
    check(os.path.samestat(trusted(p,mode),os.fstat(fd)))
for p in reversed(root.parents):
    s=p.lstat()
    check(s.st_uid==0 and stat.S_ISDIR(s.st_mode) and not s.st_mode&0o022)
with ExitStack() as stack:
    dirs=[]
    for p in folders:
        s=trusted(p,stat.S_IFDIR|0o700)
        fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        stack.callback(os.close,fd)
        check(os.path.samestat(s,os.fstat(fd)))
        dirs.append((p,fd))
    trusted(stage/"server-state",stat.S_IFDIR|0o700)
    for rel in ("worker-intent.json","public-fixture.json","trust.jks"):
        trusted(stage/rel,stat.S_IFREG|0o644)
    raw=opened(stage/"transfer-manifest.json",0o600,65536).read(65537)
    check(len(raw)<=65536 and hashlib.sha256(raw).hexdigest()==digest)
    inv=json.loads(raw)
    check(inv["guestRole"]==stage.name and inv["correlationId"]==correlation)
    files=[]
    for rel in names:
        p=stage/rel
        f=opened(p,0o600,1<<30)
        files.append((p,f))
        check(inv["files"]["guest/"+rel]==dict(sizeBytes=os.fstat(f.fileno()).st_size,
              sha256=hashlib.file_digest(f,"sha256").hexdigest()))
    for p,f in files:
        publish(p,f.fileno(),stat.S_IFREG|0o444)
    for p,fd in reversed(dirs):
        publish(p,fd,stat.S_IFDIR|0o711)
'''
