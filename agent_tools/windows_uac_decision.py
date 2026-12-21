"""One closed answer to an open UAC prompt on an owned Windows fixture.

``vm_workflow windows-uac-decision`` takes exactly host, environment, correlationId,
prompt and decision. Proof comes before any key: reviewed pixel crops read through QMP,
and a SYSTEM census of consent.exe, the owner's pending event and the UAC policy.
Nothing runs on the secure desktop. Deny is one Esc and opens no credential. Approve
reads the approving account's secret only through SecretFile and passes it over SSH
stdin to a detached memory-only child: final-administrator.secret, or, for the one
row of APPROVERS, the clone's second administrator's second-administrator.secret.
The credential prompt offers the fixture administrator first, so that row may reach its own account by a reviewed
keyboard route: closed navigation keys, each sent only into a frame that shows its own reviewed step, and the
secret only into a frame that shows the second administrator selected with an empty, focused password box.
A create-only burn per prompt precedes the first key,
so a lost reply never types twice, and a repeat is a status packet with no key path.
The reply is an acknowledgement: it never claims that the approval or the product
outcome succeeded. This module is a leaf; no sign-in packet embeds it, and
readiness_windows._source_pins does not list it.

``vm_workflow windows-uac-review`` takes the same five fields and needs no profile. It runs
the same admission, makes the decision's own single journaled pointer move when the display
is black, retains the post-wake frame privately for review and stops: no burn, no key, no
credential and no decision journal, so the prompt stays open for a decision within the gate. Once a
second administrator's route has reviewed steps, a review of that row burns the prompt, sends those steps'
keys under the same gates and keeps the frame after the last one, the next step's review: never a secret.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace
from uuid import UUID, uuid5
import zlib

from . import native_scenario_execution as execution
from . import windows_active_tun_case as active_tun
from . import readiness_windows_login as login
from . import readiness_windows_remote as packets
from . import ssh_transport as transport
from .private_credential_file import SecretFile
from .readiness_windows_login import PrivateInputUnknown, enter_private, ppm, private_keys

_EXECUTING_CODE = inspect.currentframe().f_code

PROMPTS = ("install-helper", "vpn-broker")
DECISIONS = ("approve", "deny")
INPUT_FIELDS = frozenset({"host", "environment", "correlationId", "prompt", "decision"})
GATE_SECONDS = 30
PROMPT_AGE_SECONDS = 90
CLOSE_WAIT_MILLISECONDS = 20000
OWNER_WAIT_SECONDS = 70
SUBMIT_SECONDS = 100
ATTEMPT_LIMIT = 16
DARK_LEVEL = 110
# The rightmost columns the parked arrow may cover (_uac_park): no reviewed region reaches them.
_PARK_COLUMNS = 32
_HELPER_IMAGE = {"install-helper": "vpn-control-install-helper.exe", "vpn-broker": "vpn-control-vpn-broker.exe",
                 "qualification": "whoami.exe"}
# The guest row's typed refusal when the ordinary desktop was not settled before its request (a75acf02: a prompt raised
# behind the Start menu goes to the taskbar). Published by windows_ordinary_process_owner.interactive_desktop; a census
# that finds it refuses the review and the decision before any pointer move or key.
_UNSETTLED_EVENT = {"install-helper": "update-interactive-desktop-unsettled", "vpn-broker": "scoped-tun-interactive-desktop-unsettled",
                    "qualification": ""}
_DECISION_NAMESPACE = "windows-uac-decision"
_REVIEW_NAMESPACE = "windows-uac-review"
_DECISIONS = ".runtime/windows-uac-decisions"
_REVIEWS = ".runtime/windows-uac-reviews"
# native_scenario_windows._LOCAL_STATE, where the driver keeps a job's records; a test holds the two equal.
_SCENARIO_LOCAL = (".rag_index", "native-scenario-windows")
# After the one pointer move, frames are read for this long before a black display refuses. Reading moves nothing.
REVIEW_SETTLE_SECONDS = 10
REVIEW_FRAME_BYTES = 16 * 1024 ** 2
# A review reply carries its frame: base64 of the deflated PPM, which is never larger than the frame bound plus framing.
REVIEW_REPLY_BYTES = 24 * 1024 ** 2
_REVIEW_TERMINAL = frozenset({"state", "operationId", "attempt", "decision", "prompt", "consent", "frameSha256", "frameBytes", "width", "height",
                              "pointerMoved", "wakeMilliseconds", "route", "promptAnswered", "replayAllowed"})
_PROFILE_FIELDS = frozenset({"schemaVersion", "deploymentId", "prompt", "width", "height", "crops", "field", "reviewedFrameSha256"})
# On a clone with a second Administrators account (windows_vm_unattend secondAdministrator) a credential prompt offers more
# than one account. An approve profile there also names its approver and one more crop, the account name the prompt shows
# selected, so a key is typed only into the account whose secret it is. Each approver has its own profile.
_ACCOUNT_FIELDS = frozenset({"approver", "account"})
# The account each approve row types. Closed: the different-admin row answers with the second administrator, whose
# secret windows_vm_deploy.start made beside the fixture's own; every other approve row with the fixture administrator,
# whose secret secure rotated to final-administrator.secret. The census reads the SID of the same account by name.
APPROVERS = {"windows-public-update.different-admin": "second-administrator"}
APPROVER_ROLES = ("administrator", "second-administrator")
_APPROVER_ACCOUNT = {"administrator": "administrator", "second-administrator": "secondAdministrator"}
_APPROVER_SECRET = {"administrator": "final-administrator.secret", "second-administrator": "second-administrator.secret"}
# The second administrator's reviewed route. Native NE3 (run 62eec3c9): the Windows 11 credential prompt of
# different-admin preselects the fixture administrator, and the second one is reached only through "More choices".
# The clone has no absolute pointer, so the route is keys only: each step is a reviewed frame (exact crops, found at
# one vertical offset) and the one closed key the reviewer chose for it. A key is sent only into a frame that shows
# its step, and the next step counts only once that step's crops changed. The final profile pins the steps' digests and
# adds a focus crop at the password box. Steps are made one review run at a time (reviewed_uac_step).
ROUTE_KEYS = {"tab": ("tab",), "shift-tab": ("shift", "tab"), "ret": ("ret",), "spc": ("spc",), "down": ("down",), "up": ("up",)}
ROUTE_STEPS = 6
ROUTE_STEP_SECONDS = 10
# How close above or below the field a final profile's focus crop lies: the box's focused border, not its text.
_FOCUS_REACH = 8
# How far above the field a routed profile's account crop ends: the selected credential's name over its own password
# box, not a tile name elsewhere in the expanded list.
_ACCOUNT_REACH = 96
# A new identity region's boundary band: 1 px outside it and its outer 2 px (uac-crop-antialiased-control-edge,
# NG5 9aa29f7b). No band pixel may lie on a strong non-straight edge: a step of at least _EDGE_STEP in some channel to a
# 4-neighbour. The secure desktop redrew one anti-aliased corner pixel of a button 1 level apart between two renders of
# the same prompt, so a crop whose boundary sits on a control edge stops matching; a crop inset 3 px from its text or
# control keeps only flat fill in its band. Flat fill and the dialog's 1-level shading lines step by 0 or 1; the
# weakest control edge of a reviewed frame steps by 12 (body to footer), its anti-aliased corners by 140 or more.
_EDGE_MARGIN = 2
_EDGE_STEP = 8
_ROUTE_FIELDS = frozenset({"route", "focus"})
_STEP_FIELDS = frozenset({"schemaVersion", "deploymentId", "prompt", "approver", "step", "after", "width", "height", "crops", "field",
                          "key", "reviewedFrameSha256"})
_ROUTE_REASON = "instance_uac_route_unrecognized"
_ATTEMPT_INTENT = re.compile(r"attempt-([0-9]{4})\.intent\.json\Z")
_ROOT_FORM = r"C:\\Users\\[A-Za-z0-9_.-]{1,64}\\AppData\\Local\\VpnControlOrdinary-"
_SID_FORM = re.compile(r"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\Z")
_BIRTH_FORM = re.compile(r"[1-9][0-9]{0,19}\Z")
_LITERAL = re.compile(r"[A-Za-z0-9_.:\\ -]{0,512}\Z")
_PUBLIC_REASON = re.compile(r"instance_[a-z_]{1,64}\Z")
# Refusals that prove only "not yet": a hold or an early call, a read or the lock that failed, or nothing sent.
# Any other refusal saw the prompt due or the fixture wrong, so the prompt is left to expire and a repeat
# returns that refusal with no packet. The status token outlives the prompt; this keeps a polling client cheap.
_RETRY_REASONS = frozenset({"instance_uac_event_not_pending", "instance_uac_census_unavailable", "instance_operator_busy",
                            "instance_guest_program_failed", "instance_original_guest_pending", "instance_guest_output",
                            "instance_guest_output_bound", "instance_guest_exec_ack", "uac_transport_unsubmitted",
                            "uac_credential_unavailable"})
# A gate that searched its whole GATE_SECONDS and found no consent prompt: "not yet" for this many gates in all (about
# a prompt's own 90 s age bound of searching), then final like any refusal that saw the prompt due (_final_refusal).
_LATE_PROMPT_REASON = "instance_uac_consent_absent"
LATE_PROMPT_GATES = 3
# A review may also follow one that saw the display still black. The pointer journal forbids a second move, so a
# later review only reads the census and frames: a slow wake costs a call, not the run. The decision keeps its rule.
_REVIEW_RETRY_REASONS = _RETRY_REASONS | {"instance_uac_display_black"}


def _update_row(decision, event, field, value, variant=None):
    return {"prompt": "install-helper", "decision": decision, "event": event, "field": field, "value": value, "variant": variant,
            "sidEvent": "update-uac-action-pending", "sidField": "approvingAdminSid"}


def _approve_update(variant):
    return _update_row("approve", "update-uac-action-pending", "action", "approve-current-prompt", variant)


# Closed table: one prompt per scenario, by dotted scenario name. A hold-current-prompt event matches
# no row, so an early call refuses and burns nothing. A name reaches a guest only once RECIPES lists it.
ROWS = {
    "windows-public-update.uac-denied": _update_row("deny", "update-uac-action-pending", "action", "deny-current-prompt", "uac-denied"),
    **{"windows-public-update." + variant: _approve_update(variant)
       for variant in ("success-off", "success-reconnect", "success-explicit-off", "different-admin", "wait-client-loss",
                       "participating-copy-lock", "native-install-failed", "protected-storage-rejected")},
    "windows-public-update.install-cancelled": _update_row(
        "approve", "update-install-cancel-requested-before-authorization", "freshPromptAction",
        "approve-current-prompt-after-cancellation-request"),
    "windows-public-update.installer-wait-client-loss": _update_row(
        "approve", "update-installer-wait-client-lost", "freshPromptAction",
        "approve-current-prompt-after-wait-client-loss"),
    "windows-scoped-tun.restart-deny": {"prompt": "vpn-broker", "decision": "deny", "event": "scoped-tun-awaiting-current-input",
                                        "field": "variant", "value": "restart-deny", "variant": None,
                                        "sidEvent": "scoped-tun-awaiting-current-input", "sidField": "expectedApprovingAdminSid"},
    "windows-scoped-tun.restart-grant": {"prompt": "vpn-broker", "decision": "approve", "event": "scoped-tun-awaiting-current-input",
                                         "field": "variant", "value": "restart-grant", "variant": None,
                                         "sidEvent": "scoped-tun-awaiting-current-input", "sidField": "expectedApprovingAdminSid"},
    # Find Best's one prompt: its first verified candidate's broker. A denial (1223) ends the search CANCELLED, so no
    # second prompt follows it; a later prompt of the same operation finds this decision already answered.
    "windows-scoped-tun.find-best-deny": {"prompt": "vpn-broker", "decision": "deny", "event": "scoped-tun-awaiting-current-input",
                                          "field": "variant", "value": "find-best-deny", "variant": None,
                                          "sidEvent": "scoped-tun-awaiting-current-input", "sidField": "expectedApprovingAdminSid"},
    "windows-scoped-tun.find-best-grant": {"prompt": "vpn-broker", "decision": "approve", "event": "scoped-tun-awaiting-current-input",
                                           "field": "variant", "value": "find-best-grant", "variant": None,
                                           "sidEvent": "scoped-tun-awaiting-current-input", "sidField": "expectedApprovingAdminSid"},
    # The configuration grants and the commit-readiness fault raise the same restart prompt; vpn-prepare-failure raises none.
    **{"windows-scoped-tun." + variant: {"prompt": "vpn-broker", "decision": "approve", "event": "scoped-tun-awaiting-current-input",
                                         "field": "variant", "value": variant, "variant": None,
                                         "sidEvent": "scoped-tun-awaiting-current-input", "sidField": "expectedApprovingAdminSid"}
       for variant in ("generated-grant", "custom-grant", "large-grant", "vpn-commit-failure", "sibling-grant")},
    # windows_tun_reserved_cases: two grants on the collector route and the squat row, approved with no collector. Each
    # publishes its one awaiting event only after its correlation journal (and the squat folder) exists.
    **{"windows-scoped-tun." + variant: {"prompt": "vpn-broker", "decision": "approve", "event": "scoped-tun-awaiting-current-input",
                                         "field": "variant", "value": variant, "variant": None,
                                         "sidEvent": "scoped-tun-awaiting-current-input", "sidField": "expectedApprovingAdminSid"}
       for variant in ("resources-grant", "ssh-grant", "stage-squat")},
}
# Reached only through execute(direct=True), never through MCP: the first rung of a direct proof, one name per answer.
DIRECT_ROWS = {
    "windows-uac-qualification." + answer: {"prompt": "qualification", "decision": answer, "event": "child-intent", "field": "label",
                                            "value": "qualification", "variant": None, "sidEvent": None, "sidField": None}
    for answer in DECISIONS
}

_PRELUDE = ("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\n"
            "if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18'){throw 'SYSTEM_REQUIRED'}\n")

_SEED_BROKER = r"""# Only for the second prompt. The ordinary event alone cannot vouch for an elevated process.
if($events.Count -eq 1 -and $r.helpers -eq 1){
 $parent=$root.Substring($root.Length-36)
 $dir='C:\ProgramData\tun-seed-evidence-'+$parent
 $path=Join-Path $dir 'seed-ready.json'
 foreach($item in @($dir,$path)){
  if(([IO.File]::GetAttributes($item) -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'UAC_SEED_REPARSE'}
  $acl=Get-Acl -LiteralPath $item
  $trusted=@('S-1-5-18','S-1-5-32-544')
  if(!$acl.AreAccessRulesProtected -or $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $trusted){throw 'UAC_SEED_OWNER'}
  $rules=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])
  if($rules.Count -ne 3){throw 'UAC_SEED_ACL'}
  foreach($rule in $rules){
   if($rule.IdentityReference.Value -in $trusted){continue}
   if($rule.IdentityReference.Value -ne 'S-1-5-32-545' -or ([int]$rule.FileSystemRights -band (-bnot 0x1200a9)) -ne 0){throw 'UAC_SEED_ACCESS'}
  }
 }
 $proof=Read-Owned $path
 $native=$proof.native
 $event=Read-Owned (Join-Path $root $events[0].name)
 $actor=$native.observations.helperActor
 if($proof.stage -cne 'seed-ready' -or $native.stage -cne 'ready' -or $proof.ordinaryTaskOperationId -cne $parent -or $native.ordinaryTaskOperationId -cne $parent -or !$native.productOperationId -or $native.productOperationId -cne $event.value.seedProductOperationId -or $actor.token.elevated -ne 1){throw 'UAC_SEED_JOIN'}
 $proc=@($all|Where-Object{$_.Name -ieq $helper})[0]
 $p=Get-Process -Id ([int]$proc.ProcessId)
 $owner=Invoke-CimMethod -InputObject $proc -MethodName GetOwnerSid -OperationTimeoutSec 5
 if($owner.ReturnValue -ne 0 -or $p.Path -ine $proc.ExecutablePath -or $p.SessionId -ne $proc.SessionId){throw 'UAC_SEED_PROCESS'}
 $hash=(Get-FileHash -LiteralPath $p.Path -Algorithm SHA256).Hash.ToLowerInvariant()
 $events[0].seed=[ordered]@{pid=$actor.pid;birth=[string]$actor.creationFileTime;image=$actor.image;sha256=$actor.sha256;sid=$actor.token.sid;sessionId=$actor.token.sessionId}
 $events[0].live=[ordered]@{pid=$p.Id;birth=$p.StartTime.ToFileTimeUtc().ToString();image=$p.Path;sha256=$hash;sid=$owner.Sid;sessionId=$p.SessionId}
 if($p.HasExited){throw 'UAC_SEED_EXIT'}
}
"""

_CENSUS = r"""$root=__ROOT__;$kind=__KIND__;$field=__FIELD__;$sidKind=__SID_KIND__;$sidField=__SID_FIELD__;$administrator=__ADMINISTRATOR__;$helper=__HELPER__;$unsettledKind=__UNSETTLED_KIND__
function Read-Owned([string]$path){
 $stream=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
 try{
  if($stream.Length -gt 262144){throw 'UAC_EVENT_BOUND'}
  $raw=New-Object byte[] ([int]$stream.Length);$at=0
  while($at -lt $raw.Length){$count=$stream.Read($raw,$at,$raw.Length-$at);if($count -le 0){throw 'UAC_EVENT_SHORT'};$at+=$count}
 }finally{$stream.Dispose()}
 return ([Text.UTF8Encoding]::new($false,$true).GetString($raw)|ConvertFrom-Json)
}
function Named([string]$wanted){
 if([String]::IsNullOrEmpty($wanted)){return @()}
 $pattern='\Aevent-[0-9]{6}-'+[regex]::Escape($wanted)+'\.json\z'
 return @(Get-ChildItem -LiteralPath $root -File -Force|Where-Object{$_.Name -cmatch $pattern}|Select-Object -First 8)
}
$events=@(foreach($file in (Named $kind)){$e=Read-Owned $file.FullName;[ordered]@{name=[string]$file.Name;operationId=[string]$e.operationId;value=[string]$e.value.$field;variant=[string]$e.value.variant}})
$sids=@(foreach($file in (Named $sidKind)){$e=Read-Owned $file.FullName;[string]$e.value.$sidField})
$unsettled=@(foreach($file in (Named $unsettledKind)){[string]$file.Name})
$parked=@(foreach($name in @('owner-parked.json','task-owner-parked.json')){if(Test-Path -LiteralPath (Join-Path $root $name)){$name}})
$policy=Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
$preload=(Get-ItemProperty -LiteralPath 'Registry::HKEY_USERS\.DEFAULT\Keyboard Layout\Preload').'1'
$adminSid=(Get-LocalUser -Name $administrator).SID.Value
$boot=(Get-CimInstance Win32_OperatingSystem -OperationTimeoutSec 5).LastBootUpTime.ToUniversalTime().ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture)
$appinfo=[int](Get-CimInstance Win32_Service -Filter "Name='Appinfo'" -OperationTimeoutSec 5).ProcessId
$all=@(Get-CimInstance Win32_Process -OperationTimeoutSec 10)
$consents=@(foreach($c in @($all|Where-Object{$_.Name -ieq 'consent.exe'}|Select-Object -First 8)){
 $p=Get-Process -Id ([int]$c.ProcessId);$start=$p.StartTime.ToUniversalTime();$sig=Get-AuthenticodeSignature -LiteralPath ([string]$c.ExecutablePath)
 [ordered]@{pid=[int]$c.ProcessId;birth=$start.ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture);sessionId=[int]$c.SessionId;image=[string]$c.ExecutablePath;signature=[string]$sig.Status;signer=[string]$sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName,$false);parentIsAppinfo=([int]$c.ParentProcessId -eq $appinfo);ageSeconds=[int][math]::Floor(([DateTime]::UtcNow-$start).TotalSeconds)}
})
$r=[ordered]@{policy=[ordered]@{enableLua=[int]$policy.EnableLUA;promptOnSecureDesktop=[int]$policy.PromptOnSecureDesktop;consentPromptBehaviorUser=[int]$policy.ConsentPromptBehaviorUser};preload=[string]$preload;adminSid=[string]$adminSid;bootFileTimeUtc=[string]$boot;events=$events;sidValues=$sids;parked=$parked;unsettled=$unsettled;consents=$consents;helpers=@($all|Where-Object{$_.Name -ieq $helper}).Count}
[Console]::WriteLine(($r|ConvertTo-Json -Depth 6 -Compress))
"""

_EXIT = r"""$process=Get-Process -Id __PID__ -ErrorAction SilentlyContinue
$gone=$null -eq $process
if(-not $gone){$gone=$process.StartTime.ToUniversalTime().ToFileTimeUtc().ToString([Globalization.CultureInfo]::InvariantCulture) -cne '__BIRTH__'}
if(-not $gone){$gone=$process.WaitForExit(__WAIT__)}
[Console]::WriteLine((@{gone=[bool]$gone}|ConvertTo-Json -Compress))
"""


def _ps_literal(value):
    """A closed token as a PowerShell literal; quotes and control characters never reach a program."""
    if type(value) is not str or _LITERAL.fullmatch(value) is None:
        raise ValueError("windows_uac_literal")
    return "'" + value + "'"


def approver_of(scenario):
    """The account an approve row's answer types: its APPROVERS role, otherwise the fixture administrator."""
    return APPROVERS.get(scenario, "administrator")


def _profile_name(prompt, approver):
    return prompt + (".json" if approver == "administrator" else "." + approver + ".json")


def _step_name(prompt, approver, number):
    return prompt + "." + approver + ".step-%02d.json" % number


def _step_frame_name(prompt, approver, number):
    return prompt + "." + approver + ".step-%02d.frame.ppm" % number


def census_source(row, context, administrator):
    """The fixed read-only SYSTEM census of one closed row; ASCII, and every value is a checked token."""
    source = _PRELUDE + _CENSUS
    if row == _ACTIVE_TUN_PHASE_ROWS["find-best"]:
        source = _replace_once(source, "[Console]::WriteLine(", _SEED_BROKER + "[Console]::WriteLine(")
    for marker, value in (("__ROOT__", context["operationRoot"]), ("__KIND__", row["event"]), ("__FIELD__", row["field"]),
                          ("__SID_KIND__", row["sidEvent"] or ""), ("__SID_FIELD__", row["sidField"] or ""),
                          ("__ADMINISTRATOR__", administrator), ("__HELPER__", _HELPER_IMAGE[row["prompt"]]),
                          ("__UNSETTLED_KIND__", _UNSETTLED_EVENT[row["prompt"]])):
        if source.count(marker) != 1:
            raise ValueError("windows_uac_census_marker")
        source = source.replace(marker, _ps_literal(value))
    source.encode("ascii")
    return source


# Everything from here to _uac_review_status_open runs on the VM host, embedded by inspect.getsource.
def _uac_load(path):
    """One bounded private receipt, read once."""
    import json,os,stat
    descriptor=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info=os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode)or info.st_uid!=os.geteuid()or stat.S_IMODE(info.st_mode)!=0o600 or not 0<info.st_size<=65536:raise ValueError('instance_uac_receipt')
        raw=os.read(descriptor,65537)
        if len(raw)!=info.st_size:raise ValueError('instance_uac_receipt')
    finally:os.close(descriptor)
    value=json.loads(raw)
    if type(value)is not dict:raise ValueError('instance_uac_receipt')
    return value

def _uac_create(path,value):
    """Create-only, whole and durable before it returns: the burn and the journal precede the first key.

    The name appears only with every byte behind it, because the decide parent and status read these files
    while an owner may still be writing them. A link to a complete file publishes it and refuses an existing name.
    """
    import json,os,uuid
    raw=(json.dumps(value,sort_keys=True,separators=(',',':'))+'\n').encode();offset=0
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);temporary='.'+path.name+'.'+uuid.uuid4().hex+'.tmp'
    try:
        descriptor=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
        try:
            while offset<len(raw):offset+=os.write(descriptor,raw[offset:])
            os.fsync(descriptor)
        finally:os.close(descriptor)
        os.link(temporary,path.name,src_dir_fd=directory,dst_dir_fd=directory,follow_symlinks=False)
    finally:
        try:
            try:os.unlink(temporary,dir_fd=directory)
            except FileNotFoundError:pass
        finally:
            try:os.fsync(directory)
            finally:os.close(directory)

def _uac_birth(pid):
    try:
        with open('/proc/'+str(pid)+'/stat')as stream:row=stream.read(8193).rsplit(')',1)[1].split()
        return None if row[0]in {'Z','X'}else int(row[19])
    except (OSError,ValueError,IndexError):return None

def _uac_exit_source(consent,wait):
    """A fixed read of one consent process; it cannot name another program."""
    if type(consent['pid'])is not int or consent['pid']<=0 or re.fullmatch('[1-9][0-9]{0,19}',consent['birth'])is None or type(wait)is not int or not 0<=wait<=20000:raise ValueError('instance_uac_consent_identity')
    return UAC_PRELUDE+UAC_EXIT.replace('__PID__',str(consent['pid'])).replace('__BIRTH__',consent['birth']).replace('__WAIT__',str(wait))

def _uac_close_fence(root,save,decision,pid,code):
    """Closes only what this decision opened; the fence never exists without its journal."""
    import os
    prefix='direct-guest-'+decision
    if not os.path.lexists(root/(prefix+'.intent.json')):return
    if not os.path.lexists(root/(prefix+'.ack.json')):save(prefix+'.ack.json',{'operationId':decision,'ack':{'pid':pid},'replayAllowed':False})
    if not os.path.lexists(root/(prefix+'.terminal.json')):save(prefix+'.terminal.json',{'exited':True,'exitcode':code})

class _UacOwner:
    """One detached memory-only owner; no SSH descriptor or private stream survives the fork."""
    def __init__(self,root,decision,attempt):
        self.root=root;self.decision=decision;self.attempt=attempt;self.child=False;self.burned=False;self.frame=None;self.raw=None
        self.parent=root/'windows-uac';self.directory=self.parent/decision;self.prefix='attempt-%04d'%attempt
    def _directory(self,path):
        import os,stat
        try:os.mkdir(path,0o700)
        except FileExistsError:pass
        s=os.lstat(path)
        if not stat.S_ISDIR(s.st_mode)or s.st_uid!=os.geteuid()or stat.S_IMODE(s.st_mode)!=0o700:raise ValueError('instance_uac_directory')
    def prepare(self):
        """The subdirectory keeps these files out of the flat VM-root census; flat names belong to sign-in."""
        import os
        self._directory(self.parent);self._directory(self.directory)
        for path in (self.parent,self.root):
            descriptor=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(descriptor)
            finally:os.close(descriptor)
        if os.path.lexists(self.directory/'input.intent.json'):raise ValueError('instance_uac_original_input_unknown')
        names=os.listdir(self.directory)
        if len(names)>256:raise ValueError('instance_uac_history_bound')
        # This packet holds the root lock, so no earlier owner of this decision is alive.
        for name in names:
            found=re.fullmatch(r'attempt-([0-9]{4})\.intent\.json',name)
            if found is None:continue
            closed=self.directory/('attempt-'+found[1]+'.terminal.json')
            if not os.path.lexists(closed)or _uac_load(closed).get('state')!='input-refused':raise ValueError('instance_uac_original_unresolved')
    def terminal(self):
        import os
        path=self.directory/(self.prefix+'.terminal.json')
        return _uac_load(path)if os.path.lexists(path)else None
    def start(self,lock,held,stream,*,wait_seconds=70):
        import os,resource,sys,time
        if not sys.platform.startswith('linux'):raise ValueError('instance_uac_owner_platform')
        self.prepare();resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        # A complete framed payload is admitted before any wire or GUI effect. Deny carries an empty frame.
        header=stream.read(4)
        if len(header)!=4:raise ValueError('instance_uac_input_incomplete')
        count=int.from_bytes(header,'big')
        if not(count==0 if UAC_DECISION=='deny'else 1<=count<=64):raise ValueError('instance_uac_input_unsupported')
        secret=stream.read(count)
        if len(secret)!=count or stream.read(1):raise ValueError('instance_uac_input_incomplete')
        if UAC_DECISION=='approve':private_keys(secret)
        _uac_create(self.directory/(self.prefix+'.intent.json'),{'operationId':self.decision,'attempt':self.attempt,'decision':UAC_DECISION,'replayAllowed':False})
        try:pid=os.fork()
        except OSError:
            # No owner exists, so nothing can type: this attempt closes as a refusal and another may follow.
            secret=None;self.fail('instance_uac_owner_fork');raise ValueError('instance_uac_owner_fork')from None
        if pid:
            secret=None;public={'operationId':self.decision,'attempt':self.attempt,'replayAllowed':False}
            try:
                limit=time.monotonic()+wait_seconds
                while time.monotonic()<limit:
                    value=self.terminal()
                    if value is not None:
                        try:os.waitpid(pid,os.WNOHANG)
                        except ChildProcessError:pass
                        return value
                    if _uac_birth(pid)is None:return {'state':'input-owner-unknown',**public}
                    time.sleep(.05)
                return {'state':'input-owner-running',**public}
            except BaseException:return {'state':'input-owner-unknown',**public}
        self.child=True
        try:
            os.setsid();keep=set(held)|{lock}
            for name in os.listdir('/proc/self/fd'):
                fd=int(name)
                if fd>2 and fd not in keep:
                    try:os.close(fd)
                    except OSError:pass
            null=os.open(os.devnull,os.O_RDWR)
            for fd in (0,1,2):os.dup2(null,fd)
            if null>2:os.close(null)
            birth=_uac_birth(os.getpid())
            if birth is None:raise ValueError('instance_uac_owner_generation')
            _uac_create(self.directory/(self.prefix+'.owner.json'),{'operationId':self.decision,'pid':os.getpid(),'birth':birth})
            return secret
        except BaseException:os._exit(70)
    def finish(self,result):
        import os
        path=self.directory/(self.prefix+'.terminal.json')
        if not os.path.lexists(path):_uac_create(path,result)
    def fail(self,reason):
        """Nothing burned means no key was possible. After the burn the input stays unknown until status reads it.

        A refusal at the frame bound also names what its last frame showed (_uac_frame_facts) and publishes that frame beside
        its terminal, which a reply carries (_uac_attempt_frame): public, since no key was sent. A frame that cannot be
        published leaves the refusal without it."""
        import os
        if os.path.lexists(self.directory/'input.terminal.json'):return self.finish(_uac_load(self.directory/'input.terminal.json'))
        shown={}
        if self.frame is not None and not self.burned:
            shown['frame']=self.frame
            if self.raw is not None:
                try:
                    _uac_publish(self.directory/(self.prefix+'.frame.ppm'),self.raw)
                    shown.update(frameSha256=hashlib.sha256(self.raw).hexdigest(),frameBytes=len(self.raw))
                except (OSError,ValueError):pass
        self.finish({'state':'input-owner-unknown'if self.burned else'input-refused','operationId':self.decision,'attempt':self.attempt,'reason':reason,'inputAttempted':self.burned,'replayAllowed':False,**shown})

def _uac_exact_seed(value, fresh, administrator):
    """Only the replacement may coexist with the protected, still-live seed broker."""
    event=value['events'][0]
    seed=event.get('seed');live=event.get('live')
    def valid(actor):
        return (type(actor)is dict and set(actor)=={'pid','birth','image','sha256','sid','sessionId'}
                and type(actor['pid'])is int and actor['pid']>0
                and type(actor['sessionId'])is int and actor['sessionId']==fresh['console']
                and actor['sid']==administrator
                and type(actor['birth'])is str and re.fullmatch('[1-9][0-9]{0,19}',actor['birth'])
                and type(actor['sha256'])is str and re.fullmatch('[0-9a-f]{64}',actor['sha256'])
                and type(actor['image'])is str and actor['image'].casefold().endswith('\\vpn-control-vpn-broker.exe'))
    return (UAC_ROW['event']=='active-tun-find-best-awaiting-input'
            and type(value['helpers'])is int and value['helpers']==1 and valid(seed) and valid(live)
            and seed['image'].casefold()==live['image'].casefold()
            and all(seed[k]==live[k]for k in seed if k!='image'))

def _uac_census(value,fresh):
    """One census against the closed row. None means the prompt has not appeared yet."""
    def need(ok,code):
        if not ok:raise ValueError(code)
    context=UAC_CONTEXT
    need(type(value)is dict and set(value)=={'policy','preload','adminSid','bootFileTimeUtc','events','sidValues','parked','unsettled','consents','helpers'},'instance_uac_census_shape')
    policy=value['policy']
    need(type(policy)is dict and policy.get('enableLua')==1 and policy.get('promptOnSecureDesktop')==1 and policy.get('consentPromptBehaviorUser')in (1,3),'instance_uac_policy')
    need(value['preload']=='00000409','instance_uac_keyboard')
    need(value['bootFileTimeUtc']==context['bootFileTimeUtc'],'instance_uac_boot_changed')
    need(value['parked']==[],'instance_uac_owner_parked')
    # The row refused before its request: the Start menu, search or a foreign console held the ordinary desktop (a75acf02).
    need(value['unsettled']==[],'instance_uac_interactive_desktop_unsettled')
    events=value['events']
    # Too early, or a hold that has not ended: nothing is burned and the client may call again.
    need(type(events)is list and events!=[],'instance_uac_event_not_pending')
    need(len(events)==1 and type(events[0])is dict and events[0].get('operationId')==UAC_SCENARIO_OPERATION and events[0].get('value')==UAC_ROW['value']
         and (UAC_ROW['variant']is None or events[0].get('variant')==UAC_ROW['variant']),'instance_uac_event_mismatch')
    administrator=value['adminSid']
    need(type(administrator)is str and re.fullmatch('S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+',administrator)is not None and administrator!=context['ordinarySid'],'instance_uac_administrator')
    if UAC_ROW['sidEvent']is not None:need(value['sidValues']==[administrator],'instance_uac_administrator')
    need(value['helpers']==0,'instance_uac_helper_present')
    consents=value['consents']
    need(type(consents)is list,'instance_uac_census_shape')
    if not consents:return None
    need(len(consents)==1,'instance_uac_consent_not_unique')
    row=consents[0]
    need(type(row)is dict and set(row)=={'pid','birth','sessionId','image','signature','signer','parentIsAppinfo','ageSeconds'}
         and type(row['pid'])is int and row['pid']>0 and type(row['birth'])is str and re.fullmatch('[1-9][0-9]{0,19}',row['birth'])is not None
         and type(row['sessionId'])is int and row['sessionId']==fresh['console'] and type(row['image'])is str and row['image'].casefold()==r'c:\windows\system32\consent.exe'
         and row['signature']=='Valid' and row['signer']=='Microsoft Windows' and row['parentIsAppinfo']is True and type(row['ageSeconds'])is int,'instance_uac_consent_identity')
    need(0<=row['ageSeconds']<UAC_PROMPT_AGE,'instance_uac_prompt_age')
    return {'pid':row['pid'],'birth':row['birth'],'sessionId':row['sessionId'],'ageSeconds':row['ageSeconds'],'event':events[0]['name']}

def _uac_offsets(h,rects,field):
    """The vertical offsets at which every reviewed rectangle and the field stay inside a frame of this height."""
    every=list(rects)+[field]
    return range(-min(rect[1]for rect in every),h-max(rect[3]for rect in every)+1)

def _uac_crop_sha(pixels,w,rect,dy):
    x0,y0,x1,y1=rect
    return hashlib.sha256(b''.join(pixels[((y+dy)*w+x0)*3:((y+dy)*w+x1)*3]for y in range(y0,y1))).hexdigest()

def _uac_find(raw,screen,extra=()):
    """The one vertical offset at which every crop of one reviewed screen matches exactly, or None; two such offsets refuse.

    The secure desktop draws the same prompt at another height on another clone or run (S_D4: NG's review frame 63 rows
    below ND's, every reviewed pixel the same), and a dialog that grows is centred again. Only the height is searched,
    within the frame, and the extra rectangles (the password field) must fit there too; x, size and every crop's bytes
    stay the review's.
    """
    w,h,pixels=ppm(raw)
    if (w,h)!=(screen['width'],screen['height']):return None
    crops=screen['crops'];found=[];every=[row['rect']for row in crops]+list(extra)
    for dy in range(-min(rect[1]for rect in every),h-max(rect[3]for rect in every)+1):
        if all(_uac_crop_sha(pixels,w,row['rect'],dy)==row['sha256']for row in crops):
            found.append(dy)
            if len(found)>1:raise ValueError('instance_uac_frame_ambiguous')
    return found[0]if found else None

def _uac_locate(raw):
    """The reviewed answer screen's one offset (_uac_find), with the password field inside the frame there."""
    return _uac_find(raw,UAC_SCREEN,[UAC_FIELD['rect']])

def _uac_field_dark(raw,dy=0):
    """Dark pixels in the password box at that offset, or 0 for a frame the box does not fit."""
    w,h,pixels=ppm(raw);x0,y0,x1,y1=UAC_FIELD['rect'];dark=0
    if not(x1<=w and 0<=y0+dy and y1+dy<=h):return 0
    for y in range(y0+dy,y1+dy):
        row=pixels[(y*w+x0)*3:(y*w+x1)*3]
        dark+=sum(max(row[at:at+3])<UAC_DARK_LEVEL for at in range(0,len(row),3))
    return dark

def _uac_frame_facts(raw,screen=None):
    """What a refused frame showed, and nothing else: the offset nearest the review at which most crops matched, whether
    each crop in the screen's order (UAC_SCREEN's, or a route step's) matched there, and the field's dark pixels there.

    A refusal alone cannot tell a prompt that is not on the screen at all (a prompt waiting in the taskbar shows no crop)
    from an arrow or a hovered button over one region (the rest shown) or a prompt drawn elsewhere.
    """
    screen=UAC_SCREEN if screen is None else screen
    w,h,pixels=ppm(raw);crops=screen['crops']
    if (w,h)!=(screen['width'],screen['height']):return {'cropsMatched':[False]*len(crops),'fieldDarkPixels':0,'offsetY':0}
    best=None
    for dy in _uac_offsets(h,[row['rect']for row in crops],UAC_FIELD['rect']):
        shown=[_uac_crop_sha(pixels,w,row['rect'],dy)==row['sha256']for row in crops]
        key=(-sum(shown),abs(dy),dy)
        if best is None or key<best[0]:best=(key,dy,shown)
    return {'cropsMatched':best[2],'fieldDarkPixels':_uac_field_dark(raw,best[1]),'offsetY':best[1]}

def _uac_park(monitor,absolute):
    """The one journaled pointer move, with no button: the top right corner, which no searched offset of the dialog
    reaches, and a display wake. A relative mouse takes a bounded run of steps toward it."""
    import time
    if absolute:
        monitor('input-send-event',{'events':[{'type':'abs','data':{'axis':'x','value':32767}},{'type':'abs','data':{'axis':'y','value':0}}]});return
    for _ in range(16):
        monitor('input-send-event',{'events':[{'type':'rel','data':{'axis':'x','value':120}},{'type':'rel','data':{'axis':'y','value':-120}}]});time.sleep(.03)

def _uac_shows(raw,screen):
    """True when the frame shows the screen at exactly one offset, False when at none, None when at two or more: an
    ambiguous frame is proof of nothing, neither that a step is shown nor that it is gone."""
    try:return _uac_find(raw,screen)is not None
    except ValueError:return None

def _uac_route(route,shot,monitor,guard,seconds):
    """A reviewed keyboard route: each step's one closed key, sent only into a frame that shows that step's reviewed crops
    at one offset and the step before it at none, and the next step looked for only once those crops are gone at every
    offset, so a key that did nothing visible, or landed before the prompt drew its step, stops the route. An ambiguous
    frame never counts as either. Never a pointer, a button or a character.

    (step, sent, frame): step is len(route) when every key went, else the index of the step that never appeared or never
    changed, with the keys sent and the last frame read. Each wait is bounded by seconds.
    """
    import time
    sent=0
    for index,step in enumerate(route):
        before=route[index-1]if index else None
        limit=time.monotonic()+seconds
        while True:
            raw=shot()
            if _uac_shows(raw,step)is True and(before is None or _uac_shows(raw,before)is False):break
            if time.monotonic()>=limit:return index,sent,raw
            guard();time.sleep(.25)
        guard();monitor('send-key',{'keys':[{'type':'qcode','data':code}for code in UAC_ROUTE_KEYS[step['key']]],'hold-time':80});sent+=1
        limit=time.monotonic()+seconds
        while True:
            guard();time.sleep(.25);raw=shot()
            if _uac_shows(raw,step)is False:break
            if time.monotonic()>=limit:return index,sent,raw
    return len(route),sent,None

def _uac_attempt_frame(directory,terminal):
    """A refused attempt's terminal as a reply carries it: with its published frame's exact bytes, read back and checked.
    Any other terminal, or a frame that cannot be read back as named, is the terminal as it is."""
    import base64,os,stat,zlib
    if type(terminal)is not dict or terminal.get('state')!='input-refused'or type(terminal.get('frameSha256'))is not str:return terminal
    try:
        descriptor=os.open(directory/('attempt-%04d.frame.ppm'%terminal['attempt']),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            info=os.fstat(descriptor);raw=bytearray()
            if not stat.S_ISREG(info.st_mode)or info.st_uid!=os.geteuid()or info.st_size!=terminal.get('frameBytes')or not 0<info.st_size<=16*1024**2:return terminal
            while len(raw)<info.st_size:
                chunk=os.read(descriptor,min(1048576,info.st_size-len(raw)))
                if not chunk:return terminal
                raw+=chunk
        finally:os.close(descriptor)
    except (OSError,KeyError,TypeError):return terminal
    if hashlib.sha256(raw).hexdigest()!=terminal['frameSha256']:return terminal
    return {**terminal,'frameData':base64.b64encode(zlib.compress(bytes(raw),6)).decode()}

def _uac_prior_open(root,consent):
    """A new decision never types into a prompt whose earlier input stays unknown."""
    import os
    parent=root/'windows-uac';names=os.listdir(parent)
    if len(names)>4096:raise ValueError('instance_uac_history_bound')
    for name in names:
        if name==OPERATION or re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',name)is None:continue
        prior=parent/name
        if os.path.lexists(prior/'input.intent.json')and not os.path.lexists(prior/'input.terminal.json'):
            known=_uac_load(prior/'input.intent.json')['consent']
            if known['pid']==consent['pid']and known['birth']==consent['birth']:raise ValueError('instance_uac_original_input_unknown')

def _uac_gate(owner,root,monitor,guard,script,fresh):
    """Reads only, bounded: a refusal here burned nothing and may be called again."""
    import os,stat,time
    def need(ok,code):
        if not ok:raise ValueError(code)
    context=UAC_CONTEXT;session=fresh['session'];directory=owner.directory;limit=time.monotonic()+UAC_GATE_SECONDS;kept=[];shots=[0]
    need(fresh['machine'].lower()==SPEC['deploymentId']and fresh['ordinary']is True and fresh['expectedSid']==context['ordinarySid']and fresh['tokenSid']==context['ordinarySid']
         and fresh['console']==context['ordinarySessionId']and session['SessionId']==fresh['console']and session['State']==0,'instance_uac_session_changed')
    def census():
        """A failed read proves nothing, so only reads are retried, and only within the bound.

        The consent row comes with the monotonic time its read began: the age it reports holds from then on.
        """
        while True:
            guard();started=time.monotonic()
            try:value=script('login-admission-'+os.urandom(6).hex(),UAC_CENSUS_SCRIPT)
            except OSError:value=None
            except ValueError as error:
                if re.fullmatch('instance_[a-z_]{1,64}',str(error))and str(error)not in {'instance_guest_program_failed','instance_original_guest_pending','instance_guest_output','instance_guest_output_bound','instance_guest_exec_ack'}:raise
                value=None
            if value is not None:
                found=_uac_census(value,fresh)
                if found is not None:return found,started
            need(time.monotonic()<limit,'instance_uac_consent_absent'if value is not None else'instance_uac_census_unavailable')
            time.sleep(1)
    def shot():
        shots[0]+=1;path=directory/('frame-%04d-%02d.ppm'%(owner.attempt,shots[0]))
        guard();monitor('screendump',{'filename':str(path),'format':'ppm'});s=os.lstat(path)
        need(stat.S_ISREG(s.st_mode)and s.st_uid==os.geteuid()and s.st_nlink==1 and s.st_size<=16*1024**2,'instance_uac_frame_identity')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            raw=b''
            while len(raw)<=16*1024**2:
                chunk=os.read(fd,65536)
                if not chunk:break
                raw+=chunk
        finally:os.close(fd)
        need(len(raw)==s.st_size,'instance_uac_frame_changed')
        # The last two frames are the evidence; a thirty second wait keeps no more than that.
        kept.append(path)
        if len(kept)>2:os.unlink(kept.pop(0))
        guard();return raw
    moved=directory/'pointer.intent.json'
    def park():
        """The decision's one journaled pointer move, shared with its review: never a second, never a button."""
        mice=monitor('query-mice',None);selected=[x for x in mice if type(x)is dict and x.get('current')is True]
        need(len(selected)==1 and type(selected[0].get('absolute'))is bool,'instance_uac_mouse_unrecognized')
        guard();_uac_create(moved,{'operationId':OPERATION,'replayAllowed':False});_uac_park(monitor,selected[0]['absolute']);guard()
    # A routed answer's prompt first shows the route's first step (the account it offers first); the field is checked
    # only on the screen the secret is typed into, after the route (_uac_navigate).
    screen=UAC_ROUTE[0]if UAC_ROUTE else UAC_SCREEN
    def recognized():
        """The reviewed prompt, at its one offset, with an empty field there, or a refusal.

        A black display gets the one journaled park and a second to wake; so does the first lit frame that is not the
        prompt, since an arrow left over a crop would hide it for the whole gate. The field is where the caret blinks, so
        a dark field is read again like an unrecognized frame; typed characters stay, and only they refuse at the bound.
        """
        while True:
            raw=shot()
            if not any(ppm(raw)[2]):
                need(not os.path.lexists(moved),'instance_uac_display_black')
                park();time.sleep(1);continue
            try:
                found=_uac_find(raw,screen,[UAC_FIELD['rect']])
                if found is not None and (UAC_ROUTE or _uac_field_dark(raw,found)<=UAC_FIELD['maxDarkPixels']):return raw
                failed='instance_uac_frame_unrecognized'if found is None else'instance_uac_field_not_empty'
            except ValueError as error:
                if str(error)!='instance_uac_frame_ambiguous':raise
                failed='instance_uac_frame_ambiguous'
            if time.monotonic()>=limit:
                # The refusal names what its last frame showed and publishes that frame (_UacOwner.fail).
                owner.frame=_uac_frame_facts(raw,screen);owner.raw=raw;raise ValueError(failed)
            if failed=='instance_uac_frame_unrecognized'and not os.path.lexists(moved):park()
            guard();time.sleep(.25)
    first,_=census();recognized()
    second,read=census();need((second['pid'],second['birth'])==(first['pid'],first['birth']),'instance_uac_consent_changed')
    raw=recognized();_uac_prior_open(root,second)
    return {'consent':second,'frameSha256':hashlib.sha256(raw).hexdigest(),'censusStarted':read,'shot':shot,'census':census}

def _uac_navigate(owner,root,durable,monitor,guard,admitted):
    """The reviewed route to the approver's own credential, after the burn, the journal and the fence and before any secret.

    The secret is typed only into a frame that then shows the whole reviewed answer screen (the approver's account, the
    focused box) with an empty field, and only while the prompt is younger than its bound. A route that stops is a known
    input: navigation keys only, never a character of a secret. Its terminal names the step (1-based; one past the route
    for the answer screen), the keys sent and the last frame, which is public, and it closes the fence.
    """
    import os,time
    def stop(reason,step,sent,raw,screen):
        shown={}
        if raw is not None:
            try:
                _uac_publish(owner.directory/(owner.prefix+'.frame.ppm'),raw)
                shown={'frame':_uac_frame_facts(raw,screen),'frameSha256':hashlib.sha256(raw).hexdigest(),'frameBytes':len(raw)}
            except (OSError,ValueError):shown={}
        _uac_create(owner.directory/'input.terminal.json',{'state':'input-refused','operationId':OPERATION,'attempt':owner.attempt,'reason':reason,
                                                            'inputAttempted':False,'routeStep':step,'keysSent':sent,'replayAllowed':False,**shown})
        _uac_close_fence(root,durable,OPERATION,os.getpid(),0)
        raise ValueError(reason)
    shot=admitted['shot'];consent=admitted['consent'];last=len(UAC_ROUTE)+1
    def answer(raw):
        """The whole answer screen at one offset with an empty field, and the route's last step at none."""
        try:found=_uac_locate(raw)
        except ValueError:return False
        return found is not None and _uac_field_dark(raw,found)<=UAC_FIELD['maxDarkPixels']and _uac_shows(raw,UAC_ROUTE[-1])is False
    step,sent,raw=_uac_route(UAC_ROUTE,shot,monitor,guard,UAC_ROUTE_SECONDS)
    if step<len(UAC_ROUTE):stop('instance_uac_route_unrecognized',step+1,sent,raw,UAC_ROUTE[step])
    limit=time.monotonic()+UAC_ROUTE_SECONDS
    while True:
        raw=shot()
        if answer(raw):break
        if time.monotonic()>=limit:stop('instance_uac_route_unrecognized',last,sent,raw,UAC_SCREEN)
        guard();time.sleep(.25)
    # The keys could have answered or closed the prompt: the same consent process must still be up, and the age counts
    # from this census. Then the answer screen is read once more, and only then is the secret typed.
    try:found,started=admitted['census']()
    except ValueError as error:
        stop(str(error)if str(error)in ('instance_uac_prompt_age','instance_uac_consent_changed')else'instance_uac_route_census_failed',last,sent,None,None)
    if (found['pid'],found['birth'])!=(consent['pid'],consent['birth']):stop('instance_uac_consent_changed',last,sent,None,None)
    raw=shot()
    if not answer(raw):stop('instance_uac_route_unrecognized',last,sent,raw,UAC_SCREEN)
    if found['ageSeconds']+time.monotonic()-started>=UAC_PROMPT_AGE:stop('instance_uac_prompt_age',last,sent,None,None)

def _uac_flow(owner,root,save,monitor,guard,script,fresh):
    """Proof, then the burn, the journal and the fence, then one answer. A lost owner's input stays unknown."""
    import os,time
    def durable(name,value):
        save(name,value)
        descriptor=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(descriptor)
        finally:os.close(descriptor)
    admitted=_uac_gate(owner,root,monitor,guard,script,fresh);consent=admitted['consent']
    once=hashlib.sha256(json.dumps([SPEC['deploymentId'],UAC_CONTEXT['bootFileTimeUtc'],consent['pid'],consent['birth']],separators=(',',':')).encode()).hexdigest()
    # The 90 s rule bounds a prompt that ends under the keys, so it holds at the burn: frames read since the census count.
    if consent['ageSeconds']+time.monotonic()-admitted['censusStarted']>=UAC_PROMPT_AGE:raise ValueError('instance_uac_prompt_age')
    guard();owner.burned=True
    try:_uac_create(owner.parent/('once-'+once+'.json'),{'operationId':OPERATION,'consentPid':consent['pid'],'consentBirth':consent['birth'],'replayAllowed':False})
    except FileExistsError:
        owner.burned=False;raise ValueError('instance_uac_prompt_burned')from None
    _uac_create(owner.directory/'input.intent.json',{'operationId':OPERATION,'attempt':owner.attempt,'decision':UAC_DECISION,'prompt':UAC_PROMPT,'consent':consent,'frameSha256':admitted['frameSha256'],'profileSha256':UAC_PROFILE_SHA,'onceSha256':once,'routeSteps':len(UAC_ROUTE),'replayAllowed':False})
    durable('direct-guest-'+OPERATION+'.intent.json',{'operationId':OPERATION,'label':'uac-decision','replayAllowed':False})
    guard()
    if UAC_DECISION=='deny':monitor('send-key',{'keys':[{'type':'qcode','data':'esc'}],'hold-time':80})
    else:
        if UAC_ROUTE:_uac_navigate(owner,root,durable,monitor,guard,admitted)
        secret=globals().pop('UAC_SECRET')
        try:enter_private(secret,lambda arguments:monitor('send-key',arguments),guard)
        finally:secret=None
    # No frame from the first character of a secret until consent exits: wrong focus could show plaintext.
    try:closed=script('login-after-'+os.urandom(6).hex(),_uac_exit_source(consent,UAC_CLOSE_WAIT)).get('gone')is True
    except (OSError,ValueError):closed=False
    terminal={'state':'input-ack-only','operationId':OPERATION,'attempt':owner.attempt,'decision':UAC_DECISION,'prompt':UAC_PROMPT,'promptClosed':closed,'approvalSucceeded':False,'productOutcomeProved':False,'replayAllowed':False}
    _uac_create(owner.directory/'input.terminal.json',terminal)
    _uac_close_fence(root,durable,OPERATION,os.getpid(),0)
    return terminal

def _uac_receipts(root,decision):
    """What this decision's own receipts say: files only, no guest, no monitor, no lock and never a key."""
    import os
    directory=root/'windows-uac'/decision;public={'operationId':decision,'replayAllowed':False}
    if not os.path.lexists(directory):return {'state':'no-input-recorded',**public}
    if os.path.lexists(directory/'input.terminal.json'):
        known=_uac_load(directory/'input.terminal.json');fence='direct-guest-'+decision
        # A known input whose fence never closed is closed under the lock; left alone it would block the clone for good.
        # A route that stopped (_uac_navigate) is known too: it sent navigation keys and no secret.
        if known.get('state')in ('input-ack-only','input-refused')and os.path.lexists(root/(fence+'.intent.json'))and not os.path.lexists(root/(fence+'.terminal.json')):return None
        return known
    numbers=sorted(found[1]for found in (re.fullmatch(r'attempt-([0-9]{4})\.intent\.json',name)for name in os.listdir(directory))if found)
    if not numbers:return {'state':'no-input-recorded',**public}
    owner=directory/('attempt-'+numbers[-1]+'.owner.json');closed=directory/('attempt-'+numbers[-1]+'.terminal.json');public={**public,'attempt':int(numbers[-1])}
    if os.path.lexists(owner):
        running=_uac_load(owner)
        if _uac_birth(running['pid'])==running['birth']:return {'state':'input-owner-running',**public}
    if os.path.lexists(directory/'input.intent.json'):return None
    return _uac_load(closed)if os.path.lexists(closed)else {'state':'input-owner-unknown',**public}

def _uac_status_open(root,save,guard,script):
    """Under the root lock no owner of this decision lives, and this types nothing.

    A known input whose fence close was lost gets that close, with the pid of the owner that typed. An input
    whose owner died stays UNKNOWN: status records a prompt seen gone and leaves the fence open, so reboots and
    new jobs on this clone refuse until the original is read. Any integer exit would close it.
    """
    import os
    def durable(name,value):
        save(name,value)
        descriptor=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(descriptor)
        finally:os.close(descriptor)
    directory=root/'windows-uac'/OPERATION
    if os.path.lexists(directory/'input.terminal.json'):
        known=_uac_load(directory/'input.terminal.json')
        if known.get('state')in ('input-ack-only','input-refused'):
            typed=_uac_load(directory/('attempt-%04d.owner.json'%known['attempt']))
            guard();_uac_close_fence(root,durable,OPERATION,typed['pid'],0)
        return known
    intent=_uac_load(directory/'input.intent.json')
    guard();value=script('login-admission-'+os.urandom(6).hex(),_uac_exit_source(intent['consent'],0))
    public={'operationId':OPERATION,'attempt':intent['attempt'],'replayAllowed':False}
    if value.get('gone')is not True:return {'state':'input-owner-unknown',**public}
    terminal={'state':'input-outcome-unknown','decision':intent['decision'],'prompt':intent['prompt'],'promptClosed':True,'approvalSucceeded':False,'productOutcomeProved':False,**public}
    guard();_uac_create(directory/'input.terminal.json',terminal)
    return terminal

def _uac_directory(path):
    """One private folder, made once: owned, 0700 and never a link."""
    import os,stat
    try:os.mkdir(path,0o700)
    except FileExistsError:pass
    s=os.lstat(path)
    if not stat.S_ISDIR(s.st_mode)or s.st_uid!=os.geteuid()or stat.S_IMODE(s.st_mode)!=0o700:raise ValueError('instance_uac_directory')

def _uac_publish(path,raw):
    """_uac_create for bytes: the retained frame appears whole and durable, under a name that never existed."""
    import os,uuid
    view=memoryview(raw);offset=0
    directory=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);temporary='.'+path.name+'.'+uuid.uuid4().hex+'.tmp'
    try:
        descriptor=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=directory)
        try:
            while offset<len(view):offset+=os.write(descriptor,view[offset:])
            os.fsync(descriptor)
        finally:os.close(descriptor)
        os.link(temporary,path.name,src_dir_fd=directory,dst_dir_fd=directory,follow_symlinks=False)
    finally:
        try:
            try:os.unlink(temporary,dir_fd=directory)
            except FileNotFoundError:pass
        finally:
            try:os.fsync(directory)
            finally:os.close(directory)

def _uac_review_route_diagnostic(value, expected_route=None):
    """Closed navigation-only evidence. This never grants a profile or input permission."""
    fields={'schemaVersion','route','routeStep','key','keysSent','phase','frameSha256','frameBytes','width','height',
            'promptAnswered','diagnosticOnly'}
    if type(value)is not dict or set(value)!=fields:return False
    route=value['route'];step=value['routeStep'];sent=value['keysSent']
    return (type(value['schemaVersion'])is int and value['schemaVersion']==1
        and type(route)is list and 1<=len(route)<=6
        and all(type(item)is str and re.fullmatch('[0-9a-f]{64}',item)is not None for item in route)
        and(expected_route is None or route==list(expected_route))
        and type(step)is int and 1<=step<=len(route)
        and type(value['key'])is str and value['key']in ('tab','shift-tab','ret','spc','down','up')
        and type(sent)is int and sent in (step-1,step)
        and value['phase']==('step-match'if sent==step-1 else'step-change')
        and type(value['frameSha256'])is str and re.fullmatch('[0-9a-f]{64}',value['frameSha256'])is not None
        and type(value['frameBytes'])is int and 0<value['frameBytes']<=16*1024**2
        and type(value['width'])is int and 320<=value['width']<=4096
        and type(value['height'])is int and 200<=value['height']<=2160
        and value['promptAnswered']is False and value['diagnosticOnly']is True)


def _uac_review_route_refused(review,step,sent,raw):
    """Stop exactly where the route stopped; publish its last frame before the refusal terminal.

    Only a REVIEW route calls this. That packet has no credential encoder, secret or decision owner.
    The diagnostic remains a refusal and cannot be used by retained_review_frame/profile builders.
    """
    try:
        width,height,_=ppm(raw)
        diagnostic={'schemaVersion':1,'route':list(UAC_ROUTE_SHAS),'routeStep':step+1,'key':UAC_ROUTE[step]['key'],
                    'keysSent':sent,'phase':'step-match'if sent==step else'step-change',
                    'frameSha256':hashlib.sha256(raw).hexdigest(),'frameBytes':len(raw),'width':width,'height':height,
                    'promptAnswered':False,'diagnosticOnly':True}
        if not _uac_review_route_diagnostic(diagnostic,UAC_ROUTE_SHAS):raise ValueError('instance_uac_route_unrecognized')
        _uac_publish(review.directory/(review.prefix+'.frame.ppm'),raw)
    except (OSError,ValueError,TypeError,KeyError,IndexError):
        # Diagnostic publication cannot turn this into a grant or another action.
        raise ValueError('instance_uac_route_unrecognized')from None
    return review.finish({'state':'review-refused','operationId':OPERATION,'attempt':review.attempt,
                          'reason':'instance_uac_route_unrecognized','pointerMoved':review.moved,'replayAllowed':False,
                          'reviewRouteDiagnostic':diagnostic})


def _uac_review_frame(directory,terminal):
    """A review terminal as a reply carries it: a retained frame comes with its exact bytes, read back and checked."""
    import base64,os,stat,zlib
    metadata=terminal
    if terminal.get('state')!='review-frame-retained':
        if(terminal.get('state')!='review-refused'or terminal.get('reason')!='instance_uac_route_unrecognized'
                or not _uac_review_route_diagnostic(terminal.get('reviewRouteDiagnostic'))):return terminal
        metadata=terminal['reviewRouteDiagnostic']
    descriptor=os.open(directory/('attempt-%04d.frame.ppm'%terminal['attempt']),os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info=os.fstat(descriptor);raw=bytearray()
        if (not stat.S_ISREG(info.st_mode)or info.st_uid!=os.geteuid()or stat.S_IMODE(info.st_mode)!=0o600
                or info.st_size!=metadata['frameBytes']or not 0<info.st_size<=16*1024**2):raise ValueError('instance_uac_review_frame')
        while len(raw)<info.st_size:
            chunk=os.read(descriptor,min(1048576,info.st_size-len(raw)))
            if not chunk:raise ValueError('instance_uac_review_frame')
            raw+=chunk
    finally:os.close(descriptor)
    if hashlib.sha256(raw).hexdigest()!=metadata['frameSha256']:raise ValueError('instance_uac_review_frame')
    return {**terminal,'frame':base64.b64encode(zlib.compress(bytes(raw),6)).decode()}

class _UacReview:
    """One attempt of a review-only capture, in its own folder of windows-uac.

    The one file it shares is the decision's pointer journal, so a review and the decision of the same scenario move
    the pointer once between them. It never writes a burn, an input journal, a fence or a decision terminal.
    """
    def __init__(self,root,review,attempt):
        self.root=root;self.review=review;self.attempt=attempt;self.begun=False;self.moved=False
        self.parent=root/'windows-uac';self.directory=self.parent/review;self.prefix='attempt-%04d'%attempt
        self.pointer=self.parent/UAC_DECISION_ID/'pointer.intent.json'
    def begin(self):
        """This packet holds the root lock, so no earlier attempt lives: each must have ended refused."""
        import os
        for path in (self.parent,self.directory,self.pointer.parent):_uac_directory(path)
        for path in (self.parent,self.root):
            descriptor=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(descriptor)
            finally:os.close(descriptor)
        names=os.listdir(self.directory)
        if len(names)>256:raise ValueError('instance_uac_history_bound')
        for name in names:
            found=re.fullmatch(r'attempt-([0-9]{4})\.intent\.json',name)
            if found is None:continue
            closed=self.directory/('attempt-'+found[1]+'.terminal.json')
            if not os.path.lexists(closed)or _uac_load(closed).get('state')!='review-refused':raise ValueError('instance_uac_original_unresolved')
        _uac_create(self.directory/(self.prefix+'.intent.json'),{'operationId':self.review,'attempt':self.attempt,'decisionId':UAC_DECISION_ID,'replayAllowed':False})
        self.begun=True
    def finish(self,value):
        """The first terminal of an attempt wins, and the reply is always that terminal."""
        import os
        path=self.directory/(self.prefix+'.terminal.json')
        if not os.path.lexists(path):_uac_create(path,value)
        return _uac_review_frame(self.directory,_uac_load(path))
    def reply(self,reason):
        """The packet's failure path: a begun attempt ends refused unless it already has a terminal."""
        if not self.begun:return None
        return self.finish({'state':'review-refused','operationId':self.review,'attempt':self.attempt,'reason':reason,'pointerMoved':self.moved,'replayAllowed':False})

def _uac_review_flow(review,root,monitor,guard,script,fresh):
    """The decision's own admission, its single journaled pointer move for a black display, one retained frame, and stop.

    No profile, burn, input journal, fence, key or click: the prompt stays open, and a decision may follow within its gate.
    The one exception is a second administrator's reviewed route (UAC_ROUTE, never a secret): its review burns the
    prompt, sends the reviewed steps' keys under the decision's gates and keeps the frame after the last one.
    """
    import os,stat,time
    def need(ok,code):
        if not ok:raise ValueError(code)
    context=UAC_CONTEXT;session=fresh['session'];limit=time.monotonic()+UAC_GATE_SECONDS;kept=[];shots=[0]
    need(fresh['machine'].lower()==SPEC['deploymentId']and fresh['ordinary']is True and fresh['expectedSid']==context['ordinarySid']and fresh['tokenSid']==context['ordinarySid']
         and fresh['console']==context['ordinarySessionId']and session['SessionId']==fresh['console']and session['State']==0,'instance_uac_session_changed')
    review.begin()
    def census():
        """The decision's census loop: only reads are retried, and only within the bound."""
        while True:
            guard()
            try:value=script('login-admission-'+os.urandom(6).hex(),UAC_CENSUS_SCRIPT)
            except OSError:value=None
            except ValueError as error:
                if re.fullmatch('instance_[a-z_]{1,64}',str(error))and str(error)not in {'instance_guest_program_failed','instance_original_guest_pending','instance_guest_output','instance_guest_output_bound','instance_guest_exec_ack'}:raise
                value=None
            if value is not None:
                found=_uac_census(value,fresh)
                if found is not None:return found
            need(time.monotonic()<limit,'instance_uac_consent_absent'if value is not None else'instance_uac_census_unavailable')
            time.sleep(1)
    def shot():
        shots[0]+=1;path=review.directory/('frame-%04d-%02d.ppm'%(review.attempt,shots[0]))
        guard();monitor('screendump',{'filename':str(path),'format':'ppm'});s=os.lstat(path)
        need(stat.S_ISREG(s.st_mode)and s.st_uid==os.geteuid()and s.st_nlink==1 and s.st_size<=16*1024**2,'instance_uac_frame_identity')
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            raw=b''
            while len(raw)<=16*1024**2:
                chunk=os.read(fd,65536)
                if not chunk:break
                raw+=chunk
        finally:os.close(fd)
        need(len(raw)==s.st_size,'instance_uac_frame_changed')
        kept.append(path)
        if len(kept)>2:os.unlink(kept.pop(0))
        guard();return raw
    def dark(raw):return not any(ppm(raw)[2])
    woke=0;first=census()
    # A prompt a decision burned, or began to answer, is never touched: a review only ever comes before an answer.
    once=hashlib.sha256(json.dumps([SPEC['deploymentId'],context['bootFileTimeUtc'],first['pid'],first['birth']],separators=(',',':')).encode()).hexdigest()
    need(not os.path.lexists(review.parent/('once-'+once+'.json')),'instance_uac_prompt_burned')
    _uac_prior_open(root,first)
    raw=shot()
    if dark(raw):
        need(not os.path.lexists(review.pointer),'instance_uac_display_black')
        mice=monitor('query-mice',None);selected=[x for x in mice if type(x)is dict and x.get('current')is True]
        need(len(selected)==1 and type(selected[0].get('absolute'))is bool,'instance_uac_mouse_unrecognized')
        guard();_uac_create(review.pointer,{'operationId':OPERATION,'decisionId':UAC_DECISION_ID,'mode':'uac-review','replayAllowed':False});review.moved=True
        _uac_park(monitor,selected[0]['absolute']);guard()
        sent=time.monotonic();settle=min(limit,sent+UAC_REVIEW_SETTLE)
        while True:
            time.sleep(.5);raw=shot()
            if not dark(raw):break
            need(time.monotonic()<settle,'instance_uac_display_black')
        # How long after the move the first lit frame was read, in half-second reads: the decision gives its own move one second.
        woke=max(1,int((time.monotonic()-sent)*1000))
        # A display that just woke may still be drawing: the frame kept is read a second later, and it is not dark either.
        time.sleep(1);raw=shot();need(not dark(raw),'instance_uac_display_black')
    elif not UAC_ROUTE and first['ageSeconds']<5:
        # A new consent process can show only a dim desktop. Give the dialog time
        # to draw before retaining the one frame the reviewer can inspect.
        delay=5-first['ageSeconds']
        guard();need(time.monotonic()+delay<limit,'instance_uac_prompt_age')
        time.sleep(delay);need(time.monotonic()<limit,'instance_uac_prompt_age')
        raw=shot();need(not dark(raw),'instance_uac_display_black')
    second=census();need((second['pid'],second['birth'])==(first['pid'],first['birth']),'instance_uac_consent_changed')
    if UAC_ROUTE:
        # The reviewed steps so far, under the decision's own gates (_uac_route), then the frame after the last key: the
        # next step's review. Keys make the prompt this review's, so it burns it first; no decision ever answers it.
        try:_uac_create(review.parent/('once-'+once+'.json'),{'operationId':OPERATION,'decisionId':UAC_DECISION_ID,'mode':'uac-review-route',
                                                              'consentPid':second['pid'],'consentBirth':second['birth'],'replayAllowed':False})
        except FileExistsError:raise ValueError('instance_uac_prompt_burned')from None
        step,sent,last=_uac_route(UAC_ROUTE,shot,monitor,guard,UAC_ROUTE_SECONDS)
        if step!=len(UAC_ROUTE):return _uac_review_route_refused(review,step,sent,last)
        time.sleep(1);raw=shot();need(not dark(raw),'instance_uac_display_black')
        # A key that answered or closed the prompt shows here: the same consent process must still be up.
        third=census();need((third['pid'],third['birth'])==(first['pid'],first['birth']),'instance_uac_consent_changed')
        second={**second,'ageSeconds':third['ageSeconds']}
    width,height,_=ppm(raw)
    _uac_publish(review.directory/(review.prefix+'.frame.ppm'),raw)
    return review.finish({'state':'review-frame-retained','operationId':OPERATION,'attempt':review.attempt,'decision':UAC_DECISION,'prompt':UAC_PROMPT,
                          'consent':{key:second[key]for key in ('pid','birth','sessionId','ageSeconds')},'frameSha256':hashlib.sha256(raw).hexdigest(),
                          'frameBytes':len(raw),'width':width,'height':height,'pointerMoved':review.moved,'wakeMilliseconds':woke,
                          'route':list(UAC_ROUTE_SHAS),'promptAnswered':False,'replayAllowed':False})

def _uac_review_receipts(root,review):
    """What the review's own receipts say: files only, with no guest, monitor, lock, pointer or key."""
    import os
    directory=root/'windows-uac'/review;public={'operationId':review,'replayAllowed':False}
    if not os.path.lexists(directory):return {'state':'no-review-recorded',**public}
    numbers=sorted(found[1]for found in (re.fullmatch(r'attempt-([0-9]{4})\.intent\.json',name)for name in os.listdir(directory))if found)
    if not numbers:return {'state':'no-review-recorded',**public}
    closed=directory/('attempt-'+numbers[-1]+'.terminal.json')
    return _uac_review_frame(directory,_uac_load(closed))if os.path.lexists(closed)else None

def _uac_review_status_open(root,review):
    """Under the root lock no attempt of this review lives: a begun attempt that left no terminal ended unknown."""
    import os
    known=_uac_review_receipts(root,review)
    if known is not None:return known
    directory=root/'windows-uac'/review
    number=sorted(found[1]for found in (re.fullmatch(r'attempt-([0-9]{4})\.intent\.json',name)for name in os.listdir(directory))if found)[-1]
    terminal={'state':'review-outcome-unknown','operationId':review,'attempt':int(number),'promptAnswered':False,'replayAllowed':False}
    _uac_create(directory/('attempt-'+number+'.terminal.json'),terminal)
    return terminal


_DECIDE_SOURCES = (PrivateInputUnknown, private_keys, enter_private, ppm, _uac_load, _uac_create, _uac_birth, _uac_exit_source,
                   _uac_close_fence, _UacOwner, _uac_census, _uac_offsets, _uac_crop_sha, _uac_find, _uac_locate, _uac_field_dark,
                   _uac_frame_facts, _uac_park, _uac_shows, _uac_route, _uac_publish, _uac_attempt_frame, _uac_prior_open, _uac_gate, _uac_navigate, _uac_flow)
_STATUS_SOURCES = (_uac_load, _uac_create, _uac_birth, _uac_exit_source, _uac_close_fence, _uac_attempt_frame, _uac_receipts, _uac_status_open)
# The review embeds no input code: no key encoder, no secret, no owner fork and no stdin. Only a review with reviewed route
# steps also embeds the route (_REVIEW_ROUTE_SOURCES), whose one key path sends those steps' closed navigation keys.
_REVIEW_SOURCES = (ppm, _uac_load, _uac_create, _uac_directory, _uac_publish, _uac_review_route_diagnostic, _uac_review_frame, _UacReview, _uac_census, _uac_prior_open,
                   _uac_park, _uac_review_flow)
_REVIEW_ROUTE_SOURCES = (_uac_crop_sha, _uac_find, _uac_shows, _uac_route, _uac_review_route_refused)
_REVIEW_STATUS_SOURCES = (_uac_load, _uac_create, _uac_review_route_diagnostic, _uac_review_frame, _uac_review_receipts, _uac_review_status_open)


def _replace_once(source, marker, replacement):
    if source.count(marker) != 1:
        raise ValueError("windows_uac_producer_changed")
    return source.replace(marker, replacement, 1)


def program(binding, mode, decision, *, attempt=None, answer=None, prompt=None, row=None, context=None, profile=None, profile_sha=None,
            scenario_operation=None, decision_operation=None, approver="administrator", route=(), route_shas=(),
            input_correlation=None, phase_binding=None, parent_plan=None):
    """A fixed packet patched from the observe producer, as readiness_windows_login does; no pinned source moves.

    uac-status embeds no input code at all: its source holds no key path and it reads no stdin. Neither review
    mode does either: decision is then the review's own operation, and decision_operation names the decision whose
    pointer journal the review shares. approver names the account whose SID the census expects in the pending event
    (approver_of): the setup's second administrator, or its administrator. route is the second administrator's
    reviewed steps (_load_route) and route_shas their file digests: a decision's are its profile's pinned route, a
    review's the steps reviewed so far, whose keys it then sends and whose digests its terminal names.
    """
    if approver not in APPROVER_ROLES or _APPROVER_ACCOUNT[approver] not in binding.get("setup", {}):
        raise ValueError("windows_uac_action")
    route = [_route_screen(step) for step in route]
    if (len(route) != len(route_shas) or len(route) > ROUTE_STEPS or route and approver != "second-administrator"
            or any(type(item) is not str or re.fullmatch("[0-9a-f]{64}", item) is None for item in route_shas)):
        raise ValueError("windows_uac_action")
    routing = {"UAC_ROUTE": route, "UAC_ROUTE_KEYS": {key: list(codes) for key, codes in ROUTE_KEYS.items()}, "UAC_ROUTE_SECONDS": ROUTE_STEP_SECONDS}
    if (mode not in {"uac-decide", "uac-status", "uac-review", "uac-review-status"} or type(decision) is not str
            or str(UUID(decision)) != decision):
        raise ValueError("windows_uac_action")
    # Context and event custody stay with the original row; phase input owners have their own fixed child IDs.
    if mode in {"uac-review", "uac-decide"}:
        input_correlation = scenario_operation if input_correlation is None else input_correlation
        if not _canonical(scenario_operation) or not _canonical(input_correlation):
            raise ValueError("windows_uac_action")
        if phase_binding is not None or parent_plan is not None:
            try:
                if (type(parent_plan) is not dict or parent_plan.get("correlationId") != scenario_operation
                        or type(phase_binding) is not dict):
                    raise ValueError("windows_uac_action")
                phase = active_tun.validate_phase_binding(phase_binding, parent_plan, input_correlation)["phase"]
                if row != _ACTIVE_TUN_PHASE_ROWS[phase]:
                    raise ValueError("windows_uac_action")
            except (ValueError, KeyError, TypeError):
                raise ValueError("windows_uac_action") from None
            if mode == "uac-decide" and decision != decision_id(input_correlation):
                raise ValueError("windows_uac_action")
        elif input_correlation != scenario_operation:
            raise ValueError("windows_uac_action")
    elif input_correlation is not None or phase_binding is not None or parent_plan is not None:
        raise ValueError("windows_uac_action")
    helpers = "import hashlib,json,os,re\n"
    helpers += "UAC_PRELUDE=" + repr(_PRELUDE) + "\nUAC_EXIT=" + repr(_EXIT) + "\n"
    source = packets.program(binding, "observe", decision).decode()
    source = _replace_once(source, "MODE='observe'", "MODE=" + repr(mode))
    marker = "        elif MODE in {'observe','idle-inventory','reboot'}:\n"
    if mode == "uac-review-status":
        helpers += "".join(inspect.getsource(item) + "\n" for item in _REVIEW_STATUS_SOURCES)
        source = _replace_once(source, "        epoch();chain()",
                               "        epoch();chain()\n"
                               "        uac_known=_uac_review_receipts(root,OPERATION)\n"
                               "        if uac_known is not None:print(json.dumps(uac_known));return")
        source = _replace_once(source, marker,
                               "        elif MODE=='uac-review-status':\n"
                               "            result=_uac_review_status_open(root,OPERATION)\n" + marker)
    elif mode == "uac-review":
        if (answer not in DECISIONS or type(attempt) is not int or not 1 <= attempt <= ATTEMPT_LIMIT or type(row) is not dict
                or row.get("decision") != answer or row.get("prompt") != prompt or not _canonical(scenario_operation)
                or decision != review_id(input_correlation) or decision_operation != decision_id(input_correlation)):
            raise ValueError("windows_uac_action")
        _validate_context(context)
        census = census_source(row, context, binding["setup"][_APPROVER_ACCOUNT[approver]])
        bindings = {"UAC_DECISION": answer, "UAC_PROMPT": prompt, "UAC_ATTEMPT": attempt, "UAC_ROW": row, "UAC_CONTEXT": context,
                    "UAC_SCENARIO_OPERATION": scenario_operation, "UAC_DECISION_ID": decision_operation, "UAC_CENSUS_SCRIPT": census,
                    "UAC_GATE_SECONDS": GATE_SECONDS, "UAC_PROMPT_AGE": PROMPT_AGE_SECONDS, "UAC_REVIEW_SETTLE": REVIEW_SETTLE_SECONDS,
                    "UAC_ROUTE_SHAS": list(route_shas), **(routing if route else {"UAC_ROUTE": []})}
        helpers += "".join(key + "=" + repr(value) + "\n" for key, value in bindings.items())
        helpers += "".join(inspect.getsource(item) + "\n" for item in _REVIEW_SOURCES + (_REVIEW_ROUTE_SOURCES if route else ()))
        source = _replace_once(source, marker,
                               "        elif MODE=='uac-review':\n"
                               "            require(state=='running','instance_guest_not_ready')\n"
                               "            fresh=script('login-session-'+os.urandom(6).hex(),SESSION_SCRIPT)\n"
                               "            uac_review=_UacReview(root,OPERATION,UAC_ATTEMPT)\n"
                               "            result=_uac_review_flow(uac_review,root,monitor,vm_guard,script,fresh)\n" + marker)
        # A begun attempt always ends with a terminal, and a terminal it already has is the reply, not this refusal.
        source = _replace_once(source, "        print(json.dumps({'state':'blocked','operationId':OPERATION,'reason':reason,'errorClass':type(error).__name__,'replayAllowed':False}))",
                               "        failed={'state':'blocked','operationId':OPERATION,'reason':reason,'errorClass':type(error).__name__,'replayAllowed':False}\n"
                               "        if locals().get('uac_review')is not None:\n"
                               "            try:failed=uac_review.reply(reason)or failed\n"
                               "            except BaseException:pass\n"
                               "        print(json.dumps(failed))")
    elif mode == "uac-status":
        helpers += "".join(inspect.getsource(item) + "\n" for item in _STATUS_SOURCES)
        source = _replace_once(source, "        epoch();chain()",
                               "        epoch();chain()\n"
                               "        uac_known=_uac_receipts(root,OPERATION)\n"
                               "        if uac_known is not None:print(json.dumps(_uac_attempt_frame(root/'windows-uac'/OPERATION,uac_known)));return")
        source = _replace_once(source, marker,
                               "        elif MODE=='uac-status':\n"
                               "            require(state=='running','instance_guest_not_ready')\n"
                               "            result=_uac_status_open(root,save,vm_guard,script)\n" + marker)
    else:
        if (answer not in DECISIONS or type(attempt) is not int or not 1 <= attempt <= ATTEMPT_LIMIT or type(row) is not dict
                or row.get("decision") != answer or row.get("prompt") != prompt or not _canonical(scenario_operation)):
            raise ValueError("windows_uac_action")
        _validate_context(context)
        if approver != "administrator" and "account" not in profile or list(route_shas) != profile.get("route", []):
            raise ValueError("windows_uac_action")
        # The account crop is one more reviewed region: the frame must show the approver's account selected. A routed
        # profile's focus crop is one more: the password box the secret goes into has the focus.
        screen = {"width": profile["width"], "height": profile["height"],
                  "crops": profile["crops"] + [profile[name] for name in ("account", "focus") if name in profile]}
        census = census_source(row, context, binding["setup"][_APPROVER_ACCOUNT[approver]])
        bindings = {"UAC_DECISION": answer, "UAC_PROMPT": prompt, "UAC_ATTEMPT": attempt, "UAC_ROW": row, "UAC_CONTEXT": context, "UAC_SCREEN": screen,
                    "UAC_FIELD": profile["field"], "UAC_PROFILE_SHA": profile_sha, "UAC_SCENARIO_OPERATION": scenario_operation, "UAC_CENSUS_SCRIPT": census,
                    "UAC_GATE_SECONDS": GATE_SECONDS, "UAC_PROMPT_AGE": PROMPT_AGE_SECONDS, "UAC_CLOSE_WAIT": CLOSE_WAIT_MILLISECONDS, "UAC_DARK_LEVEL": DARK_LEVEL,
                    **routing}
        helpers += "".join(key + "=" + repr(value) + "\n" for key, value in bindings.items())
        helpers += "".join(inspect.getsource(item) + "\n" for item in _DECIDE_SOURCES)
        source = _replace_once(source, "        epoch();chain()",
                               "        epoch();chain()\n"
                               "        uac_owner=_UacOwner(root,OPERATION,UAC_ATTEMPT)\n"
                               "        import sys")
        # The owner forks after the root lock and before opening provider connections or wire files.
        source = _replace_once(source, "        if PROVIDER=='libvirt-windows':\n            import libvirt,libvirt_qemu",
                               "        launched=uac_owner.start(lock,held,sys.stdin.buffer,wait_seconds=" + repr(OWNER_WAIT_SECONDS) + ")\n"
                               "        if type(launched)is dict:print(json.dumps(_uac_attempt_frame(uac_owner.directory,launched)));return\n"
                               "        globals()['UAC_SECRET']=launched;launched=None\n"
                               "        if PROVIDER=='libvirt-windows':\n            import libvirt,libvirt_qemu")
        source = _replace_once(source, marker,
                               "        elif MODE=='uac-decide':\n"
                               "            require(state=='running','instance_guest_not_ready')\n"
                               "            fresh=script('login-session-'+os.urandom(6).hex(),SESSION_SCRIPT)\n"
                               "            result=_uac_flow(uac_owner,root,save,monitor,vm_guard,script,fresh)\n" + marker)
        source = _replace_once(source, "        vm_guard();print(json.dumps(result))",
                               "        vm_guard()\n"
                               "        if uac_owner.child:uac_owner.finish(result)\n"
                               "        print(json.dumps(result))")
        source = _replace_once(source, "        print(json.dumps({'state':'blocked','operationId':OPERATION,'reason':reason,'errorClass':type(error).__name__,'replayAllowed':False}))",
                               "        failed={'state':'blocked','operationId':OPERATION,'reason':reason,'errorClass':type(error).__name__,'replayAllowed':False}\n"
                               "        if locals().get('uac_owner')is not None and uac_owner.child:\n"
                               "            try:uac_owner.fail(reason)\n"
                               "            except BaseException:pass\n"
                               "        print(json.dumps(failed))")
        source = _replace_once(source, "        for descriptor in reversed(held):os.close(descriptor)",
                               "        for descriptor in reversed(held):os.close(descriptor)\n"
                               "        if locals().get('uac_owner')is not None and uac_owner.child:os._exit(0)")
    if mode in {"uac-review", "uac-decide"} and row == _ACTIVE_TUN_PHASE_ROWS["find-best"]:
        if phase_binding is None or parent_plan is None:
            raise ValueError("windows_uac_action")
        # Keep ordinary packets byte-identical. Both replacement paths must prove exactly one original broker.
        helpers = inspect.getsource(_uac_exact_seed) + "\n" + _replace_once(
            helpers, "need(value['helpers']==0,'instance_uac_helper_present')",
            "need(_uac_exact_seed(value,fresh,administrator),'instance_uac_helper_present')")
    raw = (helpers + source).encode()
    compile(raw, "fixed Windows UAC decision", "exec")
    return raw


def decision_id(correlation_id):
    """One decision per scenario: a repeat of the same inputs reads the same journal."""
    return str(uuid5(UUID(correlation_id), _DECISION_NAMESPACE))


def review_id(correlation_id):
    """One review per scenario, beside its decision and never in its journal."""
    return str(uuid5(UUID(correlation_id), _REVIEW_NAMESPACE))


def _canonical(value):
    try:
        return type(value) is str and str(UUID(value)) == value
    except ValueError:
        return False


def validate_inputs(inputs, *, direct=False):
    """Exactly the five fields. The direct prompt never reaches this through MCP."""
    if (type(inputs) is not dict or set(inputs) != INPUT_FIELDS or any(type(value) is not str for value in inputs.values())
            or re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", inputs["host"]) is None
            or not _canonical(inputs["environment"]) or not _canonical(inputs["correlationId"])
            or inputs["decision"] not in DECISIONS
            or inputs["prompt"] not in (*PROMPTS, *(("qualification",) if direct else ()))):
        raise ValueError("windows_uac_inputs")
    return inputs


def _validate_context(context):
    if (type(context) is not dict or set(context) != {"operationRoot", "ordinarySid", "ordinarySessionId", "bootFileTimeUtc"}
            or type(context["operationRoot"]) is not str or type(context["ordinarySid"]) is not str
            or _SID_FORM.fullmatch(context["ordinarySid"]) is None or type(context["ordinarySessionId"]) is not int
            or context["ordinarySessionId"] < 0 or type(context["bootFileTimeUtc"]) is not str
            or _BIRTH_FORM.fullmatch(context["bootFileTimeUtc"]) is None
            or re.fullmatch(_ROOT_FORM + "[0-9a-f-]{36}", context["operationRoot"]) is None):
        raise ValueError("windows_uac_context")
    return context


def _rect(value, width, height):
    if type(value) is not list or len(value) != 4 or any(type(item) is not int for item in value):
        raise ValueError("windows_uac_profile")
    x0, y0, x1, y1 = value
    if not 0 <= x0 < x1 <= width or not 0 <= y0 < y1 <= height:
        raise ValueError("windows_uac_profile")
    return value


def _overlaps(left, right):
    return left[0] < right[2] and right[0] < left[2] and left[1] < right[3] and right[1] < left[3]


def _clear_regions(rows, width, height, box=None):
    """Each reviewed crop well formed and clear of the pointer's old and new parking places, and of the caret's field."""
    # Profiles reviewed before the park moved kept the centre, where an earlier pointer move left the arrow. The park
    # (_uac_park) puts it in the top right corner: only the height is searched, so a region left of the corner's
    # columns never meets the arrow at any offset.
    pointer = [width // 2 - 4, height // 2 - 4, width // 2 + 24, height // 2 + 40]
    corner = [width - _PARK_COLUMNS, 0, width, height]
    if box is not None and (_overlaps(box, pointer) or _overlaps(box, corner)):
        raise ValueError("windows_uac_profile_pointer_gap")
    for row in rows:
        if type(row) is not dict or set(row) != {"rect", "sha256"} or type(row["sha256"]) is not str or re.fullmatch("[0-9a-f]{64}", row["sha256"]) is None:
            raise ValueError("windows_uac_profile")
        crop = _rect(row["rect"], width, height)
        if _overlaps(crop, pointer) or _overlaps(crop, corner):
            raise ValueError("windows_uac_profile_pointer_gap")
        if box is not None and _overlaps(crop, box):
            raise ValueError("windows_uac_profile_caret")


def _digests(value):
    return type(value) is list and all(type(item) is str and re.fullmatch("[0-9a-f]{64}", item) is not None for item in value)


def validate_profile(profile, deployment, prompt, approver="administrator", *, account_required=False):
    """A reviewed profile: exact crops that leave out the caret's field and the pointer's parking place.

    A profile of the second administrator, and any approve profile on a clone that has one (account_required), names
    its approver and the account crop that shows that account selected; a fixture administrator's profile elsewhere has
    neither. A second administrator's profile reached by a reviewed route also pins that route's step digests in order
    and names a focus crop, the password box's focused border next to the field.
    """
    fields = set(profile) if type(profile) is dict else None
    named = fields in (_PROFILE_FIELDS | _ACCOUNT_FIELDS, _PROFILE_FIELDS | _ACCOUNT_FIELDS | _ROUTE_FIELDS)
    routed = fields == _PROFILE_FIELDS | _ACCOUNT_FIELDS | _ROUTE_FIELDS
    if (fields not in (_PROFILE_FIELDS, _PROFILE_FIELDS | _ACCOUNT_FIELDS, _PROFILE_FIELDS | _ACCOUNT_FIELDS | _ROUTE_FIELDS)
            or approver not in APPROVER_ROLES
            or not named and (account_required or approver != "administrator") or named and profile["approver"] != approver
            or routed and (approver != "second-administrator" or not _digests(profile["route"]) or not 1 <= len(profile["route"]) <= ROUTE_STEPS)
            or type(profile["schemaVersion"]) is not int or profile["schemaVersion"] != 1 or profile["deploymentId"] != deployment
            or profile["prompt"] != prompt or type(profile["width"]) is not int or type(profile["height"]) is not int
            or not 320 <= profile["width"] <= 4096 or not 200 <= profile["height"] <= 2160
            # At most eight regions, the account's and the focus's among them.
            or type(profile["crops"]) is not list or not 1 <= len(profile["crops"]) <= 8 - named - routed
            or type(profile["reviewedFrameSha256"]) is not str or re.fullmatch("[0-9a-f]{64}", profile["reviewedFrameSha256"]) is None):
        raise ValueError("windows_uac_profile")
    width, height = profile["width"], profile["height"]
    field = profile["field"]
    if (type(field) is not dict or set(field) != {"rect", "maxDarkPixels"} or type(field["maxDarkPixels"]) is not int or field["maxDarkPixels"] < 0):
        raise ValueError("windows_uac_profile")
    box = _rect(field["rect"], width, height)
    _clear_regions(profile["crops"] + [profile[name] for name in ("account", "focus") if name in profile], width, height, box)
    if routed:
        # The focus crop is the box's border: columns shared with the field, rows just above or below it, never inside.
        focus = profile["focus"]["rect"]
        if not (focus[0] < box[2] and box[0] < focus[2]
                and (box[3] <= focus[1] <= box[3] + _FOCUS_REACH or box[1] - _FOCUS_REACH <= focus[3] <= box[1])):
            raise ValueError("windows_uac_profile_focus")
        # The account crop is the selected credential's name: columns shared with the field, ending just above it.
        account = profile["account"]["rect"]
        if not (account[0] < box[2] and box[0] < account[2] and account[3] <= box[1] <= account[3] + _ACCOUNT_REACH):
            raise ValueError("windows_uac_profile_account")
    return profile


def validate_step(step, deployment, prompt, approver, number, after):
    """One reviewed route step: the frame a review kept after the steps before it (after, their digests in order), its
    exact crops clear of the state's password box (field), and the one closed key the reviewer chose for it. Only a
    second administrator's install-helper prompt has a route."""
    if (type(step) is not dict or set(step) != _STEP_FIELDS or approver != "second-administrator" or prompt != "install-helper"
            or type(number) is not int or not 1 <= number <= ROUTE_STEPS or type(step["step"]) is not int or step["step"] != number
            or type(step["schemaVersion"]) is not int or step["schemaVersion"] != 1 or step["deploymentId"] != deployment
            or step["prompt"] != prompt or step["approver"] != approver or not _digests(step["after"]) or step["after"] != list(after)
            or type(step["key"]) is not str or step["key"] not in ROUTE_KEYS
            or type(step["width"]) is not int or type(step["height"]) is not int
            or not 320 <= step["width"] <= 4096 or not 200 <= step["height"] <= 2160
            or type(step["crops"]) is not list or not 1 <= len(step["crops"]) <= 8
            or type(step["reviewedFrameSha256"]) is not str or re.fullmatch("[0-9a-f]{64}", step["reviewedFrameSha256"]) is None):
        raise ValueError("windows_uac_profile")
    # field is the state's password box, where a caret may blink: no step crop may cover it.
    _clear_regions(step["crops"], step["width"], step["height"], _rect(step["field"], step["width"], step["height"]))
    return step


def _route_screen(step):
    """What a packet needs of one validated step: its screen and its key."""
    if type(step) is not dict or step.get("key") not in ROUTE_KEYS:
        raise ValueError("windows_uac_action")
    return {"width": step["width"], "height": step["height"], "crops": step["crops"], "key": step["key"]}


def _png_pixels(raw):
    """The RGB rows of one QMP screendump PNG; truecolor, 8 bit, not interlaced, and nothing else."""
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        raise ValueError("windows_uac_frame_format")
    at = 8
    width = height = None
    compressed = bytearray()
    while at < len(raw):
        size = struct.unpack(">I", raw[at:at + 4])[0]
        kind, body = raw[at + 4:at + 8], raw[at + 8:at + 8 + size]
        if at + 12 + size > len(raw) or zlib.crc32(kind + body) & 0xffffffff != struct.unpack(">I", raw[at + 8 + size:at + 12 + size])[0]:
            raise ValueError("windows_uac_frame_format")
        at += 12 + size
        if kind == b"IHDR":
            width, height, depth, color, compression, method, interlace = struct.unpack(">IIBBBBB", body)
            if (depth, color, compression, method, interlace) != (8, 2, 0, 0, 0):
                raise ValueError("windows_uac_frame_format")
        elif kind == b"IDAT":
            compressed.extend(body)
        elif kind == b"IEND":
            break
    if width is None or not 320 <= width <= 4096 or not 200 <= height <= 2160:
        raise ValueError("windows_uac_frame_format")
    stride = width * 3
    rows = zlib.decompress(bytes(compressed))
    if len(rows) != height * (stride + 1):
        raise ValueError("windows_uac_frame_format")
    pixels = bytearray(height * stride)
    above = bytearray(stride)
    for y in range(height):
        start = y * (stride + 1)
        kind, row = rows[start], bytearray(rows[start + 1:start + 1 + stride])
        if kind > 4:
            raise ValueError("windows_uac_frame_format")
        for x in range(stride):
            left = row[x - 3] if x >= 3 else 0
            up = above[x]
            corner = above[x - 3] if x >= 3 else 0
            if kind == 1:
                value = left
            elif kind == 2:
                value = up
            elif kind == 3:
                value = (left + up) // 2
            elif kind == 4:
                estimate = left + up - corner
                near = (abs(estimate - left), abs(estimate - up), abs(estimate - corner))
                value = left if near[0] <= near[1] and near[0] <= near[2] else up if near[1] <= near[2] else corner
            else:
                value = 0
            row[x] = (row[x] + value) & 255
        pixels[y * stride:(y + 1) * stride] = row
        above = row
    return width, height, bytes(pixels)


def _frame_pixels(frame):
    return _png_pixels(frame) if frame.startswith(b"\x89PNG") else ppm(frame)


def _region(pixels, width, rect, dy=0):
    return b"".join(pixels[((y + dy) * width + rect[0]) * 3:((y + dy) * width + rect[2]) * 3] for y in range(rect[1], rect[3]))


class CropOnEdge(ValueError):
    """A reviewed region whose boundary band lies on a strong local edge: the review refuses it, the decision stays exact.

    region is "crops" or "account", index the region's 0-based place in that list (0 for account),
    rect its rectangle, pixel the first band pixel (x, y) in raster order on a strong edge, neighbour the 4-neighbour it
    steps to and step the largest channel difference between them.
    """

    reason = "windows_uac_profile_crop_edge"

    def __init__(self, region, index, rect, pixel, neighbour, step):
        self.region, self.index, self.rect = region, index, list(rect)
        self.pixel, self.neighbour, self.step = tuple(pixel), tuple(neighbour), step
        super().__init__("%s: %s[%d] %s pixel (%d, %d) steps %d to (%d, %d)"
                         % (self.reason, region, index, self.rect, *self.pixel, step, *self.neighbour))


def _edge_pixels(pixels, width, height, rect):
    """Each pixel of rect's boundary band on a strong local edge, in raster order, as ((x, y), neighbour, step).

    The band is 1 px outside the rectangle and its outer _EDGE_MARGIN pixels, within the frame. A pixel is
    on a strong edge when some channel steps by at least _EDGE_STEP to one of its 4-neighbours in the frame, unless that
    step is straight: the pixel and the neighbour each equal their own two neighbours along the step's perpendicular,
    a drawn axis-aligned line or region border that renders the same every time, such as a focused password box's
    underline. Anti-aliased corners, curves and glyphs are never straight. Text inside the band-free interior is fine.
    """
    x0, y0, x1, y1 = rect
    inner = (x0 + _EDGE_MARGIN, y0 + _EDGE_MARGIN, x1 - _EDGE_MARGIN, y1 - _EDGE_MARGIN)

    def at(x, y):
        offset = (y * width + x) * 3
        return pixels[offset:offset + 3]

    def same(x, y, value, dx, dy):
        return all(at(x + s * dx, y + s * dy) == value for s in (-1, 1) if 0 <= x + s * dx < width and 0 <= y + s * dy < height)

    for y in range(max(y0 - 1, 0), min(y1 + 1, height)):
        for x in range(max(x0 - 1, 0), min(x1 + 1, width)):
            if inner[0] <= x < inner[2] and inner[1] <= y < inner[3]:
                continue
            value = at(x, y)
            for dx, dy in ((-1, 0), (1, 0), (0, -1), (0, 1)):
                nx, ny = x + dx, y + dy
                if not (0 <= nx < width and 0 <= ny < height):
                    continue
                other = at(nx, ny)
                step = max(abs(value[k] - other[k]) for k in range(3))
                if step >= _EDGE_STEP and not (same(x, y, value, dy, dx) and same(nx, ny, other, dy, dx)):
                    yield (x, y), (nx, ny), step
                    break


def _refuse_edges(pixels, width, height, named):
    """Refuse the first region, in order, whose boundary band lies on a strong local edge (CropOnEdge).

    named holds (region, index, rect) triples. This is a review-time rule on the reviewed frame only: the decision's
    search still requires every crop's exact bytes.
    """
    for region, index, rect in named:
        for pixel, neighbour, step in _edge_pixels(pixels, width, height, rect):
            raise CropOnEdge(region, index, rect, pixel, neighbour, step)


def _review_identity_edges(profile, pixels, width, height):
    """New identity crops leave unstable corners outside their boundary bands.

    A routed profile's separate focus crop deliberately proves the password box's focused border. Route steps also
    prove a visible focus transition, so their crops may need that border. Neither is an identity crop. Existing
    profiles are read and matched exactly as reviewed; only new profile construction performs this check.
    """
    named = [("crops", index, row["rect"]) for index, row in enumerate(profile["crops"])]
    if "account" in profile:
        named.append(("account", 0, profile["account"]["rect"]))
    _refuse_edges(pixels, width, height, named)


def _only_offset(pixels, width, height, regions, extra=()):
    """The gate searches the height (_uac_find): the reviewed regions must show the prompt at one offset only."""
    every = list(regions) + list(extra)
    offsets = range(-min(rect[1] for rect in every), height - max(rect[3] for rect in every) + 1)
    reviewed = [_region(pixels, width, rect) for rect in regions]
    if [dy for dy in offsets if all(_region(pixels, width, rect, dy) == body for rect, body in zip(regions, reviewed))] != [0]:
        raise ValueError("windows_uac_profile_ambiguous")


def _profiles(root, deployment):
    directory = Path(root).resolve(strict=True) / ".runtime/windows-uac-profiles" / deployment
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for path in (directory.parent, directory):
        os.chmod(path, 0o700)
    return directory


def _shown_somewhere(pixels, width, height, rows):
    """Whether every reviewed crop of rows matches this frame at some one vertical offset: the decision's search."""
    rects = [row["rect"] for row in rows]
    for dy in range(-min(rect[1] for rect in rects), height - max(rect[3] for rect in rects) + 1):
        if all(hashlib.sha256(_region(pixels, width, row["rect"], dy)).hexdigest() == row["sha256"] for row in rows):
            return True
    return False


def _make_profile(deployment, prompt, frame, crops, field, max_dark_pixels, approver, account, focus=None, route=(), *, reviewed_caret=None):
    """A validated profile of one frame, with its regions at one offset only and an empty field, and that frame's pixels.

    Pass reviewed_caret as the absolute one-pixel-wide rectangle of a visible blinking caret
    to require an exact match to its position and max_dark_pixels during either review.
    """
    width, height, pixels = _frame_pixels(frame)
    rows = [{"rect": list(rect), "sha256": hashlib.sha256(_region(pixels, width, rect)).hexdigest()} for rect in crops]
    profile = {"schemaVersion": 1, "deploymentId": deployment, "prompt": prompt, "width": width, "height": height, "crops": rows,
               "field": {"rect": list(field), "maxDarkPixels": max_dark_pixels}, "reviewedFrameSha256": hashlib.sha256(frame).hexdigest()}
    if account is not None:
        profile.update(approver=approver, account={"rect": list(account), "sha256": hashlib.sha256(_region(pixels, width, account)).hexdigest()})
    if route:
        profile.update(route=list(route), focus={"rect": list(focus), "sha256": hashlib.sha256(_region(pixels, width, focus)).hexdigest()})
    validate_profile(profile, deployment, prompt, approver, account_required=account is not None)
    _only_offset(pixels, width, height, [row["rect"] for row in rows] + [profile[name]["rect"] for name in ("account", "focus") if name in profile],
                 [list(field)])
    inside = _region(pixels, width, field)
    dark = sum(max(inside[at:at + 3]) < DARK_LEVEL for at in range(0, len(inside), 3))
    if reviewed_caret is not None:
        # A blink-off frame cannot establish the budget for the visible caret. Require all
        # dark pixels to occupy exactly the reviewed column before creating the profile.
        left, top, right, bottom = _rect(reviewed_caret, width, height)
        column = _region(pixels, width, reviewed_caret)
        if (right != left + 1 or not field[0] <= left < field[2] or not field[1] <= top < bottom <= field[3]
                or dark != max_dark_pixels or dark != bottom - top
                or any(max(column[at:at + 3]) >= DARK_LEVEL for at in range(0, len(column), 3))):
            raise ValueError("windows_uac_profile_caret")
    if dark > max_dark_pixels:
        raise ValueError("windows_uac_profile_field_not_empty")
    return profile, (width, height, pixels)


def reviewed_uac_profile(root, deployment, prompt, frame, crops, field, max_dark_pixels, *, direct=False, approver="administrator", account=None, reviewed_caret=None):
    """Hash the reviewed regions of a frame the reviewer opened, with the prompt up and unanswered.

    Direct setup only, with no MCP route. The frame shows public pixels and an empty field, and
    the profile is create-only: a changed layout is a new review of a new clone. The frame a
    windows-uac-review retained is such a frame: pass the bytes retained_review_frame returns.

    account is the region of the account name the prompt shows selected, which must be approver's: needed for the
    second administrator (an install-helper prompt of APPROVERS) and for any approve profile on a clone that has one.
    A second administrator reached by a route has its own maker, reviewed_uac_route_profile.
    """
    if (type(deployment) is not str or not _canonical(deployment) or prompt not in (*PROMPTS, *(("qualification",) if direct else ()))
            or approver not in APPROVER_ROLES or approver != "administrator" and (account is None or prompt != "install-helper")):
        raise ValueError("windows_uac_profile")
    profile, (width, height, pixels) = _make_profile(deployment, prompt, frame, crops, field, max_dark_pixels, approver, account,
                                                     reviewed_caret=reviewed_caret)
    _review_identity_edges(profile, pixels, width, height)
    login._retain_local(_profiles(root, deployment), _profile_name(prompt, approver), profile)
    return profile


def _route_review(root, correlation_id):
    """The second administrator's retained review frame and its record, bound to each other: the frame's digest is the
    one the record names, and the review was of a row whose approver is the second administrator, on install-helper."""
    frame, record = retained_review_frame(root, correlation_id)
    if (hashlib.sha256(frame).hexdigest() != record["frameSha256"] or approver_of(record.get("scenarioId")) != "second-administrator"
            or record["prompt"] != "install-helper" or not _canonical(record["environment"]) or not _digests(record["route"])):
        raise ValueError("windows_uac_profile")
    return frame, record


def _step_frames(root, deployment, prompt, approver, steps):
    """Each step's privately kept reviewed frame, checked against the digest its step names."""
    directory = Path(root) / ".runtime/windows-uac-profiles" / deployment
    frames = []
    for number, step in enumerate(steps, 1):
        raw = _read_private(directory / _step_frame_name(prompt, approver, number), REVIEW_FRAME_BYTES)
        if hashlib.sha256(raw).hexdigest() != step["reviewedFrameSha256"]:
            raise ValueError("windows_uac_profile_route")
        frames.append(raw)
    return frames


def _keep_once(directory, name, raw):
    """Create-only, and a retry that finds the same bytes already kept goes on."""
    try:
        login._retain_local(directory, name, raw)
    except FileExistsError:
        if _read_private(directory / name, REVIEW_FRAME_BYTES) != raw:
            raise ValueError("windows_uac_profile_route") from None


def reviewed_uac_route_profile(root, correlation_id, crops, field, max_dark_pixels, account, focus, *, reviewed_caret=None):
    """The second administrator's routed profile, from the frame the review of correlation_id kept after the whole route.

    Direct setup only, with no MCP route, and create-only. The frame must show the second administrator selected with its
    empty password box focused: account is that name just above the field's columns, focus the box's focused border
    just above or below the field. The route the review followed must be every reviewed step, which the profile then pins
    and closes. Its regions together must show none of the steps' kept frames, so they prove the selection and the
    focus, not only a visible name, and the frame must not still show the last step.
    """
    frame, record = _route_review(root, correlation_id)
    deployment, prompt, approver, route = record["environment"], "install-helper", "second-administrator", record["route"]
    steps, digests = _load_route(root, deployment, prompt, approver)
    if not route or digests != route:
        raise ValueError("windows_uac_profile_route")
    profile, (width, height, pixels) = _make_profile(deployment, prompt, frame, crops, field, max_dark_pixels, approver, account,
                                                     focus, route, reviewed_caret=reviewed_caret)
    if _shown_somewhere(pixels, width, height, steps[-1]["crops"]):
        raise ValueError("windows_uac_profile_step_unchanged")
    regions = profile["crops"] + [profile["account"], profile["focus"]]
    for raw in _step_frames(root, deployment, prompt, approver, steps):
        shown = _frame_pixels(raw)
        if shown[:2] == (width, height) and _shown_somewhere(shown[2], width, height, regions):
            raise ValueError("windows_uac_profile_step_frame")
    _review_identity_edges(profile, pixels, width, height)
    login._retain_local(_profiles(root, deployment), _profile_name(prompt, approver), profile)
    return profile


def reviewed_uac_step(root, correlation_id, crops, key, field):
    """The next step of the second administrator's keyboard route, from the frame the review of correlation_id kept.

    Direct setup only, with no MCP route, and create-only. That review's route must be every step reviewed so far, so
    the frame is the one after them, and the frame must no longer show the last step's crops at any offset. crops show
    this state, including where the focus is, which key must visibly move (the route waits for them to change after
    the key); field is this state's password box, where a caret may blink, which no crop may cover. key is one closed
    name of ROUTE_KEYS. The frame is kept privately beside the step. Once the routed profile exists its route is closed.
    """
    frame, record = _route_review(root, correlation_id)
    deployment, prompt, approver, route = record["environment"], "install-helper", "second-administrator", record["route"]
    if len(route) >= ROUTE_STEPS or key not in ROUTE_KEYS:
        raise ValueError("windows_uac_profile")
    if os.path.lexists(Path(root).resolve(strict=True) / ".runtime/windows-uac-profiles" / deployment / _profile_name(prompt, approver)):
        raise ValueError("windows_uac_profile_route_closed")
    steps, digests = _load_route(root, deployment, prompt, approver)
    if digests != route:
        raise ValueError("windows_uac_profile_route")
    width, height, pixels = _frame_pixels(frame)
    rows = [{"rect": list(rect), "sha256": hashlib.sha256(_region(pixels, width, rect)).hexdigest()} for rect in crops]
    step = {"schemaVersion": 1, "deploymentId": deployment, "prompt": prompt, "approver": approver, "step": len(route) + 1, "after": route,
            "width": width, "height": height, "crops": rows, "field": list(field), "key": key,
            "reviewedFrameSha256": hashlib.sha256(frame).hexdigest()}
    validate_step(step, deployment, prompt, approver, len(route) + 1, route)
    _only_offset(pixels, width, height, [row["rect"] for row in rows])
    if steps and _shown_somewhere(pixels, width, height, steps[-1]["crops"]):
        raise ValueError("windows_uac_profile_step_unchanged")
    directory = _profiles(root, deployment)
    _keep_once(directory, _step_frame_name(prompt, approver, len(route) + 1), frame)
    login._retain_local(directory, _step_name(prompt, approver, len(route) + 1), step)
    return step


def discard_uac_route(root, deployment, prompt, first, *, approver="second-administrator"):
    """Set aside the reviewed steps from first on, after a review showed a step's key led elsewhere; the earlier steps stay.

    Direct setup only. Nothing is deleted: the steps and their frames move whole into a new dated folder under
    discarded/, as evidence of the key that led elsewhere. A route a routed profile pins is closed and never changes.
    Returns the names moved.
    """
    if (type(deployment) is not str or not _canonical(deployment) or approver != "second-administrator" or prompt != "install-helper"
            or type(first) is not int or not 1 <= first <= ROUTE_STEPS):
        raise ValueError("windows_uac_profile")
    directory = Path(root).resolve(strict=True) / ".runtime/windows-uac-profiles" / deployment
    if os.path.lexists(directory / _profile_name(prompt, approver)):
        raise ValueError("windows_uac_profile_route_closed")
    names = [name for number in range(first, ROUTE_STEPS + 1)
             for name in (_step_name(prompt, approver, number), _step_frame_name(prompt, approver, number)) if os.path.lexists(directory / name)]
    if not names:
        return []
    kept = directory / "discarded"
    kept.mkdir(mode=0o700, exist_ok=True)
    target = kept / (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + os.urandom(4).hex())
    target.mkdir(mode=0o700)
    for path in (kept, target):
        os.chmod(path, 0o700)
    # Later steps first, so a move cut short never leaves a later step after a gap.
    for name in sorted(names, reverse=True):
        os.rename(directory / name, target / name)
    return sorted(names)


def _read_private(path, limit=65536):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(descriptor)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600
                or not 0 < info.st_size <= limit):
            raise ValueError("windows_uac_private_file")
        raw = bytearray()
        while len(raw) <= info.st_size:
            chunk = os.read(descriptor, min(1048576, info.st_size + 1 - len(raw)))
            if not chunk:
                break
            raw += chunk
    finally:
        os.close(descriptor)
    if len(raw) != info.st_size:
        raise ValueError("windows_uac_private_file")
    return bytes(raw)


def _png(frame):
    """A PNG of a PPM frame's exact pixels for an image viewer; _png_pixels reads the same pixels back."""
    width, height, pixels = ppm(frame)
    stride = width * 3
    rows = b"".join(b"\x00" + pixels[y * stride:(y + 1) * stride] for y in range(height))

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body) & 0xffffffff)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b""))


def retained_review_frame(root, correlation_id):
    """The frame a windows-uac-review kept for this scenario, and what it shows, for reviewed_uac_profile or
    reviewed_uac_step: record["route"] names the reviewed steps whose keys the review sent before it kept the frame.

    Only a retained result counts, and the private copy must still be the frame that result names.
    """
    root = Path(root).resolve(strict=True)
    directory = root / _REVIEWS / review_id(correlation_id)
    try:
        known = _review_known(directory)
        intended = json.loads(_read_private(directory / "intent.json"))
        # A review retained before routes existed sent no key: its route is empty, as its intent's is.
        if (known is None or known.get("state") != "review-frame-retained" or intended.get("correlationId") != correlation_id
                or known.get("route", []) != intended.get("route", []) or not _digests(known.get("route", []))):
            raise ValueError("windows_uac_review_frame_unavailable")
        raw = _read_private(directory / "frame.ppm", REVIEW_FRAME_BYTES)
        if hashlib.sha256(raw).hexdigest() != known["frameSha256"] or ppm(raw)[:2] != (known["width"], known["height"]):
            raise ValueError("windows_uac_review_frame_unavailable")
        return raw, {"environment": intended["environment"], "prompt": intended["prompt"], "frameSha256": known["frameSha256"],
                     "width": known["width"], "height": known["height"], "pointerMoved": known["pointerMoved"],
                     "wakeMilliseconds": known["wakeMilliseconds"], "route": list(known.get("route", [])), "scenarioId": intended["scenarioId"]}
    except (OSError, ValueError, KeyError):
        raise ValueError("windows_uac_review_frame_unavailable") from None


def _load_profile(root, deployment, prompt, approver="administrator", account_required=False):
    raw = _read_private(root / ".runtime/windows-uac-profiles" / deployment / _profile_name(prompt, approver))
    return validate_profile(json.loads(raw), deployment, prompt, approver, account_required=account_required), hashlib.sha256(raw).hexdigest()


def _load_route(root, deployment, prompt, approver, pinned=None):
    """(steps, digests) of the second administrator's reviewed route, each step checked against the digests before it.

    pinned is a routed profile's route: exactly those step files, by digest. Without it (a review, or a new step) the
    consecutive steps present. Any other approver has no route.
    """
    if approver != "second-administrator" or prompt != "install-helper":
        if pinned:
            raise ValueError("windows_uac_profile")
        return [], []
    directory = Path(root) / ".runtime/windows-uac-profiles" / deployment
    steps, digests = [], []
    for number in range(1, (ROUTE_STEPS if pinned is None else len(pinned)) + 1):
        path = directory / _step_name(prompt, approver, number)
        if pinned is None and not os.path.lexists(path):
            break
        raw = _read_private(path)
        digest = hashlib.sha256(raw).hexdigest()
        if pinned is not None and digest != pinned[number - 1]:
            raise ValueError("windows_uac_profile")
        steps.append(validate_step(json.loads(raw), deployment, prompt, approver, number, digests))
        digests.append(digest)
    return steps, digests


def _scenario_record(root, correlation):
    journal = root / ".rag_index/native-scenario-executions"
    if not os.path.lexists(journal / (correlation + ".json")):
        return None
    return execution.ScenarioExecutor(journal, None)._read(correlation)


def _binding(root, plan):
    """The deployment's original start intent, read as native_scenario_windows._binding reads it.

    That reader imports readiness_windows_registration and with it the whole sign-in stack, which on a loaded
    coordinator took longer than every other local gate of this action together. The file, its reader and each
    check are the same; test_windows_uac_decision holds both to the same binding and the same refusals.
    """
    from . import readiness_fixture_registry as registry
    try:
        machine = plan.environment
        if not _canonical(machine):
            raise ValueError("windows_uac_environment")
        value, _ = registry._json(Path(root).resolve(strict=True) / ".rag_index/windows-vm-deploy-intents" / (machine + ".intent.json"))
        if (set(value) != {"spec", "setup", "context", "correlationId", "mode", "callerSha256"} or value["mode"] != "start"
                or type(value["spec"]) is not dict or value["spec"].get("deploymentId") != machine):
            raise ValueError("windows_uac_environment")
        binding = {"provider": "raw-qemu-windows", "spec": value["spec"], "setup": value["setup"], "context": value["context"],
                   "uri": None, "domain": None, "xmlSha256": None}
        provider, spec, _, _ = packets.validate_binding(binding)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise ValueError("windows_uac_environment_unavailable") from None
    if provider != "raw-qemu-windows" or spec.deployment_id != plan.environment or spec.host != plan.host:
        raise ValueError("windows_uac_environment_mismatch")
    return binding


def _retained_context(root, correlation):
    """The copy of the job's context the scenario driver kept when it first read it, or None before that read.

    The driver keeps it beside the job's program record (native_scenario_windows._LOCAL_STATE) from a status wait or
    its own uac_context read, which comes before the prompt. The job writes the context once, so the copy is the read.
    """
    path = Path(root).joinpath(*_SCENARIO_LOCAL, correlation, "uac-context.json")
    return json.loads(_read_private(path)) if os.path.lexists(path) else None


def _job_context(root, plan):
    """What the job's context stage retained, and whether it was the driver's kept copy or a host read now.

    The kept copy costs no SSH and no driver import at the prompt. Without it, the driver and the host job it imports are
    loaded here and nowhere earlier: this is the first contact, after every local gate, so a refusal that local files
    decide never loads them. Either way the packet checks the context against the live guest before any key.
    """
    retained = _retained_context(root, plan.correlation_id)
    if retained is not None:
        return _validate_context(retained), "retained"
    from . import native_scenario_windows as windows
    return _validate_context(windows.NativeScenarioWindowsDriver(root, lambda _plan: None).uac_context(plan)), "read"


class _Clock:
    """Where an attempt's time went, kept privately beside its journal. It decides nothing and failing to keep it is silent."""

    def __init__(self):
        self.began, self.wall, self.seconds, self.context = time.monotonic(), time.time(), {}, None

    def mark(self, name):
        self.seconds[name] = round(time.monotonic() - self.began, 3)

    def keep(self, directory, attempt):
        self.mark("replied")
        try:
            login._retain_local(directory, "attempt-%04d.timing.json" % attempt, {"startedAt": round(self.wall, 3), "context": self.context,
                                                                                   "seconds": dict(self.seconds), "replayAllowed": False})
        except (OSError, ValueError):
            pass


def _journal_directory(root, decision, journal=_DECISIONS):
    parent = root / journal
    parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    for path, mask in ((root / ".runtime", 0o022), (parent, 0o077)):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & mask:
            raise ValueError("windows_uac_journal_owner")
    directory = parent / decision
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("windows_uac_journal_owner")
    return directory


def _next_attempt(directory):
    """(next attempt, None), or (None, original) when an earlier submit has no retained known refusal."""
    if not os.path.lexists(directory):
        return 1, None
    numbers = sorted(int(found[1]) for found in (_ATTEMPT_INTENT.fullmatch(name) for name in os.listdir(directory)) if found)
    for number in numbers:
        path = directory / ("attempt-%04d.result.json" % number)
        if not os.path.lexists(path) or json.loads(_read_private(path)).get("state") != "refused":
            return None, number
    return (numbers[-1] + 1 if numbers else 1), None


def _final_refusal(directory, number, retry=_RETRY_REASONS):
    """The retained refusal of that attempt when it ends this operation's submits, else None.

    A gate that searched its whole bound and found no prompt saw it late, not gone: Find Best validates every candidate
    before it prepares the broker, so its prompt follows the pending event by a time no gate bounds. That refusal is
    "not yet" for LATE_PROMPT_GATES gates in all, then final. A prompt found later still answers the 90 s age rule.
    """
    if number < 1:
        return None
    value = json.loads(_read_private(directory / ("attempt-%04d.result.json" % number)))
    if value.get("reason") in retry:
        return None
    if value.get("reason") == _LATE_PROMPT_REASON:
        absent = sum(json.loads(_read_private(directory / ("attempt-%04d.result.json" % earlier))).get("reason") == _LATE_PROMPT_REASON
                     for earlier in range(1, number + 1))
        if absent < LATE_PROMPT_GATES:
            return None
    return value


def _retain_once(directory, name, value):
    try:
        login._retain_local(directory, name, value)
    except FileExistsError:
        pass


# Under this many argv bytes a carrier goes inline in one SSH child (ssh_transport.build_ssh_argv's bound is 60 000,
# route options included). Above it the transport stages the program first: a second connection and its custody checks,
# 25 to 36 s of runs d476687a and a47da155 while the prompt's 90 s ran. Deflated, every packet is about a third of this.
INLINE_CARRIER_BYTES = 48000


def _command(source):
    packed = base64.b64encode(zlib.compress(source, 9)).decode()
    return ["python3", "-I", "-B", "-c", "import base64,zlib;exec(zlib.decompress(base64.b64decode(" + repr(packed) + ",validate=True)))"]


@contextmanager
def _admitted(root, config, host, operation, deadline):
    if transport._dispatch_binding(config, host) is not None:
        yield  # The public dispatch boundary already admitted this host.
        return
    with transport.admitted_transport(root, host, operation, deadline=deadline):
        yield


class _Unsubmitted(Exception):
    """Typed proof that this packet never reached the target."""


def _send(root, host, operation, source, frame, deadline):
    """One SSH child. Only stdin carries a secret; a typed unsubmitted refusal alone permits another submit."""
    from . import readiness
    consumed = False
    try:
        config = transport.load_config(root)
        with _admitted(root, config, host, operation, deadline):
            argv = transport.build_ssh_argv(config, host, command=_command(source))
            connection = transport.connection_host(config, host)
            remaining = deadline - time.monotonic()
            if not math.isfinite(remaining) or remaining <= 0:
                raise _Unsubmitted()

            def run(environment=None):
                options = {"stdin": subprocess.DEVNULL} if frame is None else {"input": frame}
                return transport.run_ssh(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=min(SUBMIT_SECONDS, remaining),
                                         env=environment, check=False, **options)
            consumed = True
            try:
                if connection.password is not None:
                    with tempfile.TemporaryDirectory(prefix="vpn-control-askpass-") as directory:
                        return run(transport._askpass_environment(connection.password, Path(directory))[1])
                return run()
            except (transport.PrelaunchReadinessRefusal, transport.StagedExecutionUnsubmitted):
                consumed = False
                raise
            except transport.SubmittedResultReadinessChanged as error:
                return error.take_submitted_result()
    except (_Unsubmitted, transport.SshConfigError, readiness.ReadinessBlocked) as error:
        if consumed:
            raise
        raise _Unsubmitted() from error


def _reply(result, private):
    """A finite parse of the reply. Bytes from a private path are scanned and never retained, hashed or measured."""
    if private and (private in result.stdout or private in result.stderr):
        return None
    # A refusal at the frame bound carries its frame (_uac_attempt_frame), so a reply is bounded as a review's is.
    if result.returncode or result.stderr or len(result.stdout) > REVIEW_REPLY_BYTES:
        return None
    try:
        value = json.loads(result.stdout, object_pairs_hook=transport._reject_duplicate_keys)
    except ValueError:
        return None
    return value if type(value) is dict else None


_ACK_FIELDS = frozenset({"state", "operationId", "attempt", "decision", "prompt", "promptClosed", "approvalSucceeded", "productOutcomeProved", "replayAllowed"})
# The refusals at the frame bound, whose terminal names what the last frame showed (_uac_frame_facts).
# A route that stopped (_uac_navigate) names its last frame alike, against the screen it waited for.
_FRAME_REASONS = frozenset({"instance_uac_frame_unrecognized", "instance_uac_field_not_empty", "instance_uac_frame_ambiguous", _ROUTE_REASON})


def _frame_facts(value):
    """A frame refusal's facts as they may cross, or None: a malformed fact is dropped and never hides the refusal."""
    facts = value.get("frame")
    if (value.get("reason") not in _FRAME_REASONS or type(facts) is not dict or set(facts) != {"cropsMatched", "fieldDarkPixels", "offsetY"}
            or type(facts["cropsMatched"]) is not list or not 1 <= len(facts["cropsMatched"]) <= 8
            or any(type(item) is not bool for item in facts["cropsMatched"])
            or type(facts["fieldDarkPixels"]) is not int or not 0 <= facts["fieldDarkPixels"] <= 4096 * 2160
            or type(facts["offsetY"]) is not int or not -2160 <= facts["offsetY"] <= 2160):
        return None
    return {"cropsMatched": list(facts["cropsMatched"]), "fieldDarkPixels": facts["fieldDarkPixels"], "offsetY": facts["offsetY"]}


def _refusal_frame(value):
    """The exact frame a frame refusal's reply carries, inflated within its bound, or None."""
    if type(value) is not dict or value.get("state") != "input-refused" or _frame_facts(value) is None:
        return None
    digest, size, payload = value.get("frameSha256"), value.get("frameBytes"), value.get("frameData")
    if (type(digest) is not str or re.fullmatch("[0-9a-f]{64}", digest) is None or type(size) is not int
            or not 0 < size <= REVIEW_FRAME_BYTES or type(payload) is not str):
        return None
    try:
        inflater = zlib.decompressobj()
        raw = inflater.decompress(base64.b64decode(payload, validate=True), REVIEW_FRAME_BYTES + 1)
        if not inflater.eof or inflater.unconsumed_tail or inflater.unused_data or len(raw) != size:
            return None
        ppm(raw)
    except (ValueError, TypeError, zlib.error):
        return None
    return raw if hashlib.sha256(raw).hexdigest() == digest else None


def _keep_refusal_frame(directory, attempt, projected, value):
    """A refused attempt's carried frame, kept beside its result before the result: the next refusal can be opened.
    A frame that cannot be kept as named leaves the refusal without it."""
    raw = _refusal_frame(value)
    if raw is None or projected.get("state") != "refused" or projected.get("attempt") != attempt or type(attempt) is not int:
        return projected
    names = ("attempt-%04d.frame.ppm" % attempt, "attempt-%04d.frame.png" % attempt)
    for name, body in zip(names, (raw, _png(raw))):
        try:
            login._retain_local(directory, name, body)
        except FileExistsError:
            if _read_private(directory / name, 2 * REVIEW_FRAME_BYTES) != body:
                return projected
        except (OSError, ValueError):
            return projected
    return {**projected, "frameSha256": value["frameSha256"], "framePath": str(directory / names[0]), "pngPath": str(directory / names[1])}


def _project(value, decision, inputs, *, submitted):
    """Only closed fields cross: the reply is ack-only and never claims approval or a product outcome."""
    public = {"decisionId": decision, "correlationId": inputs["correlationId"], "prompt": inputs["prompt"], "decision": inputs["decision"], "replayAllowed": False}
    unknown = {"state": "unknown", "reason": "uac_reply_rejected", **public}
    if value is None or value.get("operationId") != decision or value.get("replayAllowed") is not False:
        return unknown
    state = value.get("state")
    if state in {"input-ack-only", "input-outcome-unknown"}:
        if (set(value) != _ACK_FIELDS or type(value["promptClosed"]) is not bool or type(value["attempt"]) is not int or value["approvalSucceeded"] is not False
                or value["productOutcomeProved"] is not False or value["decision"] != inputs["decision"] or value["prompt"] != inputs["prompt"]):
            return unknown
        return {"state": state, "promptClosed": value["promptClosed"], "approvalSucceeded": False, "productOutcomeProved": False,
                "attempt": value["attempt"], **public}
    reason = value.get("reason")
    if state == "input-refused":
        if (value.get("inputAttempted") is not False or type(reason) is not str or _PUBLIC_REASON.fullmatch(reason) is None
                or type(value.get("attempt")) is not int):
            return unknown
        facts = _frame_facts(value)
        # A route that stopped after the burn sent navigation keys and no secret: which step, and how many keys.
        step, sent = value.get("routeStep"), value.get("keysSent")
        routed = (type(step) is int and type(sent) is int and 1 <= step <= ROUTE_STEPS + 1 and 0 <= sent <= ROUTE_STEPS
                  and reason in (_ROUTE_REASON, "instance_uac_prompt_age", "instance_uac_consent_changed", "instance_uac_route_census_failed"))
        return {"state": "refused", "reason": reason, "attempt": value["attempt"], **public, **({"frame": facts} if facts else {}),
                **({"routeStep": step, "keysSent": sent} if routed else {})}
    if state == "blocked" and type(reason) is str and _PUBLIC_REASON.fullmatch(reason) is not None:
        # A decide packet prints this only before its fork, so no owner exists. Status proves nothing by it.
        return ({"state": "refused", "reason": reason, **public} if submitted else {"state": "unknown", "reason": reason, **public})
    if state == "input-owner-running":
        return {"state": "running", "reason": "uac_original_owner_running", **public}
    if state == "input-owner-unknown":
        return {"state": "unknown", "reason": "uac_original_input_unknown", **public}
    if state == "no-input-recorded":
        return {"state": "unknown", "reason": "uac_original_submission_unknown", **public}
    return unknown


def _refused(reason, decision, inputs):
    return {"state": "refused", "reason": reason, "decisionId": decision, "correlationId": inputs["correlationId"], "prompt": inputs["prompt"],
            "decision": inputs["decision"], "replayAllowed": False}


def _retain_result(directory, attempt, result):
    """Known results only: a retained refusal is what permits another submit."""
    if type(attempt) is int and result["state"] in {"refused", "input-ack-only", "input-outcome-unknown"}:
        _retain_once(directory, "attempt-%04d.result.json" % attempt, result)


def _status(root, binding, decision, inputs, directory, attempt, deadline):
    source = program(binding, "uac-status", decision)
    try:
        result = _send(root, inputs["host"], decision, source, None, deadline)
    except Exception:  # A status read proves nothing by failing, and it is only ever read again.
        return {**_refused("uac_status_unavailable", decision, inputs), "state": "unknown"}
    reply = _reply(result, None)
    value = _keep_refusal_frame(directory, attempt, _project(reply, decision, inputs, submitted=False), reply)
    # Status may name another attempt only if this client lost that reply; the journal says which one is open.
    _retain_result(directory, attempt if value.get("attempt") == attempt else None, value)
    return value


_ACTIVE_TUN_PHASE_ROWS = {
    'seed': {'prompt':'vpn-broker','decision':'approve','event':'scoped-tun-awaiting-current-input',
             'field':'variant','value':'custom-grant','variant':None,
             'sidEvent':'scoped-tun-awaiting-current-input','sidField':'expectedApprovingAdminSid'},
    'find-best': {'prompt':'vpn-broker','decision':'approve','event':'active-tun-find-best-awaiting-input',
                  'field':'variant','value':'find-best-active-tun','variant':None,
                  'sidEvent':'active-tun-find-best-awaiting-input','sidField':'expectedApprovingAdminSid'},
}


def _active_tun_seed_settled(root, parent):
    """A later prompt has a separate identity but cannot outrun an unresolved seed input.

    This proves only completed input custody; the later packet still independently
    joins its own current native event and consent process before typing any key.
    """
    correlation = active_tun.phase_correlation(parent, "seed")
    decision = decision_id(correlation)
    directory = root / _DECISIONS / decision
    if not os.path.lexists(directory):
        return False
    for path, mask in ((root / ".runtime", 0o022), (root / _DECISIONS, 0o077), (directory, 0o077)):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & mask:
            raise ValueError("windows_uac_journal_owner")
    numbers = sorted(int(found[1]) for found in (_ATTEMPT_INTENT.fullmatch(name) for name in os.listdir(directory)) if found)
    if not numbers or numbers != list(range(1, numbers[-1] + 1)):
        return False
    for number in numbers:
        path = directory / ("attempt-%04d.result.json" % number)
        if not os.path.lexists(path):
            return False
        value = json.loads(_read_private(path))
        if number != numbers[-1]:
            if value.get("state") != "refused":
                return False
            continue
        return value == {"state": "input-ack-only", "promptClosed": True,
                         "approvalSucceeded": False, "productOutcomeProved": False,
                         "attempt": number, "decisionId": decision,
                         "correlationId": correlation, "prompt": "vpn-broker",
                         "decision": "approve", "replayAllowed": False}
    return False


def _gates(root, inputs, *, direct, review):
    """execute's and review's gates before their first contact, in their order, on local files alone; nothing is written.

    (reply, None) ends the call with no contact. (None, admitted) goes on: admitted.original names an earlier attempt
    whose reply was lost, which only a status packet may read, and otherwise admitted.attempt is the next submit.
    """
    validate_inputs(inputs, direct=direct)
    root = Path(root).resolve(strict=True)
    current = Path(__file__)
    if _EXECUTING_CODE != compile(current.read_bytes(), str(current), "exec", dont_inherit=True):
        raise ValueError("windows_uac_source_changed")
    correlation = inputs["correlationId"]
    decision = decision_id(correlation)
    operation = review_id(correlation) if review else decision

    def refused(reason):
        return _review_refused(reason, operation, decision, inputs) if review else _refused(reason, decision, inputs)
    phase = None
    phase_binding = None
    input_correlation = correlation
    try:
        record = _scenario_record(root, correlation)
        if record is None:
            alias = active_tun.read_phase_binding(root, correlation)
            if alias is not None:
                parent = active_tun.canonical(alias.get('parentCorrelationId'))
                record = _scenario_record(root, parent)
                if record is None:
                    return refused("uac_scenario_unknown"), None
                parent_plan = execution.ScenarioPlan.from_mapping(record['plan'])
                phase_binding = active_tun.validate_phase_binding(alias, parent_plan.as_dict(), correlation)
                phase, correlation = alias['phase'], parent
    except (OSError, ValueError):
        return refused("uac_scenario_journal_invalid"), None
    if record is None:
        return refused("uac_scenario_unknown"), None
    plan = execution.ScenarioPlan.from_mapping(record["plan"])
    table = {**ROWS, **(DIRECT_ROWS if direct else {})}
    row = (_ACTIVE_TUN_PHASE_ROWS[phase] if phase is not None and plan.scenario_id == active_tun.SCENARIO_ID
           else table.get(plan.scenario_id))
    if (plan.host, plan.environment) != (inputs["host"], inputs["environment"]) or plan.correlation_id != correlation:
        return refused("uac_scenario_mismatch"), None
    if row is None:
        return refused("uac_scenario_not_in_table"), None
    if row["prompt"] != inputs["prompt"] or row["decision"] != inputs["decision"]:
        return refused("uac_row_mismatch"), None
    if phase == "find-best":
        try:
            settled = _active_tun_seed_settled(root, correlation)
        except (OSError, ValueError):
            return refused("uac_phase_predecessor_invalid"), None
        if not settled:
            return refused("uac_phase_predecessor_unresolved"), None
    try:
        binding = _binding(root, plan)
    except ValueError:
        return refused("uac_environment_unavailable"), None
    # The account the answer types, and whose SID the census expects in the pending event: a clone without the second
    # administrator a row of APPROVERS needs can never answer it. On a clone with one, an approve profile names its account.
    approver = approver_of(plan.scenario_id) if row["decision"] == "approve" else "administrator"
    if _APPROVER_ACCOUNT[approver] not in binding["setup"]:
        return refused("uac_second_administrator_absent"), None
    account_required = row["decision"] == "approve" and _APPROVER_ACCOUNT["second-administrator"] in binding["setup"]
    directory = root / (_REVIEWS if review else _DECISIONS) / operation
    admitted = SimpleNamespace(root=root, correlation=correlation, input_correlation=input_correlation,
                               phase_binding=phase_binding, decision=decision, operation=operation, plan=plan, row=row,
                               binding=binding, directory=directory, attempt=None, original=None, profile=None, profile_sha=None,
                               approver=approver, route=[], route_shas=[])
    if review:
        known = _review_known(directory)
        if known is not None:
            return known, None
    attempt, original = _next_attempt(directory)
    if attempt is None:
        admitted.original = original
        return None, admitted
    final = _final_refusal(directory, attempt - 1, _REVIEW_RETRY_REASONS if review else _RETRY_REASONS)
    if final is not None:
        return final, None
    if attempt > ATTEMPT_LIMIT:
        return refused("uac_attempts_exhausted"), None
    if record["state"] != execution.ExecutionState.SUBMITTED.value:
        return refused("uac_scenario_not_running"), None
    if not review:
        try:
            admitted.profile, admitted.profile_sha = _load_profile(root, inputs["environment"], inputs["prompt"], approver, account_required)
            # A routed profile's steps, by the digests it pins.
            admitted.route, admitted.route_shas = _load_route(root, inputs["environment"], inputs["prompt"], approver,
                                                              admitted.profile.get("route", []))
        except (OSError, ValueError):
            return refused("uac_profile_unreviewed"), None
    elif row["decision"] == "approve":
        # The second administrator's steps reviewed so far: the review sends their keys and keeps the frame after them.
        try:
            admitted.route, admitted.route_shas = _load_route(root, inputs["environment"], inputs["prompt"], approver)
        except (OSError, ValueError):
            return refused("uac_route_unreviewed"), None
    admitted.attempt = attempt
    return None, admitted


def before_contact(root, inputs, *, review=False):
    """The reply execute or review gives from local files alone, or None when it must reach the host.

    The public route asks this before the host's transport admission, so a local refusal never waits on SSH.
    The admitted call runs every gate again.
    """
    reply, _ = _gates(root, inputs, direct=False, review=review)
    return reply


def execute(root, inputs, *, deadline=None, direct=False):
    """Gates, then one journaled packet. A repeat is a status packet, forever, unless a known refusal was retained:
    one that proved nothing yet permits another submit, and any other is returned again with no packet."""
    clock = _Clock()
    if deadline is None:
        deadline = time.monotonic() + SUBMIT_SECONDS + 10
    reply, admitted = _gates(root, inputs, direct=direct, review=False)
    if reply is not None:
        return reply
    clock.mark("gates")
    root, correlation, decision, plan, row, binding = (admitted.root, admitted.correlation, admitted.decision, admitted.plan, admitted.row,
                                                         admitted.binding)
    if admitted.original is not None:
        return _status(root, binding, decision, inputs, admitted.directory, admitted.original, deadline)
    attempt, profile, profile_sha = admitted.attempt, admitted.profile, admitted.profile_sha
    try:
        context, clock.context = _job_context(root, plan)
    except (OSError, ValueError):
        return _refused("uac_context_unavailable", decision, inputs)
    if re.fullmatch(_ROOT_FORM + re.escape(correlation), context["operationRoot"]) is None:
        return _refused("uac_context_unavailable", decision, inputs)
    clock.mark("context")
    source = program(binding, "uac-decide", decision, attempt=attempt, answer=inputs["decision"], prompt=inputs["prompt"], row=row, context=context,
                     profile=profile, profile_sha=profile_sha, scenario_operation=correlation, approver=admitted.approver, route=admitted.route,
                     route_shas=admitted.route_shas, input_correlation=admitted.input_correlation,
                     phase_binding=admitted.phase_binding, parent_plan=plan.as_dict() if admitted.phase_binding is not None else None)
    directory = _journal_directory(root, decision)
    intended = {"decisionId": decision, "correlationId": inputs["correlationId"], "host": inputs["host"], "environment": inputs["environment"],
                "scenarioId": plan.scenario_id, "prompt": inputs["prompt"], "decision": inputs["decision"], "replayAllowed": False}
    try:
        login._retain_local(directory, "intent.json", intended)
    except FileExistsError:
        if json.loads(_read_private(directory / "intent.json")) != intended:
            raise ValueError("windows_uac_original_changed") from None
    label = "attempt-%04d" % attempt
    try:
        # Public packet custody and the attempt's journal, both before the credential opens.
        login._retain_local(directory, label + ".intent.json", {"decisionId": decision, "attempt": attempt, "sourceSha256": hashlib.sha256(source).hexdigest(), "replayAllowed": False})
    except FileExistsError:
        return _status(root, binding, decision, inputs, directory, attempt, deadline)
    login._retain_local(directory, label + ".py", source)
    private = frame = secret = None
    try:
        if inputs["decision"] == "approve":
            path = root / ".runtime/windows-vm-credentials" / inputs["environment"] / _APPROVER_SECRET[admitted.approver]
            try:
                secret = SecretFile(str(path))
                private = secret.text.encode("ascii")
                private_keys(private)
                secret.guard()
            except (OSError, ValueError):
                refused = _refused("uac_credential_unavailable", decision, inputs)
                _retain_result(directory, attempt, refused)
                return refused
        frame = (b"\x00\x00\x00\x00" if private is None else len(private).to_bytes(4, "big") + private)
        clock.mark("sent")
        try:
            result = _send(root, inputs["host"], decision, source, frame, deadline)
        except _Unsubmitted:
            refused = _refused("uac_transport_unsubmitted", decision, inputs)
            _retain_result(directory, attempt, refused)
            return refused
        except Exception:  # A lost reply: the child may still be running, so this decision only reads from now on.
            return {**_refused("uac_submission_unresolved", decision, inputs), "state": "unknown"}
        finally:
            clock.keep(directory, attempt)
        value = _reply(result, private)
        if secret is not None:
            secret.guard()
        projected = _keep_refusal_frame(directory, attempt, _project(value, decision, inputs, submitted=True), value)
        _retain_result(directory, attempt, projected)
        return projected
    finally:
        private = None
        frame = None
        if secret is not None:
            secret.close()


def _review_refused(reason, review, decision, inputs):
    return {"state": "refused", "reason": reason, "reviewId": review, "decisionId": decision, "correlationId": inputs["correlationId"],
            "prompt": inputs["prompt"], "decision": inputs["decision"], "replayAllowed": False}


def _review_reply(result):
    """A finite parse of a review reply, which carries its frame. Stdin was empty, so no secret can echo."""
    if result.returncode or result.stderr or len(result.stdout) > REVIEW_REPLY_BYTES:
        return None
    try:
        value = json.loads(result.stdout, object_pairs_hook=transport._reject_duplicate_keys)
    except ValueError:
        return None
    return value if type(value) is dict else None


def _review_frame_bytes(payload, terminal):
    """The exact frame the terminal names, inflated within its bound, or None."""
    try:
        inflater = zlib.decompressobj()
        raw = inflater.decompress(base64.b64decode(payload, validate=True), REVIEW_FRAME_BYTES + 1)
        if not inflater.eof or inflater.unconsumed_tail or inflater.unused_data or len(raw) > REVIEW_FRAME_BYTES:
            return None
        width, height, _ = ppm(raw)
    except (ValueError, TypeError, zlib.error):
        return None
    if (len(raw) != terminal["frameBytes"] or hashlib.sha256(raw).hexdigest() != terminal["frameSha256"]
            or (width, height) != (terminal["width"], terminal["height"])):
        return None
    return raw


def _project_review(value, review, decision, inputs, *, submitted, route=()):
    """(public reply, frame bytes or None). Only closed fields cross, and a review never claims an answer.

    route is the step digests the packet was built with: a retained frame names exactly those, the steps its keys followed."""
    public = {"reviewId": review, "decisionId": decision, "correlationId": inputs["correlationId"], "prompt": inputs["prompt"],
              "decision": inputs["decision"], "replayAllowed": False}
    unknown = {"state": "unknown", "reason": "uac_reply_rejected", **public}
    if value is None or value.get("operationId") != review or value.get("replayAllowed") is not False:
        return unknown, None
    state = value.get("state")
    reason = value.get("reason")
    if state == "review-frame-retained":
        terminal = {key: item for key, item in value.items() if key != "frame"}
        consent = terminal.get("consent")
        if (set(terminal) != _REVIEW_TERMINAL or type(value.get("frame")) is not str or type(terminal["attempt"]) is not int
                or terminal["decision"] != inputs["decision"] or terminal["prompt"] != inputs["prompt"] or terminal["promptAnswered"] is not False
                or type(terminal["pointerMoved"]) is not bool or type(terminal["wakeMilliseconds"]) is not int
                or not 0 <= terminal["wakeMilliseconds"] <= 600000 or (terminal["wakeMilliseconds"] > 0) is not terminal["pointerMoved"]
                or type(terminal["frameSha256"]) is not str
                or re.fullmatch("[0-9a-f]{64}", terminal["frameSha256"]) is None or type(terminal["frameBytes"]) is not int
                or not 0 < terminal["frameBytes"] <= REVIEW_FRAME_BYTES or type(terminal["width"]) is not int or type(terminal["height"]) is not int
                or type(consent) is not dict or set(consent) != {"pid", "birth", "sessionId", "ageSeconds"}
                or type(consent["ageSeconds"]) is not int or not 0 <= consent["ageSeconds"] < PROMPT_AGE_SECONDS
                or terminal["route"] != list(route)):
            return unknown, None
        raw = _review_frame_bytes(value["frame"], terminal)
        if raw is None:
            return unknown, None
        return {"state": "review-frame-retained", "attempt": terminal["attempt"], "frameSha256": terminal["frameSha256"],
                "frameBytes": terminal["frameBytes"], "width": terminal["width"], "height": terminal["height"],
                "pointerMoved": terminal["pointerMoved"], "wakeMilliseconds": terminal["wakeMilliseconds"],
                "consentAgeSeconds": consent["ageSeconds"], "route": list(route), "promptAnswered": False, **public}, raw
    if state == "review-refused":
        fields = {"state", "operationId", "attempt", "reason", "pointerMoved", "replayAllowed"}
        diagnostic = value.get("reviewRouteDiagnostic")
        extra = {"reviewRouteDiagnostic", "frame"} if diagnostic is not None else set()
        if (set(value) != fields | extra or type(value["attempt"]) is not int
                or type(value["pointerMoved"]) is not bool or type(reason) is not str or _PUBLIC_REASON.fullmatch(reason) is None):
            return unknown, None
        refused = {"state": "refused", "reason": reason, "attempt": value["attempt"], "pointerMoved": value["pointerMoved"], **public}
        if diagnostic is None:
            return refused, None
        if (reason != "instance_uac_route_unrecognized" or not _uac_review_route_diagnostic(diagnostic, route)
                or type(value.get("frame")) is not str):
            return unknown, None
        raw = _review_frame_bytes(value["frame"], diagnostic)
        if raw is None:
            return unknown, None
        return {**refused, "reviewRouteDiagnostic": diagnostic, "promptAnswered": False, "diagnosticOnly": True}, raw
    if state == "blocked" and type(reason) is str and _PUBLIC_REASON.fullmatch(reason) is not None:
        # Printed only before an attempt begins: no review file exists. Status proves nothing by it.
        return ({"state": "refused", "reason": reason, **public} if submitted else {"state": "unknown", "reason": reason, **public}), None
    if state == "review-outcome-unknown":
        if set(value) != {"state", "operationId", "attempt", "promptAnswered", "replayAllowed"} or type(value["attempt"]) is not int:
            return unknown, None
        return {"state": "review-outcome-unknown", "attempt": value["attempt"], "promptAnswered": False, **public}, None
    if state == "no-review-recorded":
        return {"state": "unknown", "reason": "uac_original_submission_unknown", **public}, None
    return unknown, None


def _settle_review(directory, attempt, projected, raw):
    """Keep a known result; a retained frame is kept first, so a kept result always has its frame beside it."""
    if raw is not None:
        for name, body in (("frame.ppm", raw), ("frame.png", _png(raw))):
            try:
                login._retain_local(directory, name, body)
            except FileExistsError:
                if _read_private(directory / name, 2 * REVIEW_FRAME_BYTES) != body:
                    return {**projected, "state": "unknown", "reason": "uac_review_frame_changed"}
        projected = {**projected, "framePath": str(directory / "frame.ppm"), "pngPath": str(directory / "frame.png")}
    if type(attempt) is int and projected["state"] in {"refused", "review-frame-retained", "review-outcome-unknown"}:
        _retain_once(directory, "attempt-%04d.result.json" % attempt, projected)
    return projected


def _review_known(directory):
    """A retained frame or an unknown end of this review: returned again with no packet."""
    if not os.path.lexists(directory):
        return None
    numbers = sorted(int(found[1]) for found in (_ATTEMPT_INTENT.fullmatch(name) for name in os.listdir(directory)) if found)
    path = directory / ("attempt-%04d.result.json" % numbers[-1]) if numbers else None
    if path is None or not os.path.lexists(path):
        return None
    value = json.loads(_read_private(path))
    return value if value.get("state") in {"review-frame-retained", "review-outcome-unknown"} else None


def _review_status(root, binding, review, decision, inputs, directory, attempt, deadline):
    source = program(binding, "uac-review-status", review)
    try:
        result = _send(root, inputs["host"], review, source, None, deadline)
    except Exception:  # A status read proves nothing by failing, and it is only ever read again.
        return {**_review_refused("uac_status_unavailable", review, decision, inputs), "state": "unknown"}
    try:
        route = json.loads(_read_private(directory / "intent.json")).get("route", [])
    except (OSError, ValueError):
        route = None
    projected, raw = (_project_review(_review_reply(result), review, decision, inputs, submitted=False, route=route) if _digests(route)
                      else ({**_review_refused("uac_reply_rejected", review, decision, inputs), "state": "unknown"}, None))
    # Status may name another attempt only if this client lost that reply; the journal says which one is open.
    return _settle_review(directory, attempt if projected.get("attempt") == attempt else None, projected, raw)


def review(root, inputs, *, deadline=None, direct=False):
    """One review-only capture of the open prompt: execute's admission without a profile, then one packet that makes the
    decision's single journaled pointer move for a black display, keeps the post-wake frame and stops.

    It never answers: no burn, no key, no credential, no decision journal. A retained frame is returned again with
    no packet, a lost reply is only read by status, and as for execute only a "not yet" refusal permits another
    submit. For a review a display still black is one: the next attempt cannot move the pointer and only reads.
    """
    clock = _Clock()
    if deadline is None:
        deadline = time.monotonic() + SUBMIT_SECONDS + 10
    reply, admitted = _gates(root, inputs, direct=direct, review=True)
    if reply is not None:
        return reply
    clock.mark("gates")
    root, correlation, decision, review_operation = admitted.root, admitted.correlation, admitted.decision, admitted.operation
    if admitted.original is not None:
        return _review_status(root, admitted.binding, review_operation, decision, inputs, admitted.directory, admitted.original, deadline)
    try:
        context, clock.context = _job_context(root, admitted.plan)
    except (OSError, ValueError):
        return _review_refused("uac_context_unavailable", review_operation, decision, inputs)
    if re.fullmatch(_ROOT_FORM + re.escape(correlation), context["operationRoot"]) is None:
        return _review_refused("uac_context_unavailable", review_operation, decision, inputs)
    clock.mark("context")
    source = program(admitted.binding, "uac-review", review_operation, attempt=admitted.attempt, answer=inputs["decision"],
                     prompt=inputs["prompt"], row=admitted.row, context=context, scenario_operation=correlation, decision_operation=decision,
                     approver=admitted.approver, route=admitted.route, route_shas=admitted.route_shas,
                     input_correlation=admitted.input_correlation, phase_binding=admitted.phase_binding,
                     parent_plan=admitted.plan.as_dict() if admitted.phase_binding is not None else None)
    directory = _journal_directory(root, review_operation, _REVIEWS)
    intended = {"reviewId": review_operation, "decisionId": decision, "correlationId": inputs["correlationId"], "host": inputs["host"],
                "environment": inputs["environment"], "scenarioId": admitted.plan.scenario_id, "prompt": inputs["prompt"],
                "decision": inputs["decision"], "route": admitted.route_shas, "replayAllowed": False}
    try:
        login._retain_local(directory, "intent.json", intended)
    except FileExistsError:
        if json.loads(_read_private(directory / "intent.json")) != intended:
            raise ValueError("windows_uac_original_changed") from None
    label = "attempt-%04d" % admitted.attempt
    try:
        login._retain_local(directory, label + ".intent.json", {"reviewId": review_operation, "attempt": admitted.attempt,
                                                                "sourceSha256": hashlib.sha256(source).hexdigest(), "replayAllowed": False})
    except FileExistsError:
        return _review_status(root, admitted.binding, review_operation, decision, inputs, directory, admitted.attempt, deadline)
    login._retain_local(directory, label + ".py", source)
    clock.mark("sent")
    try:
        result = _send(root, inputs["host"], review_operation, source, None, deadline)
    except _Unsubmitted:
        return _settle_review(directory, admitted.attempt, _review_refused("uac_transport_unsubmitted", review_operation, decision, inputs), None)
    except Exception:  # A lost reply: the packet may still be running, so this review only reads from now on.
        return {**_review_refused("uac_review_unresolved", review_operation, decision, inputs), "state": "unknown"}
    finally:
        clock.keep(directory, admitted.attempt)
    projected, raw = _project_review(_review_reply(result), review_operation, decision, inputs, submitted=True, route=admitted.route_shas)
    return _settle_review(directory, admitted.attempt, projected, raw)
