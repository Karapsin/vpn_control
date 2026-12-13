"""Finite durable SYSTEM/session-zero counter jobs for owned Windows fixtures.

There is no arbitrary source, credential, desktop or lifecycle API. A separate
create-only admission index survives loss of an operation directory. Consumed
UUIDs are observed, never launched again after an acknowledgement is lost.
"""
from dataclasses import dataclass, asdict
import base64
import hashlib
import inspect
import json
import math
import re
from uuid import UUID

_EXECUTING_CODE = inspect.currentframe().f_code
_BOOT = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z\Z")
_ROOT = re.compile(r"[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{16}\Z")
_BLOCKERS = frozenset("windows_job_" + item for item in (
    "guest_identity_changed", "root_generation_changed", "root_owner", "root_acl", "reparse_point",
    "file_identity", "file_handle", "root_handle", "root_identity", "system_required", "record_bound",
    "original_identity_changed", "job_generation_changed", "source_integrity", "owner_account_changed",
    "terminal_exit_changed", "stream_bound", "stream_incomplete", "stream_integrity", "admission_index_missing",
    "action_invalid", "enrollment_already_consumed", "enrollment_identity_changed", "directory_security"))


def _need(yes, reason):
    if not yes:
        raise ValueError(reason)


def _uuid(value):
    try:
        _need(type(value) is str and str(UUID(value)) == value, "windows_job_identity_invalid")
    except (ValueError, TypeError, AttributeError):
        raise ValueError("windows_job_identity_invalid") from None
    return value


def _identity(machine, boot):
    _uuid(machine)
    _need(type(boot) is str and _BOOT.fullmatch(boot), "windows_job_boot_invalid")


_START_MINIMUM_SECONDS = 130


@dataclass(frozen=True)
class WindowsJobBinding:
    machine: str
    boot: str
    root_generation: str
    admission_generation: str

    def __post_init__(self):
        _identity(self.machine, self.boot)
        for value in (self.root_generation, self.admission_generation):
            _need(type(value) is str and _ROOT.fullmatch(value), "windows_job_root_invalid")


def _literal(value):
    raw = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    return "([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + base64.b64encode(raw).decode() + "')))"


def _prefix():
    source = ("using System;using System.IO;using System.Diagnostics;using System.Collections.Generic;"
              "using System.Text;using System.Threading;using System.Management;using System.Runtime.InteropServices;"
              "using System.Security.AccessControl;using System.Security.Principal;using System.Security.Cryptography;"
              "using System.Web.Script.Serialization;\n" + _NATIVE)
    return ("$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'\n"
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)\n"
            "Add-Type -TypeDefinition @'\n" + source + "\n'@ -ReferencedAssemblies @('System','System.Core','System.Management','System.Web.Extensions')\n")


def enrollment_source(machine, boot, operation, nonce, *, observe=False):
    _identity(machine, boot)
    config = {"machine": machine, "boot": boot, "enrollmentOperation": _uuid(operation), "enrollmentNonce": _uuid(nonce)}
    method = "NamespaceStatus" if observe else "Enroll"
    return (_prefix() + "[Console]::WriteLine([NativeJob]::" + method + "(" + _literal(config) + "))\n").encode()


def validate_enrollment(value, machine, boot, operation, nonce):
    _identity(machine, boot)
    if type(value) is dict and value.get("state") == "blocked":
        reason = value.get("reason")
        raise ValueError(reason if type(reason) is str and reason in _BLOCKERS else "windows_job_namespace_unknown")
    _need(type(value) is dict and set(value) == {"schemaVersion", "machine", "boot", "rootGeneration", "admissionGeneration", "enrollmentOperation", "enrollmentNonce"}
          and type(value["schemaVersion"]) is int and value["schemaVersion"] == 1
          and value["machine"] == machine and value["boot"] == boot and value["enrollmentOperation"] == _uuid(operation)
          and value["enrollmentNonce"] == _uuid(nonce), "windows_job_enrollment_invalid")
    return WindowsJobBinding(machine, boot, value["rootGeneration"], value["admissionGeneration"])


def _config(binding, operation, count=80, interval_seconds=.25):
    _need(type(binding) is WindowsJobBinding, "windows_job_binding_invalid")
    _need(type(count) is int and 1 <= count <= 1000 and type(interval_seconds) in (int, float)
          and math.isfinite(interval_seconds) and .01 <= interval_seconds <= 1, "windows_job_spec_invalid")
    return {"schemaVersion": 1, "machine": binding.machine, "boot": binding.boot,
            "rootGeneration": binding.root_generation, "admissionGeneration": binding.admission_generation,
            "operationId": _uuid(operation), "count": count, "intervalMilliseconds": round(interval_seconds * 1000)}


def program(action, binding, operation, *, count=80, interval_seconds=.25):
    _need(action in {"start", "status"}, "windows_job_action_invalid")
    config = _config(binding, operation, count, interval_seconds)
    prefix = _prefix()
    owner = (prefix + "[NativeJob]::Own(" + _literal(config) + ")\n").encode()
    return (prefix + "[Console]::WriteLine([NativeJob]::Control('" + action + "'," + _literal(config) +
            (",'" + base64.b64encode(owner).decode() + "','" + hashlib.sha256(owner).hexdigest() + "'" if action == "start" else ",$null,$null") + "))\n").encode()


def inventory_source(machine, boot, root_generation=None, admission_generation=None):
    _identity(machine, boot)
    _need((root_generation is None) == (admission_generation is None), "windows_job_root_invalid")
    if root_generation is not None:
        WindowsJobBinding(machine, boot, root_generation, admission_generation)
    return (_prefix() + "[Console]::WriteLine([NativeJob]::Inventory(" + _literal({"machine": machine, "boot": boot,
            "rootGeneration": root_generation, "admissionGeneration": admission_generation}) + "))\n").encode()


_NATIVE = r'''
public static class NativeJob {
 static JavaScriptSerializer Json=new JavaScriptSerializer(){MaxJsonLength=262144};
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CreateDirectoryW(string path,IntPtr security);
 [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string source,UInt32 revision,out IntPtr descriptor,out UInt32 length);
 [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr value);
 [StructLayout(LayoutKind.Sequential)]struct DirectorySecurityAttributes {public int Length;public IntPtr Descriptor;[MarshalAs(UnmanagedType.Bool)]public bool Inherit;}
 static bool CreatePrivateDirectory(string path){
  IntPtr descriptor=IntPtr.Zero,attributes=IntPtr.Zero;UInt32 length;
  Need(ConvertStringSecurityDescriptorToSecurityDescriptorW("O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",1,out descriptor,out length)&&descriptor!=IntPtr.Zero,"DIRECTORY_SECURITY");
  try{
   var security=new DirectorySecurityAttributes{Length=Marshal.SizeOf(typeof(DirectorySecurityAttributes)),Descriptor=descriptor,Inherit=false};
   attributes=Marshal.AllocHGlobal(security.Length);Marshal.StructureToPtr(security,attributes,false);
   return CreateDirectoryW(path,attributes);
  }finally{if(attributes!=IntPtr.Zero)Marshal.FreeHGlobal(attributes);LocalFree(descriptor);}
 }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr CreateFileW(string path,UInt32 access,UInt32 share,IntPtr security,UInt32 disposition,UInt32 flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(IntPtr handle,out FileInfoNative info);
 [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr handle);
 [StructLayout(LayoutKind.Sequential)]struct FileInfoNative {public UInt32 Attributes;public System.Runtime.InteropServices.ComTypes.FILETIME Created,Accessed,Written;public UInt32 Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;}
 static void Need(bool yes,string reason){if(!yes)throw new Exception(reason);}
 static Dictionary<string,object> Read(string path){Need(new FileInfo(path).Length<=262144,"RECORD_BOUND");NoLink(path);FileTag(path);for(int attempt=0;;attempt++){try{return Json.Deserialize<Dictionary<string,object>>(File.ReadAllText(path,Encoding.UTF8));}catch(IOException){if(attempt>=40||!File.Exists(path))throw;Thread.Sleep(25);}}}
 static string S(Dictionary<string,object> v,string key){return Convert.ToString(v[key],System.Globalization.CultureInfo.InvariantCulture);}
 static string Hash(byte[] value){using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(value)).Replace("-","").ToLowerInvariant();}
 static void Write(string path,Dictionary<string,object> value){byte[] raw=Encoding.UTF8.GetBytes(Json.Serialize(value));string temp=path+".pending-"+Guid.NewGuid().ToString("N");using(var f=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){f.Write(raw,0,raw.Length);f.Flush(true);}File.Move(temp,path);}
 static void NoLink(string path){Need((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0,"REPARSE_POINT");}
 static void Private(string path,bool create=false){
  if(!Directory.Exists(path)){
   Need(create,"ROOT_GENERATION_CHANGED");
   var acl=new DirectorySecurity();var system=new SecurityIdentifier("S-1-5-18");acl.SetOwner(system);acl.SetAccessRuleProtection(true,false);
   foreach(string sid in new[]{"S-1-5-18","S-1-5-32-544"})acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),FileSystemRights.FullControl,InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
   Directory.CreateDirectory(path,acl);
  }
  NoLink(path);var actual=Directory.GetAccessControl(path);Need(actual.GetOwner(typeof(SecurityIdentifier)).Value=="S-1-5-18","ROOT_OWNER");
  foreach(FileSystemAccessRule row in actual.GetAccessRules(true,true,typeof(SecurityIdentifier)))Need(row.AccessControlType==AccessControlType.Allow&&(row.IdentityReference.Value=="S-1-5-18"||row.IdentityReference.Value=="S-1-5-32-544"),"ROOT_ACL");
 }
 static string Root(Dictionary<string,object> c){return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"VPNControlRecoveryJobs-v1",S(c,"machine"));}
 static string Tag(string path){
  NoLink(path);IntPtr h=CreateFileW(path,0,7,IntPtr.Zero,3,0x02000000,IntPtr.Zero);Need(h!=new IntPtr(-1),"ROOT_HANDLE");
  try{FileInfoNative i;Need(GetFileInformationByHandle(h,out i),"ROOT_IDENTITY");UInt64 birth=((UInt64)(UInt32)i.Created.dwHighDateTime<<32)|(UInt32)i.Created.dwLowDateTime;
   return i.Volume.ToString("x8")+":"+i.IndexHigh.ToString("x8")+i.IndexLow.ToString("x8")+":"+birth.ToString("x16");}finally{CloseHandle(h);}
 }
 static bool Machine(Dictionary<string,object> c,bool terminalHistory=false){
  Need(WindowsIdentity.GetCurrent().User.Value=="S-1-5-18","SYSTEM_REQUIRED");
  string machine=null,boot=null;
  using(var q=new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct"))foreach(ManagementObject row in q.Get())machine=new Guid(Convert.ToString(row["UUID"])).ToString("D");
  using(var q=new ManagementObjectSearcher("SELECT LastBootUpTime FROM Win32_OperatingSystem"))foreach(ManagementObject row in q.Get())boot=ManagementDateTimeConverter.ToDateTime(Convert.ToString(row["LastBootUpTime"])).ToUniversalTime().ToString("o");
  bool sameBoot=boot==S(c,"boot");Need(machine==S(c,"machine")&&(terminalHistory||sameBoot),"GUEST_IDENTITY_CHANGED");return sameBoot;
 }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CreateProcessW(string app,StringBuilder command,IntPtr processSecurity,IntPtr threadSecurity,bool inherit,UInt32 flags,IntPtr environment,string directory,ref Startup startup,out ProcessInfo result);
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct Startup {public int Size;public string Reserved,Desktop,Title;public UInt32 X,Y,Width,Height,CharsX,CharsY,Fill,Flags;public UInt16 Show,ReservedBytes;public IntPtr ReservedPtr,Input,Output,Error;}
 [StructLayout(LayoutKind.Sequential)]struct ProcessInfo {public IntPtr Process,Thread;public UInt32 Pid,Tid;}
 static void FileTag(string path){NoLink(path);IntPtr h=CreateFileW(path,0,7,IntPtr.Zero,3,0,IntPtr.Zero);Need(h!=new IntPtr(-1),"FILE_HANDLE");try{FileInfoNative i;Need(GetFileInformationByHandle(h,out i)&&i.Links==1&&(i.Attributes&0x10)==0,"FILE_IDENTITY");}finally{CloseHandle(h);}}
 static bool Exists(string path){try{File.GetAttributes(path);return true;}catch(FileNotFoundException){return false;}catch(DirectoryNotFoundException){return false;}}
 static string Index(string root){return Path.Combine(root,"admissions");}
 static string RootGuard(Dictionary<string,object> c){
  NoLink(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));string root=Root(c);Private(Path.GetDirectoryName(root));Private(root);Private(Index(root));Private(Path.Combine(root,"operations"));
  Need(Tag(root)==S(c,"rootGeneration")&&Tag(Index(root))==S(c,"admissionGeneration"),"ROOT_GENERATION_CHANGED");return root;
 }
 static string Birth(int pid){try{using(var p=Process.GetProcessById(pid)){return p.HasExited?null:p.StartTime.ToUniversalTime().ToFileTimeUtc().ToString();}}catch(ArgumentException){return null;}}
 static Dictionary<string,object> Base(Dictionary<string,object> c,string state,string reason){return new Dictionary<string,object>{{"schemaVersion",1},{"operationId",c["operationId"]},{"machine",c["machine"]},{"boot",c["boot"]},{"rootGeneration",c["rootGeneration"]},{"admissionGeneration",c["admissionGeneration"]},{"state",state},{"reason",reason},{"replayAllowed",false}};}
 static Dictionary<string,object> Correlation(Dictionary<string,object> intent){var result=new Dictionary<string,object>();foreach(string k in new[]{"schemaVersion","operationId","machine","boot","rootGeneration","admissionGeneration","nonce","programSha256","count","intervalMilliseconds"})result[k]=intent[k];return result;}
 static void Correlate(Dictionary<string,object> actual,Dictionary<string,object> expected){foreach(var pair in expected)Need(actual.ContainsKey(pair.Key)&&Json.Serialize(actual[pair.Key])==Json.Serialize(pair.Value),"ORIGINAL_IDENTITY_CHANGED");}
 static Dictionary<string,object> Intent(Dictionary<string,object> c,string root){string op=S(c,"operationId");var index=Read(Path.Combine(Index(root),op+".json"));foreach(string k in new[]{"operationId","machine","boot","rootGeneration","admissionGeneration","count","intervalMilliseconds"})Need(S(index,k)==S(c,k),"ORIGINAL_IDENTITY_CHANGED");return index;}
 static string Reason(Exception error){foreach(string known in new[]{"GUEST_IDENTITY_CHANGED","ROOT_GENERATION_CHANGED","ROOT_OWNER","ROOT_ACL","REPARSE_POINT","FILE_IDENTITY","FILE_HANDLE","ROOT_HANDLE","ROOT_IDENTITY","SYSTEM_REQUIRED","RECORD_BOUND","ORIGINAL_IDENTITY_CHANGED","JOB_GENERATION_CHANGED","SOURCE_INTEGRITY","OWNER_ACCOUNT_CHANGED","TERMINAL_EXIT_CHANGED","STREAM_BOUND","STREAM_INCOMPLETE","STREAM_INTEGRITY","ADMISSION_INDEX_MISSING","ACTION_INVALID","ENROLLMENT_ALREADY_CONSUMED","ENROLLMENT_IDENTITY_CHANGED","DIRECTORY_SECURITY"})if(error.Message==known)return "windows_job_"+known.ToLowerInvariant();return "original_evidence_unavailable";}
 static string NamespaceBlocked(Exception error){return Json.Serialize(new Dictionary<string,object>{{"schemaVersion",1},{"state","blocked"},{"reason",Reason(error)}});}
 public static string NamespaceStatus(string raw){try{return NamespaceStatusCore(raw);}catch(Exception error){return NamespaceBlocked(error);}}
 public static string Enroll(string raw){try{return EnrollCore(raw);}catch(Exception error){return NamespaceBlocked(error);}}
 static string NamespaceStatusCore(string raw){
  var c=Json.Deserialize<Dictionary<string,object>>(raw);Machine(c,true);NoLink(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));string root=Root(c);Private(Path.GetDirectoryName(root));Private(root);Private(Index(root));Private(Path.Combine(root,"operations"));
  var value=Read(Path.Combine(root,"namespace.json"));foreach(string k in new[]{"machine","boot","enrollmentOperation","enrollmentNonce"})Need(S(value,k)==S(c,k),"ENROLLMENT_IDENTITY_CHANGED");
  Need(Tag(root)==S(value,"rootGeneration")&&Tag(Index(root))==S(value,"admissionGeneration"),"ROOT_GENERATION_CHANGED");return Json.Serialize(value);
 }
 static string EnrollCore(string raw){
  var c=Json.Deserialize<Dictionary<string,object>>(raw);Machine(c);NoLink(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));string root=Root(c);Private(Path.GetDirectoryName(root),true);
  Need(!Exists(root),"ENROLLMENT_ALREADY_CONSUMED");Private(root,true);Private(Index(root),true);Private(Path.Combine(root,"operations"),true);
  var value=new Dictionary<string,object>{{"schemaVersion",1},{"machine",c["machine"]},{"boot",c["boot"]},{"enrollmentOperation",c["enrollmentOperation"]},{"enrollmentNonce",c["enrollmentNonce"]},{"rootGeneration",Tag(root)},{"admissionGeneration",Tag(Index(root))}};
  Write(Path.Combine(root,"namespace.json"),value);return Json.Serialize(value);
 }
 static byte[] Bytes(string path,int limit){FileTag(path);using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.None)){Need(f.Length<=limit,"STREAM_BOUND");byte[] raw=new byte[(int)f.Length];int n=0;while(n<raw.Length){int k=f.Read(raw,n,raw.Length-n);Need(k>0,"STREAM_INCOMPLETE");n+=k;}return raw;}}
 static Dictionary<string,object> Stream(byte[] raw){return new Dictionary<string,object>{{"bytes",raw.Length},{"sha256",Hash(raw)},{"base64",Convert.ToBase64String(raw)}};}
 static Dictionary<string,object> Progress(string path,int count){
  FileTag(path);byte[] raw;using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite)){Need(f.Length<=32768,"STREAM_BOUND");raw=new byte[(int)f.Length];int offset=0;while(offset<raw.Length){int n=f.Read(raw,offset,raw.Length-offset);Need(n>0,"STREAM_INCOMPLETE");offset+=n;}}
  int end=Array.LastIndexOf(raw,(byte)10)+1;if(end==0)return null;byte[] prefix=new byte[end];Array.Copy(raw,prefix,end);
  string[] rows=Encoding.ASCII.GetString(prefix).Split('\n');Need(rows.Length>=2&&rows[0]=="execution","STREAM_INTEGRITY");int completed=rows.Length-2;Need(completed<=count,"STREAM_BOUND");
  var expected=new StringBuilder("execution\n");for(int n=0;n<completed;n++)expected.Append(n.ToString(System.Globalization.CultureInfo.InvariantCulture)+"\n");Need(Hash(prefix)==Hash(Encoding.ASCII.GetBytes(expected.ToString())),"STREAM_INTEGRITY");
  return new Dictionary<string,object>{{"completed",completed},{"bytes",prefix.Length},{"sha256",Hash(prefix)},{"base64",Convert.ToBase64String(prefix)}};
 }
 static Dictionary<string,object> Observe(Dictionary<string,object> c){
  bool sameBoot=Machine(c,true);string root=RootGuard(c),op=S(c,"operationId"),job=Path.Combine(root,"operations",op),claim=Path.Combine(Index(root),op+".json");
  if(!Exists(claim)){
   Need(sameBoot,"GUEST_IDENTITY_CHANGED");Need(!Exists(job),"ADMISSION_INDEX_MISSING");return Base(c,"unsubmitted","original_admission_absent");
  }
  var intent=Intent(c,root);var result=Base(c,"unknown","original_owner_unresolved");result["admissionNonce"]=intent["nonce"];result["programSha256"]=intent["programSha256"];
  if(!Exists(job)){Need(sameBoot,"GUEST_IDENTITY_CHANGED");return result;}
  Need(Directory.Exists(job),"JOB_GENERATION_CHANGED");
  Private(job);var full=Read(Path.Combine(job,"intent.json"));Correlate(full,Correlation(intent));Need(Tag(job)==S(full,"jobGeneration"),"JOB_GENERATION_CHANGED");
  string script=Path.Combine(job,"owner.ps1");Need(Hash(Bytes(script,131072))==S(intent,"programSha256"),"SOURCE_INTEGRITY");
  string ownerPath=Path.Combine(job,"owner.json");if(!File.Exists(ownerPath)){Need(sameBoot,"GUEST_IDENTITY_CHANGED");result["reason"]="original_owner_ack_pending";return result;}
  var owner=Read(ownerPath);Correlate(owner,Correlation(intent));Need(S(owner,"accountSid")=="S-1-5-18"&&Convert.ToInt32(owner["sessionId"])==0,"OWNER_ACCOUNT_CHANGED");
  int pid=Convert.ToInt32(owner["pid"]);string birth=S(owner,"birth");bool alive=sameBoot&&Birth(pid)==birth;
  result["owner"]=new Dictionary<string,object>{{"pid",pid},{"birth",birth},{"sessionId",0},{"accountSid","S-1-5-18"}};
  string terminalPath=Path.Combine(job,"terminal.json");
  if(File.Exists(terminalPath)&&!alive){
   var terminal=Read(terminalPath);Correlate(terminal,owner);Need(Convert.ToInt32(terminal["exitCode"])==0,"TERMINAL_EXIT_CHANGED");
   var streams=new Dictionary<string,object>();foreach(string name in new[]{"stdout","stderr","counter"}){byte[] data=Bytes(Path.Combine(job,name+".bin"),32768);Need(Hash(data)==S(terminal,name+"Sha256")&&data.Length==Convert.ToInt32(terminal[name+"Bytes"]),"STREAM_INTEGRITY");streams[name]=Stream(data);}
   result["state"]="terminal";result["reason"]="original_terminal_retained";result["exitCode"]=0;result["streams"]=streams;if(!sameBoot)result["historicalTerminal"]=true;
  }else if(alive){result["state"]="running";result["reason"]="original_owner_running";if(File.Exists(Path.Combine(job,"counter.bin"))){var progress=Progress(Path.Combine(job,"counter.bin"),Convert.ToInt32(c["count"]));if(progress!=null)result["progress"]=progress;}}
  if(!sameBoot)Need(S(result,"state")=="terminal","GUEST_IDENTITY_CHANGED");return result;
 }
 public static string Control(string action,string raw,string ownerBase64,string programSha){
  var c=Json.Deserialize<Dictionary<string,object>>(raw);FileStream admission=null;
  try{
   if(action=="status")return Json.Serialize(Observe(c));Need(action=="start","ACTION_INVALID");Machine(c);string root=RootGuard(c);
   string lockPath=Path.Combine(root,"admission.lock");if(File.Exists(lockPath))FileTag(lockPath);admission=new FileStream(lockPath,FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
   string op=S(c,"operationId"),claim=Path.Combine(Index(root),op+".json"),job=Path.Combine(root,"operations",op);
   if(Exists(claim))return Json.Serialize(Observe(c));Need(!Exists(job),"ADMISSION_INDEX_MISSING");
   byte[] owner=Convert.FromBase64String(ownerBase64);Need(owner.Length<=131072&&Hash(owner)==programSha,"SOURCE_INTEGRITY");
   // Publish consumption BEFORE per-job state; a crash here remains UNKNOWN.
   var intent=new Dictionary<string,object>(c);intent["nonce"]=Guid.NewGuid().ToString("D");intent["programSha256"]=programSha;
   Write(claim,intent);
   Need(CreatePrivateDirectory(job),"ADMISSION_CREATE");Private(job);intent["jobGeneration"]=Tag(job);
   string script=Path.Combine(job,"owner.ps1");using(var f=new FileStream(script,FileMode.CreateNew,FileAccess.Write,FileShare.None)){f.Write(owner,0,owner.Length);f.Flush(true);}
   Write(Path.Combine(job,"intent.json"),intent);
   Machine(c);RootGuard(c);
   string ps=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),@"System32\WindowsPowerShell\v1.0\powershell.exe");
   var start=new Startup{Size=Marshal.SizeOf(typeof(Startup))};ProcessInfo process;
   Need(CreateProcessW(ps,new StringBuilder("\""+ps+"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+script+"\""),IntPtr.Zero,IntPtr.Zero,false,0x08000000,IntPtr.Zero,job,ref start,out process),"OWNER_LAUNCH_UNVERIFIED");
   try{var launch=Correlation(intent);launch["pid"]=(int)process.Pid;launch["birth"]=Birth((int)process.Pid);Write(Path.Combine(job,"launcher.json"),launch);}finally{CloseHandle(process.Thread);CloseHandle(process.Process);}
   return Json.Serialize(Observe(c));
  }catch(Exception error){string reason=Reason(error);return Json.Serialize(Base(c,"unknown",reason));}finally{if(admission!=null)admission.Dispose();}
 }
 public static void Own(string raw){
  var c=Json.Deserialize<Dictionary<string,object>>(raw);Machine(c);Need(Process.GetCurrentProcess().SessionId==0,"OWNER_SESSION_CHANGED");string root=RootGuard(c),job=Path.Combine(root,"operations",S(c,"operationId"));Private(job);
  var index=Intent(c,root);var intent=Read(Path.Combine(job,"intent.json"));Correlate(intent,Correlation(index));Need(Tag(job)==S(intent,"jobGeneration"),"JOB_GENERATION_CHANGED");
  Need(Hash(Bytes(Path.Combine(job,"owner.ps1"),131072))==S(intent,"programSha256"),"SOURCE_INTEGRITY");
  using(var fence=new FileStream(Path.Combine(job,"owner-fence"),FileMode.CreateNew,FileAccess.Write,FileShare.None)){fence.WriteByte(1);fence.Flush(true);}
  var identity=Correlation(intent);identity["pid"]=Process.GetCurrentProcess().Id;identity["birth"]=Birth(Process.GetCurrentProcess().Id);identity["accountSid"]=WindowsIdentity.GetCurrent().User.Value;identity["sessionId"]=0;Write(Path.Combine(job,"owner.json"),identity);
  string stdout=Path.Combine(job,"stdout.bin"),stderr=Path.Combine(job,"stderr.bin"),counter=Path.Combine(job,"counter.bin");
  using(var output=new FileStream(stdout,FileMode.CreateNew,FileAccess.Write,FileShare.Read))using(var error=new FileStream(stderr,FileMode.CreateNew,FileAccess.Write,FileShare.Read))using(var effect=new FileStream(counter,FileMode.CreateNew,FileAccess.Write,FileShare.Read)){
   byte[] once=Encoding.ASCII.GetBytes("execution\n");effect.Write(once,0,once.Length);effect.Flush(true);
   byte[] message=Encoding.ASCII.GetBytes("guest sentinel retained stderr\n");error.Write(message,0,message.Length);error.Flush(true);
   for(int n=0;n<Convert.ToInt32(c["count"]);n++){
    RootGuard(c);byte[] line=Encoding.ASCII.GetBytes(n.ToString(System.Globalization.CultureInfo.InvariantCulture)+"\n");Need(output.Length+line.Length<=32768&&effect.Length+line.Length<=32768,"STREAM_BOUND");output.Write(line,0,line.Length);effect.Write(line,0,line.Length);output.Flush(true);effect.Flush(true);Thread.Sleep(Convert.ToInt32(c["intervalMilliseconds"]));
   }
  }
  var terminal=new Dictionary<string,object>(identity);terminal["exitCode"]=0;foreach(string name in new[]{"stdout","stderr","counter"}){byte[] data=Bytes(Path.Combine(job,name+".bin"),32768);terminal[name+"Bytes"]=data.Length;terminal[name+"Sha256"]=Hash(data);}
  Machine(c);RootGuard(c);Write(Path.Combine(job,"terminal.json"),terminal);
 }
 public static string Inventory(string raw){
  var c=Json.Deserialize<Dictionary<string,object>>(raw);var blockers=new List<Dictionary<string,object>>();var result=new Dictionary<string,object>{{"schemaVersion",1},{"machine",c["machine"]},{"boot",c["boot"]},{"rootGeneration",c["rootGeneration"]},{"admissionGeneration",c["admissionGeneration"]},{"visibilityComplete",false},{"terminalCount",0},{"blockers",blockers}};
  FileStream admission=null;
  try{
   Machine(c);NoLink(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));string root=Root(c),parent=Path.GetDirectoryName(root);if(Directory.Exists(parent))Private(parent);
   if(!Exists(root)){Need(c["rootGeneration"]==null&&c["admissionGeneration"]==null,"ROOT_GENERATION_CHANGED");result["visibilityComplete"]=true;return Json.Serialize(result);}
   Need(c["rootGeneration"]!=null&&c["admissionGeneration"]!=null,"ROOT_UNENROLLED");RootGuard(c);
   string lockPath=Path.Combine(root,"admission.lock");if(File.Exists(lockPath)){FileTag(lockPath);admission=new FileStream(lockPath,FileMode.Open,FileAccess.ReadWrite,FileShare.None);}
   string[] claims=Directory.GetFileSystemEntries(Index(root));Need(claims.Length<=1024,"INVENTORY_BOUND");var seen=new HashSet<string>();int terminal=0;
   foreach(string path in claims){Guid op;string name=Path.GetFileNameWithoutExtension(path);Need(Path.GetExtension(path)==".json"&&Guid.TryParse(name,out op)&&op.ToString("D")==name,"INVENTORY_ENTRY_CHANGED");var intent=Read(path);Need(S(intent,"operationId")==name,"INVENTORY_IDENTITY_CHANGED");var observed=Observe(intent);seen.Add(name);if(S(observed,"state")=="terminal")terminal++;else blockers.Add(new Dictionary<string,object>{{"operationId",name},{"reason","job_original_work_not_terminal"}});}
   foreach(string path in Directory.GetFileSystemEntries(Path.Combine(root,"operations")))Need(Directory.Exists(path)&&seen.Contains(Path.GetFileName(path)),"ADMISSION_INDEX_MISSING");
   Machine(c);RootGuard(c);result["terminalCount"]=terminal;result["visibilityComplete"]=true;
  }catch(Exception){blockers.Add(new Dictionary<string,object>{{"operationId",null},{"reason","job_inventory_unavailable"}});}finally{if(admission!=null)admission.Dispose();}return Json.Serialize(result);
 }
}
'''


def validate_inventory(value, machine, boot, root_generation=None, admission_generation=None):
    inventory_source(machine, boot, root_generation, admission_generation)
    fields = {"schemaVersion", "machine", "boot", "rootGeneration", "admissionGeneration",
              "visibilityComplete", "terminalCount", "blockers"}
    _need(type(value) is dict and set(value) == fields and type(value["schemaVersion"]) is int
          and value["schemaVersion"] == 1 and value["machine"] == machine and value["boot"] == boot
          and value["rootGeneration"] == root_generation and value["admissionGeneration"] == admission_generation
          and type(value["visibilityComplete"]) is bool and type(value["terminalCount"]) is int
          and 0 <= value["terminalCount"] <= 1024 and type(value["blockers"]) is list
          and len(value["blockers"]) <= 1025, "windows_job_inventory_invalid")
    for row in value["blockers"]:
        _need(type(row) is dict and set(row) == {"operationId", "reason"}
              and row["reason"] in {"job_original_work_not_terminal", "job_inventory_unavailable"},
              "windows_job_inventory_invalid")
        if row["operationId"] is not None:
            _uuid(row["operationId"])
    _need(value["visibilityComplete"] or value["blockers"], "windows_job_inventory_incomplete")
    _need(root_generation is not None or value["terminalCount"] == 0, "windows_job_inventory_invalid")
    return json.loads(json.dumps(value))


def validate_observation(value, binding, operation, *, count=80, interval_seconds=.25, original_identity=None):
    config = _config(binding, operation, count, interval_seconds)
    required = {"schemaVersion", "operationId", "machine", "boot", "rootGeneration", "admissionGeneration",
                "state", "reason", "replayAllowed"}
    optional = {"admissionNonce", "programSha256", "owner", "exitCode", "streams", "historicalTerminal", "progress"}
    _need(type(value) is dict and required <= set(value) <= required | optional,
          "windows_job_observation_invalid")
    for key in ("operationId", "machine", "boot", "rootGeneration", "admissionGeneration"):
        _need(value[key] == config[key], "windows_job_observation_identity_changed")
    _need(type(value["schemaVersion"]) is int and value["schemaVersion"] == 1 and value["replayAllowed"] is False
          and type(value["state"]) is str and value["state"] in {"running", "terminal", "unknown", "unsubmitted"}
          and type(value["reason"]) is str and value["reason"] in {"original_admission_absent",
              "original_owner_unresolved", "original_owner_ack_pending", "original_owner_running",
              "original_terminal_retained", "original_evidence_unavailable"} | _BLOCKERS, "windows_job_observation_invalid")
    identity = {}
    if "admissionNonce" in value or "programSha256" in value:
        _uuid(value.get("admissionNonce"))
        expected_owner = (_prefix() + "[NativeJob]::Own(" + _literal(config) + ")\n").encode()
        _need(value.get("programSha256") == hashlib.sha256(expected_owner).hexdigest(), "windows_job_source_changed")
        identity.update(admissionNonce=value["admissionNonce"], programSha256=value["programSha256"])
    if "owner" in value:
        owner = value["owner"]
        _need(identity and type(owner) is dict and set(owner) == {"pid", "birth", "accountSid", "sessionId"}
              and type(owner["pid"]) is int and 0 < owner["pid"] < 2**31
              and type(owner["birth"]) is str and re.fullmatch(r"[1-9][0-9]{0,18}", owner["birth"])
              and type(owner["sessionId"]) is int and owner["sessionId"] == 0
              and owner["accountSid"] == "S-1-5-18", "windows_job_owner_invalid")
        identity["owner"] = dict(owner)
    if original_identity is not None:
        _need(type(original_identity) is dict and all(identity.get(k) == v for k, v in original_identity.items()),
              "windows_job_original_owner_changed")
    state = value["state"]
    _need(state not in {"running", "terminal"} or "owner" in identity, "windows_job_owner_missing")
    _need(state != "unsubmitted" or (value["reason"] == "original_admission_absent" and not identity),
          "windows_job_absence_unproven")
    result = {key: value[key] for key in required}
    result["identity"] = identity
    if "progress" in value:
        progress = value["progress"]
        _need(state == "running" and type(progress) is dict and set(progress) == {"completed", "bytes", "sha256", "base64"}
              and type(progress["completed"]) is int and 0 <= progress["completed"] <= count
              and type(progress["bytes"]) is int and 0 <= progress["bytes"] <= 32768,
              "windows_job_progress_invalid")
        expected = b"execution\n" + b"".join(str(n).encode() + b"\n" for n in range(progress["completed"]))
        _need(progress["bytes"] == len(expected) and progress["base64"] == base64.b64encode(expected).decode()
              and progress["sha256"] == hashlib.sha256(expected).hexdigest(), "windows_job_progress_invalid")
        result["progress"] = {k: progress[k] for k in ("completed", "bytes", "sha256")}
    if state == "terminal":
        _need(type(value.get("exitCode")) is int and value["exitCode"] == 0
              and type(value.get("streams")) is dict and set(value["streams"]) == {"stdout", "stderr", "counter"},
              "windows_job_terminal_incomplete")
        data = {}
        for name, item in value["streams"].items():
            _need(type(item) is dict and set(item) == {"bytes", "sha256", "base64"}
                  and type(item["bytes"]) is int and 0 <= item["bytes"] <= 32768
                  and type(item["base64"]) is str and len(item["base64"]) <= 43692,
                  "windows_job_stream_invalid")
            try:
                raw = base64.b64decode(item["base64"], validate=True)
            except (ValueError, TypeError):
                raise ValueError("windows_job_stream_invalid") from None
            _need(len(raw) == item["bytes"] and hashlib.sha256(raw).hexdigest() == item["sha256"],
                  "windows_job_stream_invalid")
            data[name] = raw
        lines = b"".join(str(n).encode() + b"\n" for n in range(count))
        _need(data == {"stdout": lines, "stderr": b"guest sentinel retained stderr\n", "counter": b"execution\n" + lines},
              "windows_job_sentinel_invalid")
        result.update(stdout=data["stdout"].decode("ascii"), stderr=data["stderr"].decode("ascii"),
                      counterValues=count, executions=1, exitCode=0,
                      streams={k: {"bytes": len(v), "sha256": hashlib.sha256(v).hexdigest()} for k, v in data.items()})
    else:
        _need(not ({"exitCode", "streams", "historicalTerminal"} & set(value)), "windows_job_terminal_unproven")
    if "historicalTerminal" in value:
        _need(value["historicalTerminal"] is True and state == "terminal", "windows_job_history_unproven")
        result["historicalTerminal"] = True
    return result


def remote_program(binding, mode, operation, *, expected, job_binding=None, job_operation=None,
                   count=80, interval_seconds=.25, machine=None, boot=None, enrollment_operation=None, enrollment_nonce=None):
    """Finite host controller extension; never accepts a caller script."""
    from . import readiness_windows_remote as packets
    _uuid(operation)
    _need(mode in {"job-enroll", "job-namespace-status", "job-start", "job-status", "job-inventory"}, "windows_job_action_invalid")
    _need(type(expected) is dict and set(expected) == {"actor", "hostBoot", "controlConnection"},
          "windows_job_host_binding")
    _need(expected["hostBoot"] == binding["context"]["hostBootId"], "windows_job_host_binding")
    if mode in {"job-enroll", "job-namespace-status"}:
        _need(machine == binding["spec"]["deploymentId"], "windows_job_machine_changed")
        script = enrollment_source(machine, boot, enrollment_operation, enrollment_nonce, observe=mode == "job-namespace-status")
    else:
        _need(type(job_binding) is WindowsJobBinding and job_binding.machine == binding["spec"]["deploymentId"],
              "windows_job_machine_changed")
        script = (inventory_source(job_binding.machine, job_binding.boot, job_binding.root_generation,
                                  job_binding.admission_generation) if mode == "job-inventory" else
                  program(mode.removeprefix("job-"), job_binding, job_operation or operation,
                          count=count, interval_seconds=interval_seconds))
    source = packets.program(binding, "observe", operation).decode()
    marker = "        elif MODE in {'observe','idle-inventory','reboot'}:\n"
    extension = ("        elif MODE in {'job-enroll','job-namespace-status','job-start','job-status','job-inventory'}:\n"
                 "            require(state=='running','instance_guest_not_ready');rpc('guest-ping',{})\n"
                 "            require(JOB_EXPECTED.get('actor')==current_actor and JOB_EXPECTED.get('hostBoot')==CONTEXT['hostBootId'] and JOB_EXPECTED.get('controlConnection')==result['controlConnection'],'instance_original_job_host_changed')\n"
                 "            job_label=MODE+'-'+os.urandom(8).hex();job_prefix='readiness-'+OPERATION+'-'+job_label\n"
                 "            result['job']=script(job_label,JOB_SCRIPT)\n"
                 "            result['jobController']={kind:read(job_prefix+'.'+kind+'.json') for kind in ('intent','ack','terminal')}\n")
    _need(source.count(marker) == 1 and source.count("MODE='observe'") == 1, "windows_job_producer_changed")
    source = source.replace("MODE='observe'", "MODE=" + repr(mode), 1).replace(marker, extension + marker, 1)
    source = "JOB_EXPECTED=" + repr(expected) + "\nJOB_SCRIPT=" + repr(script.decode()) + "\n" + source
    compile(source, "fixed Windows durable job", "exec")
    return source.encode()


def _source_pins(backend):
    from pathlib import Path
    from . import readiness_fixture_registry as registry
    from . import readiness_windows as windows
    raw, pin = registry._body(Path(__file__), private_file=False)
    _need(_EXECUTING_CODE == compile(raw, str(Path(__file__)), "exec", dont_inherit=True), "windows_job_source_changed")
    result = windows._source_pins()
    result[str(Path(__file__))] = pin
    backend._guard()
    return result



class _ControllerUnsubmitted(ValueError):
    """Owner-produced proof; no original job controller could have run."""
    def __init__(self, proof):
        super().__init__("windows_job_controller_unsubmitted")
        self.proof = json.loads(json.dumps(proof))


# Controller modes that only read the original namespace or job: each run is a
# fresh controller with no guest action. Enroll and start are never repeated.
READ_ONLY_MODES = frozenset({"job-namespace-status", "job-status", "job-inventory"})


def _run(backend, mode, original, deadline, **options):
    """A declared read repeats whole when only its returned readiness check stayed transient."""
    from . import ssh_transport as transport
    if mode in READ_ONLY_MODES:
        return transport.retry_read_only(lambda: _run_once(backend, mode, original, deadline, **options),
                                         deadline=deadline, read_only=True)
    return _run_once(backend, mode, original, deadline, **options)


def _run_once(backend, mode, original, deadline, *, expected, binding=None, count=80, interval_seconds=.25,
              machine=None, boot=None, enrollment_operation=None, enrollment_nonce=None, _receipt=None):
    """Admit before generating; retain result and never extend caller budget."""
    import subprocess
    import time
    from uuid import uuid4
    from . import readiness, ssh_transport as transport
    from . import readiness_windows as windows
    from .native_review_source_closure import _Held
    host_operation = str(uuid4())
    source = None
    submitted = False
    def remaining():
        amount = deadline-time.monotonic()
        _need(math.isfinite(amount) and amount > 0, "windows_job_deadline")
        return amount
    def proof(phase):
        return {"schemaVersion": 1, "kind": "fixed-controller-unsubmitted-v1", "phase": phase,
                "operationId": original, "controllerId": host_operation, "machine": backend.machine,
                "sourceSha256": None if source is None else hashlib.sha256(source).hexdigest()}
    held = _Held()
    try:
        backend._guard(); remaining()
        with transport.admitted_transport(backend.root, backend.binding["spec"]["host"], host_operation,
                deadline=deadline, requirements=readiness.Requirements(frozenset({"transport"}), frozenset({"reconnect"}))) as admission:
            backend._guard(); remaining()
            source = remote_program(backend.binding, mode, host_operation, expected=expected, job_binding=binding,
                                    job_operation=original, count=count, interval_seconds=interval_seconds,
                                    machine=machine, boot=boot, enrollment_operation=enrollment_operation,
                                    enrollment_nonce=enrollment_nonce)
            remaining()
            directory = windows._directory(backend.root / ".runtime/readiness-windows-jobs-controllers" / original / host_operation)
            path = directory / (mode + ".py")
            windows._save(path, source)
            windows._save(directory / "prepared.json", {"schemaVersion":1,"mode":mode,"operationId":original,
                          "controllerId":host_operation,"packetPath":str(path),"packetSha256":hashlib.sha256(source).hexdigest(),
                          "binding":backend.binding,"host":expected})
            held.read(str(path), hashlib.sha256(source).hexdigest(), max_bytes=1048576)
            command = ["python3", "-I", "-B", "-c", "import base64;exec(base64.b64decode(" + repr(base64.b64encode(source).decode()) + "))"]
            remaining()
            argv = transport.build_ssh_argv(transport.load_config(backend.root), backend.binding["spec"]["host"], command=command)
            backend._guard(); held.finish(); held.final_identity_pass()
            # Bound argv's central transport guard revalidates actual readiness
            # immediately before the only child dispatch. Its absolute timeout
            # receives the remaining original caller budget, never a .1 clamp.
            timeout = min(50, remaining())
            submitted = True
            result = transport.run_ssh(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       timeout=timeout, check=False)
            windows._save(directory / "stdout.private", result.stdout)
            windows._save(directory / "stderr.private", result.stderr)
            windows._save(directory / "returned.json", {"controllerId":host_operation,"operationId":original,
                          "sourceSha256":hashlib.sha256(source).hexdigest(),"returnCode":result.returncode})
            # Retain returned bytes before any later source/identity refusal.
            backend._guard(); held.finish(); held.final_identity_pass()
            _need(result.returncode == 0 and len(result.stdout) <= 262144 and not result.stderr,
                  "windows_job_control_unknown")
            value = json.loads(result.stdout)
            _need(type(value) is dict and value.get("state") == "observed" and type(value.get("job")) is dict
                  and value.get("operationId") == host_operation and value.get("machine") == backend.machine
                  and value.get("provider") == backend.provider
                  and all(value.get(k) == v for k, v in expected.items()), "windows_job_control_unknown")
            windows._save(directory / "result.json", value)
            if _receipt is not None:
                _need(type(_receipt) is dict and not _receipt, "windows_job_receipt_sink_invalid")
                _receipt.update({"preparedPath":str(directory / "prepared.json"),
                                 "preparedSha256":hashlib.sha256((directory / "prepared.json").read_bytes()).hexdigest(),
                                 "resultPath":str(directory / "result.json"),
                                 "resultSha256":hashlib.sha256((directory / "result.json").read_bytes()).hexdigest()})
            return value["job"]
    except Exception as error:
        # Only this owner's exact local budget refusal supplies a preparation
        # no-dispatch proof. Trust/source failures retain their precise type.
        # Central typed prelaunch/staged proofs remain intact for the job owner.
        if not submitted and type(error) is ValueError and str(error) == "windows_job_deadline":
            raise _ControllerUnsubmitted(proof("before-controller-dispatch")) from None
        raise
    finally:
        held.close()

from contextlib import contextmanager


@contextmanager
def _operation_guard(state, deadline):
    import fcntl
    import os
    import time
    from . import durable_remote_job as jobs
    path = state / "operation.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        jobs._private(path, directory=False)
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                _need(time.monotonic() < deadline, "windows_job_deadline")
                time.sleep(min(.1, max(0, deadline-time.monotonic())))
        yield
    finally:
        os.close(fd)


class WindowsJobExecutor:
    """Fixed original counter protocol, reconstructed without desktop recovery."""
    def __init__(self, backend, snapshot):
        self.backend = backend
        _need(type(snapshot) is dict and set(snapshot) == {"schemaVersion", "provider", "binding", "expectedSid", "host", "guest", "sources"}
              and type(snapshot["schemaVersion"]) is int and snapshot["schemaVersion"] == 1
              and snapshot["provider"] == backend.provider and snapshot["binding"] == backend.binding
              and snapshot["expectedSid"] == backend.expected_sid, "windows_job_snapshot_invalid")
        self._snapshot = json.loads(json.dumps(snapshot))
        _need(type(snapshot["guest"]) is dict and set(snapshot["guest"]) == set(WindowsJobBinding.__dataclass_fields__),
              "windows_job_snapshot_invalid")
        self.binding = WindowsJobBinding(**snapshot["guest"])
        _need(self.binding.machine == backend.machine and type(snapshot["host"]) is dict
              and set(snapshot["host"]) == {"actor", "hostBoot", "controlConnection"}
              and snapshot["host"]["hostBoot"] == backend.binding["context"]["hostBootId"], "windows_job_snapshot_invalid")
        self.target, self.machine, self.boot = backend.target, backend.machine, self.binding.boot
        self._guard()

    def _guard(self):
        _need(self._snapshot["sources"] == _source_pins(self.backend), "windows_job_original_source_changed")

    def snapshot(self):
        self._guard()
        return json.loads(json.dumps(self._snapshot))

    def _state(self, operation):
        from . import readiness_windows as windows
        return windows._directory(self.backend.root / ".runtime/readiness-windows-job-owners" / _uuid(operation))

    def _dispatch(self, action, operation, *, count, interval_seconds, deadline, readonly=False):
        _need(type(readonly) is bool and (not readonly or action == "status"), "windows_job_observer_invalid")
        _config(self.binding, operation, count, interval_seconds)
        self._guard()
        state = self._state(operation)
        with _operation_guard(state, deadline):
            return self._dispatch_held(action, operation, count=count, interval_seconds=interval_seconds, deadline=deadline, readonly=readonly)

    def _dispatch_held(self, action, operation, *, count, interval_seconds, deadline, readonly=False):
        from . import readiness_fixture_registry as registry
        from . import readiness_windows as windows
        _config(self.binding, operation, count, interval_seconds)
        self._guard()
        state = self._state(operation)
        if action == "start":
            admission = {"operationId": operation, "count": count, "intervalSeconds": interval_seconds, "executor": self._snapshot}
            path = state / "admission.json"
            try:
                windows._save(path, admission)
            except FileExistsError:
                _need(registry._json(path)[0] == admission, "windows_job_original_inputs_changed")
            # A local durable dispatch tombstone survives deleted controller ACK.
            try:
                windows._save(state / "dispatch.json", {"operationId": operation, "replayAllowed": False})
            except FileExistsError:
                action = "status"
        def controller():
            from uuid import uuid4
            from . import ssh_transport as transport
            attempt = uuid4().hex
            identity = {"schemaVersion": 1, "kind": "fixed-controller-attempt-v1", "attemptId": attempt,
                        "operationId": operation, "executor": self._snapshot}
            windows._save(state / ("controller-attempt-" + attempt + ".json"), identity)
            try:
                response = _run(self.backend, "job-start", operation, deadline, expected=self._snapshot["host"],
                                binding=self.binding, count=count, interval_seconds=interval_seconds)
            except Exception as error:
                if type(error) is _ControllerUnsubmitted:
                    proof = error.proof
                elif type(error) in (transport.PrelaunchReadinessRefusal, transport.StagedExecutionUnsubmitted):
                    proof = {"kind": "typed-transport-unsubmitted-v1", "type": type(error).__name__,
                             "argvSha256": error.argv_sha256}
                else:
                    raise
                windows._save(state / ("controller-unsubmitted-" + attempt + ".json"), {"identity": identity, "proof": proof})
                raise
            windows._save(state / ("controller-closed-" + attempt + ".json"), {"identity": identity, "observation": response})
            return response
        value = (controller() if action == "start" else
                 _run(self.backend, "job-status", operation, deadline, expected=self._snapshot["host"],
                      binding=self.binding, count=count, interval_seconds=interval_seconds))
        self._guard()
        owner = state / "owner-identity.json"
        admission_identity = state / "admission-identity.json"
        original = registry._json(owner)[0] if owner.exists() or owner.is_symlink() else (registry._json(admission_identity)[0] if admission_identity.exists() or admission_identity.is_symlink() else None)
        validated = validate_observation(value, self.binding, operation, count=count, interval_seconds=interval_seconds,
                                         original_identity=original)
        consumed = state / "remote-admission-consumed.json"
        if validated["identity"]:
            try:
                windows._save(consumed, {"operationId": operation, "identity": {k: validated["identity"][k] for k in ("admissionNonce", "programSha256")}})
            except FileExistsError:
                expected_consumed = registry._json(consumed)[0]
                _need(expected_consumed == {"operationId": operation, "identity": {k: validated["identity"][k] for k in ("admissionNonce", "programSha256")}}, "windows_job_original_owner_changed")
            identity_path = owner if "owner" in validated["identity"] else admission_identity
            try:
                windows._save(identity_path, validated["identity"])
            except FileExistsError:
                prior = registry._json(identity_path)[0]
                # Initial nonce/source can become the same original full owner.
                _need(all(validated["identity"].get(k) == v for k, v in prior.items()), "windows_job_original_owner_changed")
        if not readonly and validated["state"] == "unsubmitted" and (state / "admission.json").exists():
            # Exact same boot/root/index absence is the only new-dispatch proof.
            # A previously seen consumed nonce is never replaced, even if both
            # remote records subsequently disappear.
            _need(not consumed.exists() and not consumed.is_symlink(), "windows_job_consumed_admission_missing")
            attempts = sorted(state.glob("controller-attempt-*.json"))
            _need(0 < len(attempts) <= 4, "windows_job_original_controller_pending")
            for prior in attempts:
                identity = registry._json(prior)[0]
                _need(identity.get("kind") == "fixed-controller-attempt-v1" and identity.get("operationId") == operation
                      and identity.get("executor") == self._snapshot, "windows_job_original_controller_changed")
                attempt = identity["attemptId"]
                resolved = [state / ("controller-" + kind + "-" + attempt + ".json") for kind in ("closed", "unsubmitted")]
                records = [registry._json(item)[0] for item in resolved if item.exists() or item.is_symlink()]
                _need(len(records) == 1 and records[0].get("identity") == identity, "windows_job_original_controller_pending")
            proofs = sorted(state.glob("unsubmitted-proof-*.json"))
            _need(len(proofs) < 3, "windows_job_unsubmitted_attempts_exhausted")
            from uuid import uuid4
            windows._save(state / ("unsubmitted-proof-" + uuid4().hex + ".json"),
                          {"operationId": operation, "executor": self._snapshot, "proof": validated})
            self._guard()
            response = controller()
            self._guard()
            # Never recursively submit; a new absent/UNKNOWN acknowledgement is
            # retained for the next original-only observation.
            renewed = validate_observation(response, self.binding, operation, count=count, interval_seconds=interval_seconds,
                                            original_identity=original)
            if renewed["identity"]:
                identity_path = owner if "owner" in renewed["identity"] else admission_identity
                try: windows._save(identity_path, renewed["identity"])
                except FileExistsError:
                    _need(all(renewed["identity"].get(k) == v for k, v in registry._json(identity_path)[0].items()), "windows_job_original_owner_changed")
                try: windows._save(consumed, {"operationId": operation, "identity": {k: renewed["identity"][k] for k in ("admissionNonce", "programSha256")}})
                except FileExistsError:
                    _need(registry._json(consumed)[0] == {"operationId": operation, "identity": {k: renewed["identity"][k] for k in ("admissionNonce", "programSha256")}}, "windows_job_original_owner_changed")
            return renewed
        return validated

    def submit(self, operation_id, *, count=80, interval_seconds=.25, deadline=None):
        import time
        return self._dispatch("start", operation_id, count=count, interval_seconds=interval_seconds,
                              deadline=time.monotonic()+180 if deadline is None else deadline)

    def observe(self, operation_id, *, count=80, interval_seconds=.25, deadline=None):
        import time
        return self._dispatch("status", operation_id, count=count, interval_seconds=interval_seconds,
                              deadline=time.monotonic()+180 if deadline is None else deadline)


def executor_from_snapshot(root, snapshot, *, guard=None):
    from . import readiness_windows as windows
    backend = windows.WindowsBackend(root, snapshot["binding"], snapshot["expectedSid"], guard=guard)
    return WindowsJobExecutor(backend, snapshot)


def _local(root, fixture_id, operation, *, create=False):
    from pathlib import Path
    from . import durable_remote_job as jobs
    _need(type(fixture_id) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", fixture_id),
          "windows_job_fixture_invalid")
    root = Path(root).resolve(strict=True)
    path = root / ".runtime/readiness-windows-guest-jobs" / fixture_id / _uuid(operation)
    if create:
        from . import readiness_windows as windows
        windows._directory(path)
    elif not path.exists() and not path.is_symlink():
        return None
    jobs._private(path, directory=True)
    _need(path.resolve() == path, "windows_job_local_redirected")
    return path


def has_original(root, fixture_id, operation):
    """Pure finite local discriminator for the shared guest-program facade."""
    path = _local(root, fixture_id, operation)
    if path is None:
        return False
    from . import readiness_fixture_registry as registry
    intent = registry._json(path / "intent.json")[0]
    _need(intent.get("kind") == "windows-fixed-counter-v1" and intent.get("fixtureId") == fixture_id
          and intent.get("operationId") == operation, "windows_job_local_identity_changed")
    return True


def _public(fixture, operation, observed, provider):
    state = observed["state"]
    if state == "unsubmitted":
        state = "unknown"
    result = {"schemaVersion": 1, "fixtureId": fixture, "operationId": operation, "state": state,
              "reason": observed["reason"], "replayAllowed": False, "durableProtocol": 1,
              "qualificationScope": "fixed-counter", "provider": provider}
    for field in ("identity", "stdout", "stderr", "counterValues", "executions", "streams", "historicalTerminal", "exitCode", "progress"):
        if field in observed:
            result[field] = observed[field]
    blocked = observed["reason"] in _BLOCKERS or observed["reason"] == "original_evidence_unavailable"
    next_kind = "resolve_blocker" if blocked else "collect_original" if state == "terminal" else "reconcile_original"
    if state == "terminal":
        result.update(complete=True, streamCapped=False)
    result["nextAction"] = {"kind": next_kind, "replayAllowed": False,
                            "action": {"tool": "vm_workflow", "action": "guest-program-collect" if state == "terminal" else "guest-program-reconcile",
                                       "args": {"inputs": {"fixtureId": fixture, "operationId": operation}}}}
    if blocked:
        result["nextAction"].pop("action", None)
    return result


def _save_observation(path, intent, observed):
    import time
    from uuid import uuid4
    from . import readiness_windows as windows
    from . import readiness_fixture_registry as registry
    result = _public(intent["fixtureId"], intent["operationId"], observed, intent["executor"]["provider"])
    windows._save(path / ("observation-%020d-%s.json" % (time.time_ns(), uuid4().hex)), result)
    if result["state"] == "terminal":
        try:
            windows._save(path / "terminal.json", result)
        except FileExistsError:
            _need(registry._json(path / "terminal.json")[0] == result, "windows_job_terminal_changed")
    return result


def _status(root, fixture, operation):
    from . import readiness_fixture_registry as registry
    path = _local(root, fixture, operation)
    _need(path is not None and has_original(root, fixture, operation), "windows_job_original_missing")
    intent = registry._json(path / "intent.json")[0]
    terminal = path / "terminal.json"
    if terminal.exists() or terminal.is_symlink():
        return registry._json(terminal)[0]
    observations = sorted(path.glob("observation-*.json"))
    _need(len(observations) <= 10000, "windows_job_observation_bound")
    if observations:
        return registry._json(observations[-1])[0]
    return _public(fixture, operation, {"state": "unknown", "reason": "windows_job_submission_unknown"}, intent["executor"]["provider"])


def _observe_original(executor, operation, spec, deadline, cached, *, readonly_first=False):
    """Retry only an original read observer after its old admission unwinds.

    A controller/connection UUID never replaces the durable job UUID. Source,
    ownership, account and VM identity refusals deliberately escape unchanged.
    Subsequent attempts cannot enter the proven-unsubmitted submit branch.
    """
    import time
    from . import readiness
    transient = {"connection_generation_changed", "prepared_context_stale", "transport_attempts_exhausted"}
    last = None
    identity = cached.get("identity", {})
    for attempt in range(3):
        try:
            if attempt == 0 and not readonly_first:
                observed = executor.observe(operation, count=spec["count"], interval_seconds=spec["intervalSeconds"], deadline=deadline)
            else:
                observed = executor._dispatch("status", operation, count=spec["count"],
                        interval_seconds=spec["intervalSeconds"], deadline=deadline, readonly=True)
            if observed["state"] != "unknown" or observed["reason"] != "original_owner_ack_pending":
                return observed
            # The immutable admission already exists. Wait briefly for its
            # owner publication, never for completion of the async program.
            identity = observed["identity"]
            last = observed["reason"]
        except readiness.ReadinessBlocked as error:
            if error.reason not in transient:
                raise
            last = error.reason
        remaining = deadline-time.monotonic()
        if attempt == 2 or remaining <= (1 << attempt):
            break
        time.sleep(1 << attempt)
    # This is authenticated original admission, not evidence that its remote
    # owner stopped. Preserve UNKNOWN and the same original-only next action.
    executor._guard()
    _need(type(identity) is dict and set(identity) <= {"admissionNonce", "programSha256", "owner"},
          "windows_job_original_owner_changed")
    config = _config(executor.binding, operation, spec["count"], spec["intervalSeconds"])
    original = {key: config[key] for key in ("schemaVersion", "operationId", "machine", "boot", "rootGeneration", "admissionGeneration")}
    original.update(state="unknown", reason="original_owner_unresolved", replayAllowed=False, **identity)
    validated = validate_observation(original, executor.binding, operation, count=spec["count"],
                    interval_seconds=spec["intervalSeconds"])
    return {"state": "unknown", "reason": last, "identity": validated["identity"]}


# Readiness refusals that only say a reconcile's admission ran out of time, transport
# or journal. They say nothing about the admitted original, so its retained status
# answers instead; any other refusal of a reconcile (or of a repeated start of the
# same operation) escapes, under the caller's operation. The start that records the
# admission never answers a refusal after that record.
_ORIGINAL_UNSETTLED = frozenset({"readiness_deadline", "readiness_cancelled", "recovery_outcome_unknown",
                                 "transport_attempts_exhausted", "connection_generation_changed",
                                 "prepared_context_stale", "readiness_journal_unavailable",
                                 "readiness_observation_unavailable"})


def _packet_ran(error):
    """The transport raised this after the packet's target ran and returned."""
    return getattr(error, "target_executable_started", False) is True


def _caller_refusal(error, operation):
    """A refusal carries the public operation, never an internal packet identity."""
    from . import readiness
    if error.operation_identity == operation:
        return error
    return readiness.ReadinessBlocked(error.reason, operation)


def workflow(root, action, inputs, *, deadline=None):
    """Finite normal tool facade; status/collect never resolve any fixture."""
    import subprocess, time
    from . import readiness, readiness_fixture_registry as registry
    from . import readiness_windows as windows
    _need(action in {"start", "status", "reconcile", "collect"} and type(inputs) is dict, "windows_job_action_invalid")
    fields = {"fixtureId", "operationId", "count", "intervalSeconds"} if action == "start" else {"fixtureId", "operationId"}
    _need(set(inputs) == fields, "windows_job_inputs_invalid")
    fixture, operation = inputs["fixtureId"], _uuid(inputs["operationId"])
    if action == "start":
        _need(type(inputs["count"]) is int and 1 <= inputs["count"] <= 1000
              and type(inputs["intervalSeconds"]) in (int, float) and math.isfinite(inputs["intervalSeconds"])
              and .01 <= inputs["intervalSeconds"] <= 1, "windows_job_spec_invalid")
    if action in {"status", "collect"}:
        result = _status(root, fixture, operation)
        _need(action != "collect" or result["state"] == "terminal", "windows_job_collection_not_terminal")
        return result
    # A start runs readiness, namespace and revalidation packets before its own.
    deadline = time.monotonic() + (readiness.COLD_BUDGET if action == "start" else 180) if deadline is None else deadline
    if has_original(root, fixture, operation):
        path = _local(root, fixture, operation)
        intent = registry._json(path / "intent.json")[0]
        if action == "start":
            _need(intent["spec"] == {"count": inputs["count"], "intervalSeconds": inputs["intervalSeconds"]},
                  "windows_job_original_inputs_changed")
        cached = _status(root, fixture, operation)
        if cached["state"] == "terminal":
            return cached
        executor = executor_from_snapshot(root, intent["executor"])
        try:
            observed = _observe_original(executor, operation, intent["spec"], deadline, cached)
        except (subprocess.SubprocessError, TimeoutError, ConnectionError):
            return cached  # Nothing new was read; the same original stays the only route.
        except readiness.ReadinessBlocked as error:
            if error.reason in _ORIGINAL_UNSETTLED or _packet_ran(error):
                return cached  # The admission ran out, or the packet ran: nothing against the original.
            raise _caller_refusal(error, operation) from None
        return _save_observation(path, intent, observed)
    _need(action == "start", "windows_job_original_missing")
    spec = {"count": inputs["count"], "intervalSeconds": inputs["intervalSeconds"]}
    # Validate caller data before readiness, namespace enrollment, or local writes.
    _need(type(spec["count"]) is int and 1 <= spec["count"] <= 1000 and type(spec["intervalSeconds"]) in (int, float)
          and math.isfinite(spec["intervalSeconds"]) and .01 <= spec["intervalSeconds"] <= 1, "windows_job_spec_invalid")
    registered = registry.registered_fixture(root, fixture)
    backend = registered.adapter.backend
    _need(getattr(backend, "provider", None) in {"raw-qemu-windows", "libvirt-windows"}, "windows_job_provider_invalid")
    context = registered.context(deadline=deadline)
    try:
        ready = readiness.ensure_ready(context, readiness.Requirements(frozenset({"guest_agent"}), frozenset({"reconnect", "resume", "start"})), operation)
        factory = getattr(backend, "windows_job_executor", None)
        _need(callable(factory), "windows_job_provider_unavailable")
        executor = factory(deadline=deadline)
        _need(type(executor) is WindowsJobExecutor and executor.target == registered.target and executor.machine == registered.machine,
              "windows_job_executor_binding")
        readiness.revalidate(context, ready)
    except readiness.ReadinessBlocked as error:
        # Nothing is recorded yet: a true refusal, named by the caller's operation.
        raise _caller_refusal(error, operation) from None
    # Refuse while nothing is recorded: a transport timeout after this point can
    # only leave an unknown attempt that is never replayed.
    _need(deadline - time.monotonic() >= _START_MINIMUM_SECONDS, "windows_job_budget_insufficient")
    path = _local(root, fixture, operation, create=True)
    intent = {"kind": "windows-fixed-counter-v1", "schemaVersion": 1, "fixtureId": fixture,
              "operationId": operation, "executor": executor.snapshot(), "spec": spec}
    try:
        windows._save(path / "intent.json", intent)
    except FileExistsError:
        _need(registry._json(path / "intent.json")[0] == intent, "windows_job_local_identity_changed")
    submission_unknown = _public(fixture, operation, {"state": "unknown", "reason": "windows_job_submission_unknown"}, intent["executor"]["provider"])
    try:
        observed = executor.submit(operation, count=spec["count"], interval_seconds=spec["intervalSeconds"], deadline=deadline)
    except (subprocess.SubprocessError, TimeoutError, ConnectionError, readiness.ReadinessBlocked):
        # The packet may already have reached the guest, also when a readiness refusal
        # comes back after its target ran: unknown, never a refusal or a replay. It is
        # what status answers; a reconcile of the original reports any lasting refusal.
        return submission_unknown
    if observed["state"] == "unknown" and observed["reason"] == "original_owner_ack_pending":
        try:
            observed = _observe_original(executor, operation, spec, deadline,
                        {"identity": observed["identity"]}, readonly_first=True)
        except (subprocess.SubprocessError, TimeoutError, ConnectionError, readiness.ReadinessBlocked):
            pass  # The submit's own admitted answer stays the original's retained status.
    return _save_observation(path, intent, observed)


def _namespace_paths(root, target, machine, *, create=False):
    from pathlib import Path
    from . import readiness_windows as windows
    from . import durable_remote_job as jobs
    _uuid(machine)
    _need(type(target) is str and 1 <= len(target) <= 512, "windows_job_target_invalid")
    root = Path(root).resolve(strict=True)
    directory = root / ".runtime/readiness-windows-namespaces"
    if create:
        windows._directory(directory)
    elif not directory.exists() and not directory.is_symlink():
        return None
    jobs._private(directory, directory=True)
    _need(directory.resolve() == directory, "windows_job_local_redirected")
    label = hashlib.sha256(json.dumps([target, machine], separators=(",", ":")).encode()).hexdigest()
    return directory / (label + ".json"), directory / (label + ".intent.json"), directory / (label + ".lock")


def namespace_binding(root, target, machine, binding=None):
    """Pure namespace metadata accessor; unresolved original admission blocks."""
    from . import readiness_fixture_registry as registry
    paths = _namespace_paths(root, target, machine)
    if paths is None:
        return None
    path, intent_path, _ = paths
    if not path.exists() and not path.is_symlink():
        _need(not intent_path.exists() and not intent_path.is_symlink(), "windows_job_namespace_admission_unknown")
        return None
    value = registry._json(path)[0]
    original_binding = binding
    epoch = binding.get('context',{}).get('epochRecovery') if type(binding) is dict else None
    if epoch is not None:
        from pathlib import Path
        # A retained guest job namespace can be checked on the successor only
        # through the same deployment's predecessor identity. The subsequent
        # stock namespace-status packet must confirm the original guest root.
        from . import windows_vm_epoch_recovery as recovered
        from .native_vm_spec import FreshWindowsVmSpec
        spec = FreshWindowsVmSpec.parse(binding['spec'])
        current = recovered._registered_host_result(Path(root),spec,epoch['operationId'])
        _need(current==epoch,'windows_job_epoch_owner_changed')
        previous = {**binding['context'],'hostBootId':epoch['previousHostBoot']}
        del previous['epochRecovery']
        historical = {**binding,'context':previous}
        if value.get('binding')==historical:
            original_binding=historical
    _need(type(value) is dict and set(value) == {"schemaVersion", "target", "machine", "binding", "enrollment", "receipt", "artifact"}
          and type(value["schemaVersion"]) is int and value["schemaVersion"] == 1
          and value["target"] == target and value["machine"] == machine
          and (original_binding is None or value["binding"] == original_binding), "windows_job_namespace_changed")
    original = registry._json(intent_path)[0]
    _need(value["enrollment"] == original, "windows_job_namespace_changed")
    _validate_namespace_artifact(root, value)
    return validate_enrollment(value["receipt"], machine, original["boot"], original["operationId"], original["nonce"])


def ensure_namespace(backend, *, deadline):
    """Serialize once-only enrollment; lost ACK observes its fixed receipt."""
    import fcntl
    import os
    import subprocess
    import time
    from uuid import uuid4
    from . import readiness_fixture_registry as registry
    from . import readiness_windows as windows
    from . import durable_remote_job as jobs
    paths = _namespace_paths(backend.root, backend.target, backend.machine, create=True)
    path, intent_path, lock_path = paths
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        jobs._private(lock_path, directory=False)
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                _need(time.monotonic() < deadline, "windows_job_namespace_deadline")
                time.sleep(min(.1, max(0, deadline-time.monotonic())))
        facts = backend.last_facts
        _need(type(facts) is dict and type(facts.get("sessionFacts")) is dict, "windows_job_guest_unobserved")
        boot = facts["sessionFacts"]["boot"]
        expected = {k: facts[k] for k in ("actor", "hostBoot", "controlConnection")}
        sources = _source_pins(backend)
        if path.exists() or path.is_symlink():
            original_binding = namespace_binding(backend.root, backend.target, backend.machine, backend.binding)
            # Namespace can admit a fresh boot only after exact original-root observation.
            value = registry._json(path)[0]
            original = value["enrollment"]
            receipt = _run(backend, "job-namespace-status", original["operationId"], deadline, expected=expected,
                           machine=backend.machine, boot=original["boot"],
                           enrollment_operation=original["operationId"], enrollment_nonce=original["nonce"])
            validate_enrollment(receipt, backend.machine, original["boot"], original["operationId"], original["nonce"])
            _need(receipt == value["receipt"], "windows_job_namespace_changed")
            binding = WindowsJobBinding(backend.machine, boot, original_binding.root_generation, original_binding.admission_generation)
        else:
            first = not intent_path.exists() and not intent_path.is_symlink()
            if first:
                operation, nonce = str(uuid4()), str(uuid4())
                script = enrollment_source(backend.machine, boot, operation, nonce)
                original = {"schemaVersion": 1, "target": backend.target, "machine": backend.machine, "boot": boot,
                            "operationId": operation, "nonce": nonce, "sourceSha256": hashlib.sha256(script).hexdigest(),
                            "sources": sources}
                windows._save(intent_path, original)
            else:
                original = registry._json(intent_path)[0]
                _need(original["target"] == backend.target and original["machine"] == backend.machine
                      and original["sources"] == sources
                      and hashlib.sha256(enrollment_source(backend.machine, original["boot"], original["operationId"], original["nonce"])).hexdigest() == original["sourceSha256"],
                      "windows_job_namespace_changed")
            acceptance = {}
            def observe_original(mode):
                return _run(backend, mode, original["operationId"], deadline,
                            expected=expected, machine=backend.machine, boot=original["boot"],
                            enrollment_operation=original["operationId"], enrollment_nonce=original["nonce"], _receipt=acceptance)
            try:
                receipt = observe_original("job-enroll" if first else "job-namespace-status")
            except (TimeoutError, ConnectionError, subprocess.TimeoutExpired):
                # A lost transport acknowledgement never authorizes a new Enroll.
                # Only a bounded read of the immutable original namespace can
                # finish this admission; trust/source/integrity errors propagate.
                if not first or time.monotonic() >= deadline:
                    raise
                # _run revalidates source, trust, and actual transport before observation.
                _need(sources == _source_pins(backend), "windows_job_source_changed")
                acceptance.clear()
                receipt = observe_original("job-namespace-status")
            original_binding = validate_enrollment(receipt, backend.machine, original["boot"], original["operationId"], original["nonce"])
            value = {"schemaVersion": 1, "target": backend.target, "machine": backend.machine,
                     "binding": backend.binding, "enrollment": original, "receipt": receipt,
                     "artifact": {"enrollment": _original_enrollment_packet(backend.root, original), "acceptance": acceptance}}
            _validate_namespace_artifact(backend.root, value)
            windows._save(path, value)
            binding = WindowsJobBinding(backend.machine, boot, original_binding.root_generation, original_binding.admission_generation)
        _need(sources == _source_pins(backend), "windows_job_source_changed")
        snapshot = {"schemaVersion": 1, "provider": backend.provider, "binding": backend.binding,
                    "expectedSid": backend.expected_sid, "host": expected, "guest": asdict(binding), "sources": sources}
        return WindowsJobExecutor(backend, snapshot)
    finally:
        os.close(descriptor)


def _artifact_body(root, path, digest):
    from pathlib import Path
    from . import readiness_fixture_registry as registry
    parent = Path(root).resolve(strict=True) / ".runtime/readiness-windows-jobs-controllers"
    _need(type(path) is str and type(digest) is str and re.fullmatch(r"[0-9a-f]{64}", digest), "windows_job_artifact_invalid")
    actual = registry._under(path, parent)
    raw, pin = registry._body(actual)
    _need(pin["sha256"] == digest, "windows_job_artifact_changed")
    return raw


def _packet_literals(raw):
    import ast
    names = {"JOB_SCRIPT", "JOB_EXPECTED", "OPERATION", "MODE", "SPEC", "CONTEXT", "PROVIDER"}
    result = {}
    for node in ast.parse(raw).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and node.targets[0].id in names:
            key = node.targets[0].id
            _need(key not in result, "windows_job_artifact_changed")
            result[key] = ast.literal_eval(node.value)
    _need(set(result) == names, "windows_job_artifact_changed")
    return result


def _prepared_artifact(root, record):
    _need(type(record) is dict and {"preparedPath", "preparedSha256"} <= set(record), "windows_job_artifact_invalid")
    raw = _artifact_body(root, record["preparedPath"], record["preparedSha256"])
    prepared = json.loads(raw)
    _need(type(prepared) is dict and set(prepared) == {"schemaVersion", "mode", "operationId", "controllerId", "packetPath", "packetSha256", "binding", "host"}
          and type(prepared["schemaVersion"]) is int and prepared["schemaVersion"] == 1, "windows_job_artifact_invalid")
    _uuid(prepared["operationId"]); _uuid(prepared["controllerId"])
    packet = _artifact_body(root, prepared["packetPath"], prepared["packetSha256"])
    literal = _packet_literals(packet)
    _need(literal["OPERATION"] == prepared["controllerId"] and literal["MODE"] == prepared["mode"]
          and literal["JOB_EXPECTED"] == prepared["host"] and literal["SPEC"] == prepared["binding"]["spec"]
          and literal["CONTEXT"] == prepared["binding"]["context"] and literal["PROVIDER"] == prepared["binding"]["provider"],
          "windows_job_artifact_changed")
    return prepared, literal


def _original_enrollment_packet(root, original):
    from pathlib import Path
    from . import readiness_fixture_registry as registry
    parent = Path(root).resolve(strict=True) / ".runtime/readiness-windows-jobs-controllers" / original["operationId"]
    paths = sorted(parent.glob("*/prepared.json"))
    _need(0 < len(paths) <= 32, "windows_job_enrollment_artifact_unavailable")
    for path in paths:
        raw, pin = registry._body(path)
        prepared = json.loads(raw)
        if prepared.get("mode") != "job-enroll":
            continue
        record = {"preparedPath": str(path), "preparedSha256": pin["sha256"]}
        data, literal = _prepared_artifact(root, record)
        _need(data["operationId"] == original["operationId"]
              and hashlib.sha256(literal["JOB_SCRIPT"].encode()).hexdigest() == original["sourceSha256"],
              "windows_job_enrollment_artifact_changed")
        return record
    raise ValueError("windows_job_enrollment_artifact_unavailable")


def _validate_namespace_artifact(root, value):
    original, receipt = value["enrollment"], value["receipt"]
    artifact = value["artifact"]
    _need(type(artifact) is dict and set(artifact) == {"enrollment", "acceptance"}, "windows_job_artifact_invalid")
    enrollment, old = _prepared_artifact(root, artifact["enrollment"])
    _need(enrollment["mode"] == "job-enroll" and enrollment["operationId"] == original["operationId"]
          and enrollment["binding"] == value["binding"] and old["SPEC"]["deploymentId"] == value["machine"]
          and hashlib.sha256(old["JOB_SCRIPT"].encode()).hexdigest() == original["sourceSha256"],
          "windows_job_enrollment_artifact_changed")
    expected_config = {"machine": original["machine"], "boot": original["boot"],
                       "enrollmentOperation": original["operationId"], "enrollmentNonce": original["nonce"]}
    def config(script):
        matches = re.findall(r"FromBase64String\('([A-Za-z0-9+/=]+)'\)", script)
        _need(len(matches) == 1, "windows_job_artifact_changed")
        return json.loads(base64.b64decode(matches[0], validate=True))
    _need(config(old["JOB_SCRIPT"]) == expected_config, "windows_job_enrollment_artifact_changed")
    accepted = artifact["acceptance"]
    _need(type(accepted) is dict and set(accepted) == {"preparedPath", "preparedSha256", "resultPath", "resultSha256"},
          "windows_job_artifact_invalid")
    prepared, literal = _prepared_artifact(root, accepted)
    _need(prepared["mode"] in {"job-enroll", "job-namespace-status"}
          and prepared["operationId"] == original["operationId"] and prepared["binding"] == value["binding"]
          and config(literal["JOB_SCRIPT"]) == expected_config, "windows_job_artifact_changed")
    result = json.loads(_artifact_body(root, accepted["resultPath"], accepted["resultSha256"]))
    _need(type(result) is dict and result.get("state") == "observed" and result.get("operationId") == prepared["controllerId"]
          and result.get("machine") == value["machine"] and result.get("provider") == value["binding"]["provider"]
          and all(result.get(k) == v for k, v in prepared["host"].items()) and result.get("job") == receipt,
          "windows_job_artifact_changed")
    control = result.get("jobController")
    _need(type(control) is dict and set(control) == {"intent", "ack", "terminal"}, "windows_job_controller_terminal_unavailable")
    intent, ack, terminal = (control[name] for name in ("intent", "ack", "terminal"))
    _need(type(intent) is dict and intent.get("operationId") == prepared["controllerId"]
          and intent.get("sourceSha256") == hashlib.sha256(literal["JOB_SCRIPT"].encode()).hexdigest()
          and intent.get("hostBoot") == prepared["host"]["hostBoot"] and intent.get("actor") == prepared["host"]["actor"]
          and intent.get("replayAllowed") is False and type(intent.get("label")) is str,
          "windows_job_controller_terminal_changed")
    frame = {"schemaVersion":1,"operationId":prepared["controllerId"],"label":intent["label"],"sourceSha256":intent["sourceSha256"]}
    _need(intent.get("controllerIdentity") == frame and type(ack) is dict and ack.get("operationId") == prepared["controllerId"]
          and ack.get("label") == intent["label"] and ack.get("replayAllowed") is False and type(ack.get("ack")) is dict
          and type(ack["ack"].get("pid")) is int and ack["ack"]["pid"] > 0,
          "windows_job_controller_terminal_changed")
    _need(type(terminal) is dict and terminal.get("exited") is True and type(terminal.get("exitcode")) is int
          and terminal["exitcode"] == 0 and terminal.get("out-truncated", False) is False
          and terminal.get("err-truncated", False) is False, "windows_job_controller_terminal_changed")
    try:
        raw = base64.b64decode(terminal.get("out-data", ""), validate=True)
        error = base64.b64decode(terminal.get("err-data", ""), validate=True)
        _need(not error and 0 < len(raw) <= 65536, "windows_job_controller_terminal_changed")
        body = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, TypeError, UnicodeError):
        raise ValueError("windows_job_controller_terminal_changed") from None
    _need(type(body) is dict and set(body) == set(frame) | {"owner", "result"}
          and type(body.get("schemaVersion")) is int and all(body.get(k) == v for k, v in frame.items())
          and body["result"] == receipt and type(body["owner"]) is dict and set(body["owner"]) == {"pid", "birth"}
          and type(body["owner"]["pid"]) is int and body["owner"]["pid"] == ack["ack"]["pid"]
          and type(body["owner"]["birth"]) is str and re.fullmatch(r"[1-9][0-9]{0,19}", body["owner"]["birth"])
          and int(body["owner"]["birth"]) < 2**64, "windows_job_controller_terminal_changed")
    return True
