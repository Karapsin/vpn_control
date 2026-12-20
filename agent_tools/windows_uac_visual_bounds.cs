// Read-only visual collector. No approval, input, console, executable or session selector.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace VpnVisualBounds {
 public sealed class Target {
  public readonly int Session;public readonly string Source,SourceSha,ExeSha;
  public Target(int session,string source,string sourceSha,string exeSha) {
   if(session<=0||session>16383||String.IsNullOrEmpty(source)||source.Contains("\""))throw new InvalidOperationException("target");
   Session=session;Source=source;SourceSha=sourceSha;ExeSha=exeSha;
  }
 }
 public sealed class LaunchSettings {
  public const string FixedApplication=@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
  public readonly string Application=FixedApplication,Source;
  public readonly int Session;public readonly bool InheritHandles=false,UseStandardHandles=false,Suspended=true,JobAtCreation=true;
  public LaunchSettings(Target target){Session=target.Session;Source=target.Source;}
 }
 public sealed class Receipt {
  public string State="unknown", Reason="unsettled";
  public bool Cleanup=false, PrivilegesRestored=false;
  public int Active=-1, ExitCode=-1;
  public string ChildBirth="", ChildImage="", ChildSid="", SourceSha256="", ExecutableSha256="";
  public int ChildPid=0, ChildSession=-1;
 }
 // The controller is also compiled on Windows CI against an inert implementation.
 // A fake never supplies an accepted result itself: this exact controller decides it.
 public interface IBoundary : IDisposable {
  void Prepare();
  void CreateSuspended(LaunchSettings settings);
  Identity Bind();
  string SourceHash();
  string ExecutableHash();
  void Resume();
  bool Exited();
  bool Overflow();
  // Pure monotonic deadline query; remains valid after Dispose.
  bool Expired();
  int ExitCode();
  void Terminate();
  bool WaitEmpty();
  bool Restore();
  bool FilesUnchanged();
  void Fill(Receipt receipt);
 }
 public static class Controller {
  public static Receipt Run(IBoundary boundary,Target target) {
   var receipt=new Receipt(); bool created=false, complete=false, restored=false, empty=false;
   try {
    boundary.Prepare();
    // Once creation is entered an exception cannot prove that it made no process.
    created=true; boundary.CreateSuspended(new LaunchSettings(target));
    if(boundary.Expired()) throw new InvalidOperationException("deadline");
    Identity child=boundary.Bind();
    if(child.Pid<=0||String.IsNullOrEmpty(child.Birth)||child.Sid!="S-1-5-18"||child.Session!=target.Session||!String.Equals(child.Image,LaunchSettings.FixedApplication,StringComparison.OrdinalIgnoreCase))
     throw new InvalidOperationException("child_identity");
    if(boundary.SourceHash()!=target.SourceSha||boundary.ExecutableHash()!=target.ExeSha)throw new InvalidOperationException("source_identity");
    if(boundary.Expired()) throw new InvalidOperationException("deadline");
    boundary.Resume();
    while(true) {
     if(boundary.Expired()) throw new InvalidOperationException("deadline");
     bool exited=boundary.Exited();
     // An already-signalled process does not establish a timely exit.
     if(boundary.Expired()) throw new InvalidOperationException("deadline");
     if(exited) break;
     if(boundary.Overflow()) throw new InvalidOperationException("output_overflow");
     Thread.Sleep(20);
    }
    if(boundary.Overflow()) throw new InvalidOperationException("output_overflow");
    receipt.ExitCode=boundary.ExitCode();
    if(receipt.ExitCode!=0) throw new InvalidOperationException("child_failed");
    empty=boundary.WaitEmpty();
    if(!empty) throw new InvalidOperationException("job_not_empty");
    if(!boundary.FilesUnchanged()) throw new InvalidOperationException("file_changed");
    if(boundary.Expired()) throw new InvalidOperationException("deadline");
    complete=true;
   } catch(Exception error) { receipt.Reason=error.Message; }
   finally {
    if(!complete && created) {
     try { boundary.Terminate(); empty=boundary.WaitEmpty(); } catch { empty=false; }
    }
    try { restored=boundary.Restore(); } catch { restored=false; }
    receipt.Active=empty?0:-1; receipt.PrivilegesRestored=restored;
    try { boundary.Fill(receipt); } catch { complete=false; receipt.Reason="identity_unknown"; }
    try { boundary.Dispose(); receipt.Cleanup=empty && restored; }
    catch { complete=false; receipt.Reason="cleanup_unknown"; receipt.Cleanup=false; }
    // Expired is a pure monotonic-clock query, valid after resource disposal.
    // Cleanup and result validation consume the same finite admission budget.
    try { if(complete && boundary.Expired()) { complete=false; receipt.Reason="deadline"; } }
    catch { complete=false; receipt.Reason="deadline_unknown"; }
    if(complete && receipt.Cleanup) { receipt.State="collected"; receipt.Reason="complete"; }
    else { receipt.State="unknown"; }
   }
   return receipt;
  }
 }
 [StructLayout(LayoutKind.Sequential)] public struct FileIdentity {
  public uint Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh,
      Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
  public string Key { get { return Volume+":"+IndexHigh+":"+IndexLow; } }
 }
 public sealed class HeldFile : IDisposable {
  public readonly FileStream Stream; public readonly string Path, Identity;
  readonly bool systemExecutable;
  public HeldFile(string path, FileAccess access, FileShare share) {
   Path=path;
   // Windows servicing also links the signed PowerShell image in WinSxS.
   // Only the fixed, read-locked executable can have additional links.
   systemExecutable=path==LaunchSettings.FixedApplication && access==FileAccess.Read && share==FileShare.Read;
   if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0) throw new InvalidOperationException("file_reparse");
   Stream=new FileStream(path,FileMode.Open,access,share);
   try { Identity=Identify(); }
   catch { Stream.Dispose(); throw; }
  }
  public string Identify() {
   FileIdentity value;
   if(!Native.GetFileInformationByHandle(Stream.SafeFileHandle.DangerousGetHandle(),out value)
      || value.Links==0 || (!systemExecutable && value.Links!=1) || (value.Attributes&0x400)!=0)
    throw new InvalidOperationException("file_identity");
   return value.Key;
  }
  public string Hash() {
   long at=Stream.Position; Stream.Position=0;
   try { using(var sha=System.Security.Cryptography.SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(Stream)).Replace("-","").ToLowerInvariant(); }
   finally { Stream.Position=at; }
  }
  public bool Same() { return Identify()==Identity; }
  public void Dispose() { Stream.Dispose(); }
 }
 public sealed class Identity {
  public int Pid, Session; public string Birth, Image, Sid;
  public Identity() { }
  public Identity(int pid) {
   Pid=pid; IntPtr process=Native.OpenProcess(0x1000|0x100000,false,(uint)pid);
   if(process==IntPtr.Zero) throw new InvalidOperationException("process_open");
   IntPtr token=IntPtr.Zero;
   try {
    long birth,exit,kernel,user; if(!Native.GetProcessTimes(process,out birth,out exit,out kernel,out user)) throw new InvalidOperationException("process_birth");
    Birth=birth.ToString(System.Globalization.CultureInfo.InvariantCulture);
    uint length=32768; var image=new StringBuilder((int)length);
    if(!Native.QueryFullProcessImageName(process,0,image,ref length)) throw new InvalidOperationException("process_image");
    Image=image.ToString();
    if(!Native.OpenProcessToken(process,8,out token)) throw new InvalidOperationException("token_open");
    using(var owner=new WindowsIdentity(token)) Sid=owner.User.Value;
    uint count; if(!Native.GetTokenInformation(token,12,out Session,4,out count)||count!=4) throw new InvalidOperationException("token_session");
   } finally { bool closed=true; if(token!=IntPtr.Zero && !Native.CloseHandle(token))closed=false; if(!Native.CloseHandle(process))closed=false; if(!closed)throw new InvalidOperationException("identity_handle_close"); }
  }
 }
 public sealed class Live : IBoundary {
  const uint CREATE_SUSPENDED=4, CREATE_NO_WINDOW=0x08000000, EXTENDED_STARTUPINFO_PRESENT=0x00080000;
  const string EXE=@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
  readonly int session; readonly string source, sourceSha, exeSha, identityPath, identityJson;
  readonly HeldFile sourceHeld, exeHeld, resultHeld, parentSourceHeld, requestHeld;
  readonly Stopwatch deadline=new Stopwatch();
  Native.ProcessInfo child; Identity childIdentity, parentIdentity;
  IntPtr job=IntPtr.Zero, token=IntPtr.Zero, systemToken=IntPtr.Zero, attributes=IntPtr.Zero, jobValue=IntPtr.Zero;
  readonly List<Native.TokenPrivileges> previous=new List<Native.TokenPrivileges>();
  bool restored=false, disposed=false, creationEntered=false, bound=false;
  public Live(int targetSession,string sourcePath,string sourceHash,string executableHash,string resultPath,
              string requestPath,string parentSource,string childIdentityPath,string childIdentityJson) {
   if(targetSession<=0||targetSession>16383) throw new InvalidOperationException("qualified_session");
   session=targetSession; source=sourcePath;sourceSha=sourceHash;exeSha=executableHash;identityPath=childIdentityPath;identityJson=childIdentityJson;
   try {
   sourceHeld=new HeldFile(source,FileAccess.Read,FileShare.Read);
   exeHeld=new HeldFile(EXE,FileAccess.Read,FileShare.Read);
   resultHeld=new HeldFile(resultPath,FileAccess.Read,FileShare.ReadWrite);
   parentSourceHeld=new HeldFile(parentSource,FileAccess.Read,FileShare.Read);
   requestHeld=new HeldFile(requestPath,FileAccess.Read,FileShare.Read);
   } catch { foreach(var held in new HeldFile[]{sourceHeld,exeHeld,resultHeld,parentSourceHeld,requestHeld}) if(held!=null) held.Dispose(); throw; }
  }
  static void Require(bool good,string reason) { if(!good) throw new InvalidOperationException(reason+":"+Marshal.GetLastWin32Error()); }
  public void Prepare() {
   parentIdentity=new Identity(Process.GetCurrentProcess().Id);
   Require(parentIdentity.Sid=="S-1-5-18" && parentIdentity.Image.Equals(EXE,StringComparison.OrdinalIgnoreCase),"system_parent");
   Require(sourceHeld.Hash()==sourceSha && exeHeld.Hash()==exeSha,"source_hash");
   Require(Native.OpenProcessToken(Native.GetCurrentProcess(),0x0002|0x0008|0x0020,out systemToken),"system_token");
   // Duplicate before temporarily enabling caller privileges: the child token changes only its session.
   Require(Native.DuplicateTokenEx(systemToken,0x0001|0x0002|0x0008|0x0100|0x0080,IntPtr.Zero,2,1,out token),"duplicate_system_primary");
   // Preserve each exact prior privilege attribute, including disabled/removed state.
   foreach(string name in new string[]{"SeAssignPrimaryTokenPrivilege","SeIncreaseQuotaPrivilege","SeTcbPrivilege"}) {
    Native.TokenPrivileges change=new Native.TokenPrivileges();change.Count=1;
    Require(Native.LookupPrivilegeValue(null,name,out change.Luid),"privilege_lookup");change.Attributes=2;
    Native.TokenPrivileges prior; uint returned;
    Native.SetLastError(0);
    Require(Native.AdjustTokenPrivileges(systemToken,false,ref change,(uint)Marshal.SizeOf(typeof(Native.TokenPrivileges)),out prior,out returned)
       && Marshal.GetLastWin32Error()==0,"privilege_enable");
    previous.Add(prior);
   }
   int target=session;Require(Native.SetTokenInformation(token,12,ref target,4),"set_qualified_session");
   job=Native.CreateJobObject(IntPtr.Zero,null);Require(job!=IntPtr.Zero,"job_create");
   var limit=new Native.ExtendedLimit();limit.Basic.Flags=0x00002000; // KILL_ON_JOB_CLOSE. Descendant compilers remain in this job; no active-process limit.
   Require(Native.SetInformationJobObject(job,9,ref limit,(uint)Marshal.SizeOf(typeof(Native.ExtendedLimit))),"job_limits");
   IntPtr size=IntPtr.Zero;Native.InitializeProcThreadAttributeList(IntPtr.Zero,1,0,ref size);
   Require(size.ToInt64()>0 && size.ToInt64()<=65536,"job_attribute_size");
   attributes=Marshal.AllocHGlobal(size);Require(Native.InitializeProcThreadAttributeList(attributes,1,0,ref size),"job_attribute_init");
   jobValue=Marshal.AllocHGlobal(IntPtr.Size);Marshal.WriteIntPtr(jobValue,job);
   Require(Native.UpdateProcThreadAttribute(attributes,0,(IntPtr)0x0002000d,jobValue,(IntPtr)IntPtr.Size,IntPtr.Zero,IntPtr.Zero),"job_attribute");
  }
  public void CreateSuspended(LaunchSettings settings) {
   Require(settings.Application==EXE && settings.Source==source && settings.Session==session && !settings.InheritHandles
     && !settings.UseStandardHandles && settings.Suspended && settings.JobAtCreation,"fixed_launch_settings");
   var startup=new Native.StartupInfoEx();startup.Info.Size=Marshal.SizeOf(typeof(Native.StartupInfoEx));startup.Attributes=attributes;
   // No STARTF_USESTDHANDLES. Cross-session inheritance is forbidden by CreateProcessAsUser.
   var args=new StringBuilder("\""+EXE+"\" -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \""+source+"\"");
   creationEntered=true;deadline.Start();
   Require(Native.CreateProcessAsUser(token,settings.Application,args,IntPtr.Zero,IntPtr.Zero,settings.InheritHandles,
     CREATE_SUSPENDED|CREATE_NO_WINDOW|EXTENDED_STARTUPINFO_PRESENT,IntPtr.Zero,System.IO.Path.GetDirectoryName(source),ref startup,out child),"child_create_unknown");
   // The attribute list and job handle array stay alive until creation returned.
   Require(Restore(),"privilege_restore");
  }
  public Identity Bind() {
   Require(child.Process!=IntPtr.Zero && child.Thread!=IntPtr.Zero && child.Pid>0,"child_handles");
   childIdentity=new Identity((int)child.Pid);
   Require(childIdentity.Sid=="S-1-5-18" && childIdentity.Session==session && childIdentity.Image.Equals(EXE,StringComparison.OrdinalIgnoreCase),"child_identity");
   Native.ProcessBasic basic;uint returned;Require(Native.NtQueryInformationProcess(child.Process,0,out basic,(uint)Marshal.SizeOf(typeof(Native.ProcessBasic)),out returned)==0
    && basic.Parent.ToInt64()==parentIdentity.Pid,"child_parent");
   bool inside;Require(Native.IsProcessInJob(child.Process,job,out inside)&&inside,"child_job");
   // PID/birth are pinned before the child can run. Source and executable stay held against write/delete.
   Require(sourceHeld.Hash()==sourceSha && exeHeld.Hash()==exeSha,"child_source");
   string document=identityJson.TrimEnd('}')+",\"child\":{\"pid\":"+child.Pid+",\"birth\":\""+childIdentity.Birth+"\",\"sessionId\":"+session+",\"sid\":\"S-1-5-18\"}}";
   using(var output=new FileStream(identityPath,FileMode.CreateNew,FileAccess.Write,FileShare.Read)) {
    byte[] bytes=new UTF8Encoding(false).GetBytes(document);output.Write(bytes,0,bytes.Length);output.Flush(true);
   }
   var security=new System.Security.AccessControl.FileSecurity();
   var system=new System.Security.Principal.SecurityIdentifier("S-1-5-18");
   security.SetOwner(system);security.SetAccessRuleProtection(true,false);
   security.AddAccessRule(new System.Security.AccessControl.FileSystemAccessRule(system,System.Security.AccessControl.FileSystemRights.FullControl,System.Security.AccessControl.AccessControlType.Allow));
   File.SetAccessControl(identityPath,security);
   identityHeld=new HeldFile(identityPath,FileAccess.Read,FileShare.Read);bound=true;return childIdentity;
  }
  public string SourceHash(){return sourceHeld.Hash();}
  public string ExecutableHash(){return exeHeld.Hash();}
  HeldFile identityHeld;
  public void Resume() { Require(bound,"bind_before_resume");Require(Native.ResumeThread(child.Thread)==1,"resume_refused"); }
  public bool Exited() { return Native.WaitForSingleObject(child.Process,0)==0; }
  public bool Overflow() { return resultHeld.Stream.Length>65536; }
  public bool Expired() { return deadline.ElapsedMilliseconds>=15000; }
  public int ExitCode() { uint code;Require(Native.GetExitCodeProcess(child.Process,out code),"exit_code");return checked((int)code); }
  public void Terminate() { Require(job!=IntPtr.Zero && Native.TerminateJobObject(job,0xe001),"terminate_job_unknown"); }
  public bool WaitEmpty() {
   if(job==IntPtr.Zero)return !creationEntered;
   var limit=Stopwatch.StartNew();
   do { Native.Accounting value; if(!Native.QueryInformationJobObject(job,1,out value,(uint)Marshal.SizeOf(typeof(Native.Accounting)),IntPtr.Zero)) return false;
    if(value.Active==0) return true;Thread.Sleep(20);
   } while(limit.ElapsedMilliseconds<2000);
   return false;
  }
  public bool Restore() {
   if(restored)return true;bool ok=true;
   for(int index=previous.Count-1;index>=0;index--) {
    var prior=previous[index];Native.SetLastError(0);
    if(!Native.RestoreTokenPrivileges(systemToken,false,ref prior,0,IntPtr.Zero,IntPtr.Zero)||Marshal.GetLastWin32Error()!=0)ok=false;
   }
   if(ok){previous.Clear();restored=true;}return ok;
  }
  public bool FilesUnchanged() { return bound && sourceHeld.Same() && resultHeld.Same() && exeHeld.Same() && requestHeld.Same() && parentSourceHeld.Same() && identityHeld.Same()
       && sourceHeld.Hash()==sourceSha && exeHeld.Hash()==exeSha && resultHeld.Stream.Length>0; }
  public void Fill(Receipt receipt) {
   receipt.SourceSha256=sourceSha;receipt.ExecutableSha256=exeSha;
   if(childIdentity!=null){receipt.ChildPid=childIdentity.Pid;receipt.ChildBirth=childIdentity.Birth;receipt.ChildSession=childIdentity.Session;receipt.ChildImage=childIdentity.Image;receipt.ChildSid=childIdentity.Sid;}
  }
  public void Dispose() {
   if(disposed)return;bool ok=true;
   if(attributes!=IntPtr.Zero){Native.DeleteProcThreadAttributeList(attributes);Marshal.FreeHGlobal(attributes);attributes=IntPtr.Zero;}
   if(jobValue!=IntPtr.Zero){Marshal.FreeHGlobal(jobValue);jobValue=IntPtr.Zero;}
   foreach(IntPtr handle in new IntPtr[]{child.Thread,child.Process,token,systemToken,job}) if(handle!=IntPtr.Zero && !Native.CloseHandle(handle))ok=false;
   foreach(HeldFile file in new HeldFile[]{identityHeld,requestHeld,parentSourceHeld,resultHeld,exeHeld,sourceHeld})if(file!=null)try{file.Dispose();}catch{ok=false;}
   disposed=true;if(!ok)throw new InvalidOperationException("handle_cleanup_unknown");
  }
 }
 public static class Native {
  [StructLayout(LayoutKind.Sequential)] public struct ProcessBasic {public IntPtr Reserved,Peb,Reserved2,Reserved3,Pid,Parent;}
  [DllImport("ntdll.dll")] public static extern int NtQueryInformationProcess(IntPtr process,int kind,out ProcessBasic basic,uint length,out uint returned);
  [StructLayout(LayoutKind.Sequential)] public struct Luid {public uint Low;public int High;}
  [StructLayout(LayoutKind.Sequential)] public struct TokenPrivileges {public uint Count;public Luid Luid;public uint Attributes;}
  [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] public struct StartupInfo {
   public int Size;public string Reserved,Desktop,Title;public uint X,Y,XSize,YSize,XCount,YCount,Fill,Flags;public short Show,Reserved2;public IntPtr ReservedPointer,Input,Output,Error;
  }
  [StructLayout(LayoutKind.Sequential)] public struct StartupInfoEx {public StartupInfo Info;public IntPtr Attributes;}
  [StructLayout(LayoutKind.Sequential)] public struct ProcessInfo {public IntPtr Process,Thread;public uint Pid,Tid;}
  [StructLayout(LayoutKind.Sequential)] public struct BasicLimit {public long ProcessTime,JobTime;public uint Flags;public UIntPtr MinWorkingSet,MaxWorkingSet;public uint ActiveProcessLimit;public UIntPtr Affinity;public uint Priority,Scheduling;}
  [StructLayout(LayoutKind.Sequential)] public struct IoCounters {public ulong ReadOps,WriteOps,OtherOps,ReadBytes,WriteBytes,OtherBytes;}
  [StructLayout(LayoutKind.Sequential)] public struct ExtendedLimit {public BasicLimit Basic;public IoCounters Io;public UIntPtr ProcessMemory,JobMemory,PeakProcessMemory,PeakJobMemory;}
  [StructLayout(LayoutKind.Sequential)] public struct Accounting {public long UserTime,KernelTime,PeriodUser,PeriodKernel;public uint Faults,Total,Active,Terminated;}
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool GetFileInformationByHandle(IntPtr handle,out FileIdentity value);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern IntPtr OpenProcess(uint access,bool inherit,uint pid);
  [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool GetProcessTimes(IntPtr process,out long birth,out long exit,out long kernel,out long user);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool QueryFullProcessImageName(IntPtr process,uint flags,StringBuilder image,ref uint length);
  [DllImport("advapi32.dll",SetLastError=true)] public static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
  [DllImport("advapi32.dll",SetLastError=true)] public static extern bool GetTokenInformation(IntPtr token,int kind,out int value,uint length,out uint needed);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool LookupPrivilegeValue(string system,string name,out Luid value);
  [DllImport("kernel32.dll")] public static extern void SetLastError(uint value);
  [DllImport("advapi32.dll",SetLastError=true)] public static extern bool AdjustTokenPrivileges(IntPtr token,bool disable,ref TokenPrivileges value,uint length,out TokenPrivileges prior,out uint needed);
  [DllImport("advapi32.dll",EntryPoint="AdjustTokenPrivileges",SetLastError=true)] public static extern bool RestoreTokenPrivileges(IntPtr token,bool disable,ref TokenPrivileges value,uint length,IntPtr prior,IntPtr needed);
  [DllImport("advapi32.dll",SetLastError=true)] public static extern bool DuplicateTokenEx(IntPtr token,uint access,IntPtr attributes,int level,int type,out IntPtr duplicate);
  [DllImport("advapi32.dll",SetLastError=true)] public static extern bool SetTokenInformation(IntPtr token,int kind,ref int value,uint length);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern IntPtr CreateJobObject(IntPtr attributes,string name);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool SetInformationJobObject(IntPtr job,int kind,ref ExtendedLimit value,uint length);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool QueryInformationJobObject(IntPtr job,int kind,out Accounting value,uint length,IntPtr needed);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool InitializeProcThreadAttributeList(IntPtr list,int count,int flags,ref IntPtr size);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr attribute,IntPtr value,IntPtr size,IntPtr previous,IntPtr needed);
  [DllImport("kernel32.dll")] public static extern void DeleteProcThreadAttributeList(IntPtr list);
  [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern bool CreateProcessAsUser(IntPtr token,string executable,StringBuilder command,IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,string directory,ref StartupInfoEx startup,out ProcessInfo process);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool IsProcessInJob(IntPtr process,IntPtr job,out bool inside);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern uint ResumeThread(IntPtr thread);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool GetExitCodeProcess(IntPtr process,out uint code);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool TerminateJobObject(IntPtr job,uint code);
  [DllImport("kernel32.dll",SetLastError=true)] public static extern bool CloseHandle(IntPtr handle);
 }
}
