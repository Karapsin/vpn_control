// Inert Win32 API boundary. It allocates no process, job, token or native handle.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
public static class InertCompiler {
 public static string Case="", Calls="", Exe="", Directory="", Declarations="";
 public static int ParentPid, ChildPid=4242;
 public static bool Expired=false, AttributesAlive=false, JobClosed=false, Resumed=false,Terminated=false;
 public static byte[] Output;
 static IntPtr attribute,jobValue;
 static bool limits=false;
 public static void Reset(string scenario){Case=scenario;Calls="";Declarations="";Expired=false;AttributesAlive=false;JobClosed=false;Resumed=false;Terminated=false;limits=false;attribute=jobValue=IntPtr.Zero;}
 static void Hit(string name){Calls+=name+",";}
 public static IntPtr CreateJobObjectW(IntPtr ignored,string name){Hit("job");return (IntPtr)101;}
 public static bool SetInformationJobObject(IntPtr job,int kind,IntPtr value,uint size){Hit("limits");limits=job==(IntPtr)101&&kind==9&&Marshal.ReadInt32(value,16)==0x2000;return limits;}
 public static bool InitializeProcThreadAttributeList(IntPtr list,int count,uint flags,ref IntPtr size){
  if(list==IntPtr.Zero){size=(IntPtr)64;return false;}Hit("attributes-init");attribute=list;AttributesAlive=Case!="attribute-init";return AttributesAlive;
 }
 public static bool UpdateProcThreadAttribute(IntPtr list,uint flags,IntPtr kind,IntPtr value,IntPtr size,IntPtr previous,IntPtr needed){
  Hit("job-attribute");if(list!=attribute||!AttributesAlive||kind!=(IntPtr)0x2000d||size!=(IntPtr)IntPtr.Size||Marshal.ReadIntPtr(value)!=(IntPtr)101)throw new Exception("wrong_job_attribute");
  jobValue=value;return Case!="attribute-update";
 }
 public static void DeleteProcThreadAttributeList(IntPtr list){
  Hit("attributes-delete");if(list!=attribute||!AttributesAlive||JobClosed||(jobValue!=IntPtr.Zero&&Marshal.ReadIntPtr(jobValue)!=(IntPtr)101))throw new Exception("attribute_lifetime");AttributesAlive=false;
 }
 public static bool CreateProcessW(string exe,StringBuilder command,IntPtr pa,IntPtr ta,bool inherit,uint flags,IntPtr environment,string directory,IntPtr si,IntPtr pi){
  Hit("create");int plain=IntPtr.Size==8?104:68;
  if(!limits||!AttributesAlive||jobValue==IntPtr.Zero||Marshal.ReadIntPtr(jobValue)!=(IntPtr)101||Marshal.ReadIntPtr(si,plain)!=attribute||Marshal.ReadInt32(si)!=plain+IntPtr.Size||inherit||flags!=0x08080004||Marshal.ReadInt32(si,IntPtr.Size==8?60:44)!=0||exe!=Exe)throw new Exception("unsafe_unowned_create");
  if(Case=="created-late")Expired=true;
  if(Case=="create-unknown")return false; // Outcome stays UNKNOWN even with a later job0 observation.
  Marshal.WriteIntPtr(pi,0,(IntPtr)201);Marshal.WriteIntPtr(pi,IntPtr.Size,(IntPtr)202);Marshal.WriteInt32(pi,IntPtr.Size*2,ChildPid);return true;
 }
 public static bool QueryFullProcessImageNameW(IntPtr process,uint flags,StringBuilder image,ref uint length){
  Hit("image-query");
  if(process!=(IntPtr)201||flags!=0||image.Capacity!=32768||length!=(uint)image.Capacity||Resumed)
   throw new Exception("identity_query_not_bound_to_suspended_handle");
  if(Case=="image-query-failed")return false;
  string value=Case=="wrong-handle-image"?@"C:\Other\powershell.exe":Case=="empty-handle-image"?"":Exe;
  image.Append(value);
  length=Case=="image-length-overflow"?(uint)image.Capacity:(uint)value.Length;
  if(Case=="image-length-mismatch")length++;
  return true;
 }
 public static bool IsProcessInJob(IntPtr process,IntPtr job,ref bool inside){Hit("job-bound");if(Case=="bound-late")Expired=true;inside=Case!="job-binding";return true;}
 public static uint ResumeThread(IntPtr thread){Hit("resume");if(Case=="resume-refused")return 0xffffffff;Resumed=true;File.WriteAllBytes(Path.Combine(Directory,"launcher.dll"),Output);return 1;}
 public static uint WaitForSingleObject(IntPtr process,uint milliseconds){Hit("exit");if(Resumed&&Case=="exited-expired")Expired=true;return Resumed||Terminated?0u:258u;}
 public static bool GetExitCodeProcess(IntPtr process,ref uint code){Hit("code");code=0;return true;}
 public static bool TerminateProcess(IntPtr process,uint code){Hit("terminate-process");Terminated=true;return true;}
 public static bool TerminateJobObject(IntPtr job,uint code){Hit("terminate-job");Terminated=true;return true;}
 public static bool QueryInformationJobObject(IntPtr job,int kind,IntPtr account,uint size,IntPtr needed){Hit("job0");if(Case=="cleanup-unknown")return false;Marshal.WriteInt32(account,40,0);return true;}
 public static bool CloseHandle(IntPtr handle){Hit("close-"+handle);if(handle==(IntPtr)101){if(AttributesAlive)throw new Exception("job_closed_before_attributes");JobClosed=true;}if(Case=="cleanup-expired")Expired=true;return Case!="handle-close";}
}
public sealed class InertCompilerClock { public long ElapsedMilliseconds {get{return InertCompiler.Expired?15000:1;}} }
// Reflection.Emit is the OS declaration boundary too. These builders record the
// real export declarations but never define a DllImport or load a native library.
public static class InertAppDomain {
 public static InertDomain CurrentDomain {get{return new InertDomain();}}
}
public sealed class InertDomain {
 public InertAssembly DefineDynamicAssembly(System.Reflection.AssemblyName name,System.Reflection.Emit.AssemblyBuilderAccess access){return new InertAssembly();}
}
public sealed class InertAssembly {
 public InertModule DefineDynamicModule(string name){return new InertModule();}
}
public sealed class InertModule {
 public InertTypeBuilder DefineType(string name,System.Reflection.TypeAttributes flags){return new InertTypeBuilder();}
}
public sealed class InertTypeBuilder {
 public InertMethodBuilder DefinePInvokeMethod(string name,string dll,System.Reflection.MethodAttributes attributes,System.Reflection.CallingConventions managed,Type result,Type[] arguments,CallingConvention native,CharSet charset){
  InertCompiler.Declarations+=name+",";return new InertMethodBuilder();
 }
 public Type CreateType(){return typeof(InertCompiler);}
}
public sealed class InertMethodBuilder {
 public void SetImplementationFlags(System.Reflection.MethodImplAttributes flags){}
}
