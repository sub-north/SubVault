using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Diagnostics;
using System.Threading;
using System.Collections.Generic;
using System.Security.Cryptography;

internal static class VaultUpdateWorker {
 const string App="SubVault",Stage="SubVault.UpdateStage",Rollback="SubVault.UpdatePrevious",Retired="SubVault.UpdateRetired";
 static bool Under(string s,string root){return s.StartsWith(root+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase);}
 internal static void Extract(Stream input,string output){
  var files=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
  long bytes=0;int entries=0;
  using(var zip=new ZipArchive(input,ZipArchiveMode.Read,true)){
   foreach(var entry in zip.Entries){
    var name=entry.FullName;
    if(++entries>1024||name.Length>200||name.Contains("\\")||
       !System.Text.RegularExpressions.Regex.IsMatch(name,@"\A[A-Za-z0-9_.@/-]+\z"))throw new IOException("Invalid update path.");
    foreach(var part in name.Split('/'))if(part.Length==0||part=="."||part==".."||part.EndsWith(".",StringComparison.Ordinal)||
       System.Text.RegularExpressions.Regex.IsMatch(part,@"\A(?:con|aux|prn|nul|com[0-9]|lpt[0-9])(?:\.|\z)",System.Text.RegularExpressions.RegexOptions.IgnoreCase))throw new IOException("Invalid file in update package.");
    if(name!="SubVault.exe"&&name!="WebView2Loader.dll"&&name!="Microsoft.Web.WebView2.Core.dll"&&name!="Microsoft.Web.WebView2.WinForms.dll"&&!name.StartsWith("site/",StringComparison.Ordinal))throw new IOException("Unexpected update entry.");
    string path=Path.GetFullPath(Path.Combine(output,name));
    if(!Under(path,output)||!files.Add(name))throw new IOException("Duplicate or escaped update entry.");
    Directory.CreateDirectory(Path.GetDirectoryName(path));
    using(var src=entry.Open())using(var dst=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
     var buf=new byte[65536];
     for(int n;(n=src.Read(buf,0,buf.Length))!=0;){bytes+=n;if(bytes>200L*1024*1024)throw new IOException("Expanded update too large.");dst.Write(buf,0,n);}
     dst.Flush(true);
    }
   }
  }
  foreach(string required in new[]{"SubVault.exe","site/index.html","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll"})
   if(!files.Contains(required))throw new IOException("Missing update application file.");
 }
 static bool Acquire(Mutex mutex,int ms){try{return mutex.WaitOne(ms);}catch(AbandonedMutexException){return true;}}
 static int Main(string[] args){
  bool apply=args.Length==1&&args[0]=="--apply";
  if(!VaultUpdateRuntime.IsConfigured||(args.Length!=0&&!apply))return 2;
  if(!String.Equals(Assembly.GetEntryAssembly().Location,VaultUpdateRuntime.WorkerPath,StringComparison.OrdinalIgnoreCase))return 2;
  using(var worker=new Mutex(false,VaultUpdateRuntime.UpdateMutex)){
   if(!Acquire(worker,0))return 2;
   try{return Apply(apply);}
   catch {
    // On failed update resume the existing installation only after recovery removed the journal.
    if(apply&&!File.Exists(Path.Combine(VaultUpdateRuntime.Programs,".subvault-update-pending")))TryLaunch();
    return 1;
   }
   finally{worker.ReleaseMutex();}
  }
 }
 static void TryLaunch(){
  try{
   var app=VaultUpdateRuntime.AppPath;
   VaultUpdateRuntime.RequirePlain(VaultUpdateRuntime.Shared,true);VaultUpdateRuntime.RequirePlain(VaultUpdateRuntime.Programs,true);
   VaultUpdateRuntime.RequirePlain(Path.GetDirectoryName(app),true);VaultUpdateRuntime.RequirePlain(app,false);
   Process.Start(new ProcessStartInfo(app){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(app)});
  }catch{}
 }
 static byte[] ReadSmall(string path,int max){
  VaultUpdateRuntime.RequirePlain(path,false);
  using(var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
   if(file.Length>max)throw new IOException("Invalid update envelope.");
   var data=new byte[(int)file.Length];
   int offset=0;
   while(offset<data.Length){
    int n=file.Read(data,offset,data.Length-offset);
    if(n<=0)throw new IOException("Incomplete update envelope.");
    offset+=n;
   }
   return data;
  }
 }
 static void Probe(string candidate,string workingDirectory){
  VaultUpdateRuntime.RequirePlain(workingDirectory,true);
  string temp=Path.Combine(Path.GetTempPath(),"SubVaultUpdateProbe-"+Guid.NewGuid().ToString("N"));
  Directory.CreateDirectory(temp);
  try{
   VaultUpdateRuntime.RequirePlain(temp,true);
   var start=new ProcessStartInfo(candidate,"--update-health"){
    UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=workingDirectory};
   start.EnvironmentVariables["TEMP"]=temp;
   start.EnvironmentVariables["TMP"]=temp;
   using(var probe=Process.Start(start)){
    if(probe==null)throw new IOException("Disposable startup health check did not launch.");
    if(!probe.WaitForExit(30000)){probe.Kill();probe.WaitForExit(5000);throw new IOException("Disposable startup health check timed out.");}
    if(probe.ExitCode!=0)throw new IOException("Disposable startup health check failed.");
   }
  }finally{
   for(int attempt=0;attempt<5;attempt++){
    try{
     if(!Directory.Exists(temp))break;
     VaultUpdateApply.PlainTree(new DirectoryInfo(temp));Directory.Delete(temp,true);break;
    }catch{Thread.Sleep(100);}
   }
  }
 }
 static void DiscardTree(string root,string exactLeaf){
  if(exactLeaf!=Stage&&exactLeaf!=Retired)throw new IOException("Invalid cleanup target.");
  string target=Path.GetFullPath(Path.Combine(root,exactLeaf));
  if(!Under(target,root)||!String.Equals(Path.GetFileName(target),exactLeaf,StringComparison.Ordinal))throw new IOException("Invalid cleanup target.");
  if(!Directory.Exists(target))return;
  VaultUpdateApply.PlainTree(new DirectoryInfo(target));
  Directory.Delete(target,true);
 }
 static int Apply(bool approved){
  string root=VaultUpdateRuntime.Programs, stage=Path.Combine(root,Stage), app=VaultUpdateRuntime.AppPath;
  string state=VaultUpdateRuntime.State, payload=Path.Combine(state,"next.zip"), envelope=Path.Combine(state,"next.manifest");
  VaultUpdateRuntime.RequirePlain(VaultUpdateRuntime.Local,true);VaultUpdateRuntime.RequirePlain(VaultUpdateRuntime.Shared,true);
  VaultUpdateRuntime.RequirePlain(root,true);if(approved)VaultUpdateRuntime.RequirePlain(state,true);
  using(var life=new Mutex(false,VaultUpdateRuntime.AppMutex)){
   if(!Acquire(life,30000))throw new IOException("Vault is still running.");
   try{
    bool recovering=VaultUpdateRuntime.HasPendingJournal();
    VaultUpdateApply.Recover(root,App,Stage,Rollback);
    string previous=Path.Combine(root,Rollback), retired=Path.Combine(root,Retired);
    if(Directory.Exists(retired)&&!Directory.Exists(previous)){
     VaultUpdateRuntime.RequirePlain(retired,true);Directory.Move(retired,previous);
    }
    if(recovering){DiscardTree(root,Stage);DiscardTree(root,Retired);if(Directory.Exists(state))VaultUpdateRuntime.ClearPendingPackage();}
    VaultUpdateRuntime.RequirePlain(Path.GetDirectoryName(app),true);VaultUpdateRuntime.RequirePlain(app,false);
    if(approved){
    VaultUpdateRuntime.RequirePlain(payload,false);
    var installed=AssemblyName.GetAssemblyName(app).Version;
    var manifest=VaultUpdateFeed.ReadEnvelope(ReadSmall(envelope,2048),VaultUpdateRuntime.PublicKey,new Version(installed.Major,installed.Minor,Math.Max(0,installed.Build)));
    DiscardTree(root,Stage);
    DiscardTree(root,Retired);
    Directory.CreateDirectory(stage);VaultUpdateRuntime.RequirePlain(stage,true);
    using(var bin=new FileStream(payload,FileMode.Open,FileAccess.Read,FileShare.Read)){
     manifest.VerifyPackage(bin);bin.Position=0;Extract(bin,stage);
    }
    var candidate=Path.Combine(stage,"SubVault.exe");
    var v=AssemblyName.GetAssemblyName(candidate).Version;
    if(new Version(v.Major,v.Minor,v.Build)!=manifest.Version)throw new IOException("Signed and packaged versions differ.");
    Probe(candidate,stage);
    if(Directory.Exists(previous)){
     VaultUpdateRuntime.RequirePlain(previous,true);Directory.Move(previous,retired);
    }
    VaultUpdateApply.Swap(root,App,Stage,Rollback,()=>{
     var live=AssemblyName.GetAssemblyName(app).Version;
     if(live!=v)throw new IOException("Updated application failed verification.");
    });
    DiscardTree(root,Retired);VaultUpdateRuntime.ClearPendingPackage();
    }
   }catch{
    if(approved&&!VaultUpdateRuntime.HasPendingJournal()){
     var prev=Path.Combine(root,Rollback);var prior=Path.Combine(root,Retired);
     if(Directory.Exists(prior)&&!Directory.Exists(prev)){VaultUpdateRuntime.RequirePlain(prior,true);Directory.Move(prior,prev);}
     DiscardTree(root,Stage);DiscardTree(root,Retired);VaultUpdateRuntime.ClearPendingPackage();
    }
    throw;
   }finally{life.ReleaseMutex();}
   Process.Start(new ProcessStartInfo(app){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(app)});
  }
  return 0;
 }
}
