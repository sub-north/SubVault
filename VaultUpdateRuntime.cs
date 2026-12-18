using System;
using System.IO;
using System.Reflection;
using System.Diagnostics;

using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class VaultUpdateRuntime {
 internal static readonly string Owner="", Repository=""; internal static readonly long RepositoryId=0;
 // No feed is configured in this source distribution.
 internal static readonly string PublicKey=""; internal static readonly string HelperSha256="";
 internal static bool IsConfigured { get { return RepositoryId>0 && !String.IsNullOrEmpty(Owner) && !String.IsNullOrEmpty(Repository) && !String.IsNullOrEmpty(PublicKey); } }
 internal static Version Version { get { var v=Assembly.GetExecutingAssembly().GetName().Version; return new Version(v.Major,v.Minor,Math.Max(0,v.Build)); } }
 internal const string AppMutex="Local\\SubVaultPublicNativeRelease";
 internal const string UpdateMutex="Local\\SubVaultPublicReleaseWorker";
 internal static string Local {get{return Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);}}
 internal static string Shared {get{return Path.Combine(Local,"SubVaultPublic");}}
 internal static string Programs {get{return Path.Combine(Shared,"Programs");}}
 internal static string AppPath {get{return Path.Combine(Programs,"SubVault","SubVault.exe");}}
 internal static string WorkerPath {get{return Path.Combine(Programs,"SubVaultUpdater","SubVaultUpdater.exe");}}
 internal static string State {get{return Path.Combine(Local,"SubVaultPublic","Updates");}}
 internal static void RequirePlain(string p,bool isDirectory){
  var a=File.GetAttributes(p);
  if((a&FileAttributes.ReparsePoint)!=0||((a&FileAttributes.Directory)!=0)!=isDirectory)throw new IOException("Unexpected update path.");
 }
 internal static bool VerifyOpenHelper(FileStream stream){
  if(!System.Text.RegularExpressions.Regex.IsMatch(HelperSha256,@"\A[A-Fa-f0-9]{64}\z")||stream.Length>16*1024*1024)return false;
  using(var sha=SHA256.Create())
   return String.Equals(BitConverter.ToString(sha.ComputeHash(stream)).Replace("-",""),HelperSha256,StringComparison.OrdinalIgnoreCase);
 }
 static FileStream OpenHelper(){
  RequirePlain(Programs,true);RequirePlain(Path.GetDirectoryName(WorkerPath),true);RequirePlain(WorkerPath,false);
  return new FileStream(WorkerPath,FileMode.Open,FileAccess.Read,FileShare.Read);
 }
 internal static bool VerifyHelper(){
  try{ using(var stream=OpenHelper())return VerifyOpenHelper(stream); }catch{return false;}
 }
 static Process StartVerifiedWorker(string args){
  using(var stream=OpenHelper()){
   if(!VerifyOpenHelper(stream))throw new IOException("Update helper verification failed.");
   return Process.Start(new ProcessStartInfo(WorkerPath,args){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Path.GetDirectoryName(WorkerPath)});
  }
 }
 internal static bool HasPendingJournal(){return File.Exists(Path.Combine(Programs,".subvault-update-pending"));}
 internal static int RecoverPending(){
  if(!VerifyHelper())return 3;
  using(var proc=StartVerifiedWorker(""))
   return proc==null?3:0;
 }
 internal static void EnsureState(){
  RequirePlain(Shared,true);RequirePlain(Programs,true);
  if(!Directory.Exists(State)){
   if(File.Exists(State))throw new IOException("Invalid update state path.");
   Directory.CreateDirectory(State);
  }
  RequirePlain(State,true);
 }
 internal static void ClearPendingPackage(){
  if(!Directory.Exists(State)){
   if(File.Exists(State))throw new IOException("Invalid update state path.");
   return;
  }
  RequirePlain(State,true);
  foreach(string name in new[]{"next.zip","next.manifest"}){
   string p=Path.Combine(State,name);
   if(File.Exists(p)){RequirePlain(p,false);File.Delete(p);}
  }
 }
 internal static Task<bool> CheckAsync(Form owner,Action quit){
  if(!IsConfigured||HasPendingJournal()||!String.Equals(Application.ExecutablePath,AppPath,StringComparison.OrdinalIgnoreCase)||!VerifyHelper())return Task.FromResult(false);
  VaultGitHubFeed feed;
  try{
   RequirePlain(Shared,true);RequirePlain(Programs,true);
   RequirePlain(Path.GetDirectoryName(AppPath),true);RequirePlain(AppPath,false);
   RequirePlain(Path.GetDirectoryName(WorkerPath),true);RequirePlain(WorkerPath,false);
   feed=new VaultGitHubFeed(Owner,Repository,RepositoryId,PublicKey);
  }catch{return Task.FromResult(false);}
  byte[] envelope=null;
  return VaultUpdateConsent.AtStartupAsync(owner,()=>Task.Run(()=>{
   envelope=feed.FetchEnvelope();
   return VaultUpdateFeed.ReadEnvelope(envelope,PublicKey,Version);
  }),async release=>{
   string incoming=Path.Combine(State,"next.zip"), metadata=Path.Combine(State,"next.manifest");
   if(HasPendingJournal())throw new IOException("Previous update requires recovery.");
   EnsureState();
   ClearPendingPackage();
   bool zipOwned=false, manifestOwned=false, handedOff=false;
   try{
    using(var st=new FileStream(incoming,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)){
     zipOwned=true;await feed.FetchAsync(release,st);
    }
    using(var file=new FileStream(metadata,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
     manifestOwned=true;file.Write(envelope,0,envelope.Length);file.Flush(true);
    }
    var proc=StartVerifiedWorker("--apply");
    if(proc==null)throw new IOException("The update helper could not start.");
    proc.Dispose();handedOff=true;
   }finally{
    if(!handedOff){if(manifestOwned)File.Delete(metadata);if(zipOwned)File.Delete(incoming);}
   }
   quit();
  },null);
 }
}
