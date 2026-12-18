using System;
using System.IO;
using System.Text.RegularExpressions;

internal static class VaultUpdateApply {
 static string Leaf(string root,string n){
  if(String.IsNullOrEmpty(n)||n=="."||n==".."||n.Length>128||
     n.IndexOfAny(new[]{'\\','/',':'})>=0||n.IndexOfAny(Path.GetInvalidFileNameChars())>=0||
     n.EndsWith(".",StringComparison.Ordinal)||n.EndsWith(" ",StringComparison.Ordinal)||
     Regex.IsMatch(n,@"\A(?:con|aux|prn|nul|com[0-9]|lpt[0-9])(?:\.|\z)",RegexOptions.IgnoreCase))throw new IOException("Not a direct child.");
  return Path.Combine(root,n);
 }
 static void Plain(DirectoryInfo d){
  if(!d.Exists||(d.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException("Invalid app folder.");
 }
 internal static void PlainTree(DirectoryInfo d){
  Plain(d);
  foreach(var item in d.EnumerateFileSystemInfos()){
   if((item.Attributes&FileAttributes.ReparsePoint)!=0)throw new IOException("Redirected application tree.");
   var child=item as DirectoryInfo;if(child!=null)PlainTree(child);
  }
 }
 static void RecoverCore(string app,string stage,string rollback,string marker){
  if(!File.Exists(marker))return;
  if((File.GetAttributes(marker)&FileAttributes.ReparsePoint)!=0)throw new IOException("Invalid update journal.");
  if(Directory.Exists(rollback)){
   Plain(new DirectoryInfo(rollback));
   if(Directory.Exists(app)){
    Plain(new DirectoryInfo(app));
    if(Directory.Exists(stage))throw new IOException("Unexpected third application tree.");
    Directory.Move(app,stage);
   }
   Directory.Move(rollback,app);
  }
  if(!Directory.Exists(app))throw new IOException("Original application directory unavailable.");
  File.Delete(marker);
 }
 static string[] Paths(string root,string appName,string stageName,string rollbackName){
  root=Path.GetFullPath(root);
  for(var d=new DirectoryInfo(root);d!=null;d=d.Parent)Plain(d);
  string a=Leaf(root,appName),s=Leaf(root,stageName),b=Leaf(root,rollbackName);
  var names=new System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase){a,s,b};
  string marker=Path.Combine(root,".subvault-update-pending");
  if(names.Count!=3||names.Contains(marker))throw new IOException("Update paths collide.");
  return new[]{a,s,b,marker};
 }
 internal static void Recover(string root,string appName,string stageName,string rollbackName){
  var p=Paths(root,appName,stageName,rollbackName);
  RecoverCore(p[0],p[1],p[2],p[3]);
 }
 // Stage is an already authenticated tree; stable launcher must hold its own exclusive lifecycle lock.
 internal static void Swap(string root,string appName,string stageName,string rollbackName,Action healthCheck){
  if(healthCheck==null)throw new ArgumentNullException("healthCheck");
  var p=Paths(root,appName,stageName,rollbackName);
  string app=p[0],stage=p[1],rollback=p[2],marker=p[3];
  if(File.Exists(marker)||Directory.Exists(rollback)||File.Exists(rollback))throw new IOException("Recover or archive the prior update first.");
  PlainTree(new DirectoryInfo(app));PlainTree(new DirectoryInfo(stage));
  if(!File.Exists(Path.Combine(app,"SubVault.exe"))||!File.Exists(Path.Combine(stage,"SubVault.exe")))
   throw new IOException("Application executable missing.");
  using(var journal=new FileStream(marker,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
   journal.WriteByte(1);journal.Flush(true);
  }
  try{
   Directory.Move(app,rollback);
   Directory.Move(stage,app);
   healthCheck();
   File.Delete(marker);
  }catch{
   RecoverCore(app,stage,rollback,marker);
   throw;
  }
 }
}
