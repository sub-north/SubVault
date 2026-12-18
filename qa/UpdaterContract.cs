using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

// Synthetic-only checks for the updater contract: parsing, verification
// failures, path handling, staging/rollback and archive extraction.
class UpdaterContract {
 static void Need(bool ok,string name){if(!ok)throw new Exception(name);}
 static void Reject(Action action,string name){
  try{action();}catch(InvalidDataException){return;}
  throw new Exception(name);
 }
 static void RejectIo(Action action,string name){
  try{action();}catch(IOException){return;}
  throw new Exception(name);
 }
 static string Sha(byte[] data){
  using(var sha=SHA256.Create())
   return BitConverter.ToString(sha.ComputeHash(data)).Replace("-","").ToLowerInvariant();
 }
 static byte[] Doc(string version,long bytes,string hash){
  return Encoding.ASCII.GetBytes("SubVault/win-x64/stable/v1\n"+version+"\n"+bytes+"\n"+hash+"\n");
 }
 static string Envelope(byte[] doc,byte[] sig){
  return Convert.ToBase64String(doc)+"\n"+Convert.ToBase64String(sig)+"\n";
 }
 static byte[] Sign(RSACryptoServiceProvider rsa,byte[] doc){
  return rsa.SignData(doc,CryptoConfig.MapNameToOID("SHA256"));
 }
 static Dictionary<string,object> Asset(string name,long id){
  return new Dictionary<string,object>{{"name",name},{"id",id}};
 }
 static Dictionary<string,object> Release(bool draft,bool prerelease,params Dictionary<string,object>[] assets){
  var list=new ArrayList();foreach(var a in assets)list.Add(a);
  return new Dictionary<string,object>{{"draft",draft},{"prerelease",prerelease},{"assets",list}};
 }
 static byte[] Zip(params string[] names){
  using(var ms=new MemoryStream()){
   using(var zip=new ZipArchive(ms,ZipArchiveMode.Create,true)){
    foreach(string name in names){
     var entry=zip.CreateEntry(name);
     using(var w=new StreamWriter(entry.Open()))w.Write("synthetic "+name);
    }
   }
   return ms.ToArray();
  }
 }
 static readonly string[] Required={
  "SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html"
 };
 static byte[] RequiredZip(){return Zip("SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html","site/assets/app.js");}
 static void Clean(string dir){
  try{if(Directory.Exists(dir))Directory.Delete(dir,true);}catch{}
 }
 static int Main(){
  string root=Path.Combine(Path.GetTempPath(),"subvault-updater-qa-"+Guid.NewGuid().ToString("N"));
  Directory.CreateDirectory(root);
  try{
   byte[] pkg=Encoding.ASCII.GetBytes("disposable update bytes only");
   string hash=Sha(pkg);
   byte[] doc=Doc("1.2.1",pkg.Length,hash);
   byte[] envelopeRaw=Encoding.ASCII.GetBytes("");
   var rsa=new RSACryptoServiceProvider(3072);
   rsa.PersistKeyInCsp=false;
   try{
    string pub=rsa.ToXmlString(false);
    byte[] sig=Sign(rsa,doc);
    envelopeRaw=Encoding.ASCII.GetBytes(Envelope(doc,sig));
    var version=new Version(1,2,0);

    // Manifest parsing and hash checks.
    var manifest=VaultUpdateManifest.Read(doc,sig,pub,version);
    Need(manifest.Version==new Version(1,2,1)&&manifest.Bytes==pkg.Length,"manifest fields");
    manifest.VerifyPackage(new MemoryStream(pkg));
    byte[] changed=(byte[])pkg.Clone();changed[0]^=1;
    Reject(()=>manifest.VerifyPackage(new MemoryStream(changed)),"package tamper");
    Reject(()=>manifest.VerifyPackage(new MemoryStream(pkg,0,pkg.Length-1)),"package length");
    Reject(()=>manifest.VerifyPackage(new MemoryStream()),"empty package");
    var shifted=new MemoryStream(pkg);shifted.ReadByte();
    Reject(()=>manifest.VerifyPackage(shifted),"package position");

    // Signature, key and metadata failures.
    Reject(()=>VaultUpdateManifest.Read(doc,new byte[sig.Length],pub,version),"zero signature");
    byte[] badSig=(byte[])sig.Clone();badSig[badSig.Length-1]^=1;
    Reject(()=>VaultUpdateManifest.Read(doc,badSig,pub,version),"mutated signature");
    Reject(()=>VaultUpdateManifest.Read(doc,new byte[255],pub,version),"short signature");
    Reject(()=>VaultUpdateManifest.Read(doc,new byte[513],pub,version),"long signature");
    byte[] shiftedDoc=(byte[])doc.Clone();shiftedDoc[0]^=1;
    Reject(()=>VaultUpdateManifest.Read(shiftedDoc,sig,pub,version),"mutated manifest");
    Reject(()=>VaultUpdateManifest.Read(null,sig,pub,version),"null manifest");
    Reject(()=>VaultUpdateManifest.Read(doc,null,pub,version),"null signature");
    Reject(()=>VaultUpdateManifest.Read(doc,sig,null,version),"null key");
    Reject(()=>VaultUpdateManifest.Read(doc,sig,"",version),"empty key");
    Reject(()=>VaultUpdateManifest.Read(new byte[513],sig,pub,version),"oversized manifest");
    using(var weak=new RSACryptoServiceProvider(1024)){
     weak.PersistKeyInCsp=false;
     byte[] weakDoc=Doc("1.2.1",pkg.Length,hash);
     byte[] weakSig=Sign(weak,weakDoc);
     Reject(()=>VaultUpdateManifest.Read(weakDoc,weakSig,weak.ToXmlString(false),version),"weak key");
    }
    foreach(string bad in new[]{
     "SubVault/win-x64/stable/v2\n1.2.1\n"+pkg.Length+"\n"+hash+"\n",
     "SubVault/win-x64/stable/v1\r\n1.2.1\n"+pkg.Length+"\n"+hash+"\n",
     "SubVault/win-x64/stable/v1\n1.2.1\n"+pkg.Length+"\n"+hash,
     "SubVault/win-x64/stable/v1\n1.2.1\n0"+pkg.Length+"\n"+hash+"\n",
     "SubVault/win-x64/stable/v1\n01.2.1\n"+pkg.Length+"\n"+hash+"\n",
     "SubVault/win-x64/stable/v1\n1.2.1.0\n"+pkg.Length+"\n"+hash+"\n",
     "SubVault/win-x64/stable/v1\n1.2\n"+pkg.Length+"\n"+hash+"\n",
     "SubVault/win-x64/stable/v1\n1.2.1\n"+pkg.Length+"\n"+hash.ToUpperInvariant()+"\n",
     "SubVault/win-x64/stable/v1\n1.2.1\n0\n"+hash+"\n",
     "SubVault/win-x64/stable/v1\n1.2.1\n"+(150L*1024*1024+1)+"\n"+hash+"\n",
     "SubVault/win-x64/stable/v1\n1.2.1\n"+pkg.Length+"\n"+hash.Substring(1)+"\n",
     "SubVault/win-x64/stable/v1\n1.2.1\n"+pkg.Length+"\n"+hash+"\n\n"
    }){
     byte[] badDoc=Encoding.ASCII.GetBytes(bad);
     byte[] badDocSig=Sign(rsa,badDoc);
     Reject(()=>VaultUpdateManifest.Read(badDoc,badDocSig,pub,version),"malformed signed document");
    }
    foreach(string old in new[]{"1.2.0","1.2.1","1.1.9"}){
     byte[] oldDoc=Doc(old,pkg.Length,hash);
     byte[] oldSig=Sign(rsa,oldDoc);
     Reject(()=>VaultUpdateManifest.Read(oldDoc,oldSig,pub,new Version(1,2,1)),"not newer");
    }

    // Envelope parsing.
    byte[] sigForEnvelope=Sign(rsa,doc);
    string goodEnv=Envelope(doc,sigForEnvelope);
    var envParsed=VaultUpdateFeed.ReadEnvelope(Encoding.ASCII.GetBytes(goodEnv),pub,version);
    Need(envParsed.Version==manifest.Version,"envelope parse");
    var crlfParsed=VaultUpdateFeed.ReadEnvelope(Encoding.ASCII.GetBytes(goodEnv.Replace("\n","\r\n")),pub,version);
    Need(crlfParsed.Version==manifest.Version,"CRLF envelope parse");
    foreach(string badEnv in new[]{
     goodEnv.TrimEnd('\n'),
     goodEnv+"\n",
     goodEnv.Replace("\n","\n\r"),
     "\n"+goodEnv,
     goodEnv.Replace(Convert.ToBase64String(doc),Convert.ToBase64String(doc).Substring(1)),
     goodEnv.Replace(Convert.ToBase64String(doc),"!"+Convert.ToBase64String(doc).Substring(1)),
     " \n"+goodEnv.Substring(goodEnv.IndexOf('\n')+1),
     goodEnv.Substring(0,goodEnv.IndexOf('\n')+1)+" \n",
     new string('A',2049)
    }){
     Reject(()=>VaultUpdateFeed.ReadEnvelope(Encoding.ASCII.GetBytes(badEnv),pub,version),"malformed envelope");
    }
    Reject(()=>VaultUpdateFeed.ReadEnvelope(null,pub,version),"null envelope");
    Reject(()=>VaultUpdateFeed.ReadEnvelope(Encoding.ASCII.GetBytes(goodEnv),pub,new Version(1,2,1)),"envelope downgrade");

    // GitHub release selection and asset CDN rules.
    var valid=Release(false,false,Asset(VaultGitHubFeed.PayloadName,22),Asset(VaultGitHubFeed.ManifestName,11),Asset("other.bin",33));
    var selected=VaultGitHubFeed.SelectAssets(valid);
    Need(selected.Length==2&&selected[0]==11&&selected[1]==22,"asset selection");
    Reject(()=>VaultGitHubFeed.SelectAssets(null),"null release");
    Reject(()=>VaultGitHubFeed.SelectAssets(Release(true,false,Asset(VaultGitHubFeed.ManifestName,1),Asset(VaultGitHubFeed.PayloadName,2))),"draft release");
    Reject(()=>VaultGitHubFeed.SelectAssets(Release(false,true,Asset(VaultGitHubFeed.ManifestName,1),Asset(VaultGitHubFeed.PayloadName,2))),"prerelease");
    Reject(()=>VaultGitHubFeed.SelectAssets(Release(false,false,Asset(VaultGitHubFeed.ManifestName,1),Asset(VaultGitHubFeed.ManifestName,2),Asset(VaultGitHubFeed.PayloadName,3))),"duplicate manifest");
    Reject(()=>VaultGitHubFeed.SelectAssets(Release(false,false,Asset(VaultGitHubFeed.ManifestName,1),Asset(VaultGitHubFeed.PayloadName,2),Asset(VaultGitHubFeed.PayloadName,3))),"duplicate payload");
    Reject(()=>VaultGitHubFeed.SelectAssets(Release(false,false,Asset(VaultGitHubFeed.ManifestName,1))),"missing payload");
    Reject(()=>VaultGitHubFeed.SelectAssets(Release(false,false,Asset(VaultGitHubFeed.PayloadName,1))),"missing manifest");
    Reject(()=>VaultGitHubFeed.SelectAssets(Release(false,false,Asset(VaultGitHubFeed.ManifestName,1),Asset(VaultGitHubFeed.PayloadName,1))),"shared asset id");
    Reject(()=>VaultGitHubFeed.SelectAssets(Release(false,false,Asset(VaultGitHubFeed.ManifestName,0),Asset(VaultGitHubFeed.PayloadName,2))),"zero id");
    Reject(()=>VaultGitHubFeed.SelectAssets(Release(false,false,Asset(VaultGitHubFeed.ManifestName,-1),Asset(VaultGitHubFeed.PayloadName,2))),"negative id");
    var nonDict=Release(false,false,Asset(VaultGitHubFeed.ManifestName,1),Asset(VaultGitHubFeed.PayloadName,2));
    ((ArrayList)nonDict["assets"]).Add("not-an-asset");
    Reject(()=>VaultGitHubFeed.SelectAssets(nonDict),"non-dictionary asset");
    Reject(()=>VaultGitHubFeed.SelectAssets(new Dictionary<string,object>{{"draft",false},{"prerelease",false},{"assets","bad"}}),"non-list assets");
    var tooMany=new ArrayList();
    for(int i=0;i<129;i++)tooMany.Add(Asset("other-"+i,i+1));
    Reject(()=>VaultGitHubFeed.SelectAssets(new Dictionary<string,object>{{"draft",false},{"prerelease",false},{"assets",tooMany}}),"too many assets");

    Need(VaultGitHubFeed.IsAssetCdn(new Uri("https://release-assets.githubusercontent.com/a?b=c")),"release-assets CDN");
    Need(VaultGitHubFeed.IsAssetCdn(new Uri("https://objects.githubusercontent.com/a")),"objects CDN");
    foreach(string badCdn in new[]{
     "http://release-assets.githubusercontent.com/a",
     "https://release-assets.githubusercontent.com:8443/a",
     "https://user@release-assets.githubusercontent.com/a",
     "https://release-assets.githubusercontent.com/a#fragment",
     "https://release-assets.githubusercontent.com.evil.invalid/a",
     "https://example.invalid/a",
     "https://api.github.com/a"
    }){
     Need(!VaultGitHubFeed.IsAssetCdn(new Uri(badCdn)),"bad CDN "+badCdn);
    }
    Need(!VaultGitHubFeed.IsAssetCdn(null)&&!VaultGitHubFeed.IsAssetCdn(new Uri("/relative",UriKind.Relative)),"relative CDN");
    var feed=new VaultGitHubFeed("sub-north","public-test",123,"test-public-key-not-used");
    var flags=BindingFlags.Instance|BindingFlags.NonPublic;
    var reqApi=(HttpWebRequest)typeof(VaultGitHubFeed).GetMethod("Request",flags).Invoke(feed,new object[]{new Uri("https://api.github.com/repos/sub-north/public-test"),true,false});
    Need(reqApi.Headers[HttpRequestHeader.Authorization]==null&&!reqApi.UseDefaultCredentials&&reqApi.Credentials==null&&!reqApi.AllowAutoRedirect&&!reqApi.PreAuthenticate,"api request isolation");
    Need(reqApi.Headers["X-GitHub-Api-Version"]=="2022-11-28"&&reqApi.Accept=="application/vnd.github+json","api headers");
    var reqAsset=(HttpWebRequest)typeof(VaultGitHubFeed).GetMethod("Request",flags).Invoke(feed,new object[]{new Uri("https://api.github.com/repos/sub-north/public-test/releases/assets/9"),true,true});
    Need(reqAsset.Accept=="application/octet-stream","asset accept");
    try{
     typeof(VaultGitHubFeed).GetMethod("Request",flags).Invoke(feed,new object[]{new Uri("https://example.invalid/x"),true,false});
     throw new Exception("non-api host accepted");
    }catch(TargetInvocationException e){Need(e.InnerException is IOException,"non-api host error");}

    // Path handling and swap/rollback.
    string baseRoot=Path.Combine(root,"swap");
    Directory.CreateDirectory(baseRoot);
    foreach(string badName in new[]{"","..",".","../escape","a/b","a\\b","a:b","CON","nul","com1","lpt9","trail.","trail ",new string('a',129)}){
     RejectIo(()=>VaultUpdateApply.Recover(baseRoot,badName,"stage","previous"),"bad app name "+badName);
    }
    RejectIo(()=>VaultUpdateApply.Recover(Path.Combine(root,"missing-root"),"app","stage","previous"),"missing root");
    string collisionRoot=Path.Combine(root,"collision");
    Directory.CreateDirectory(collisionRoot);
    RejectIo(()=>VaultUpdateApply.Recover(collisionRoot,"app","APP","previous"),"case collision");
    RejectIo(()=>VaultUpdateApply.Recover(collisionRoot,"app","stage","app"),"name collision");
    RejectIo(()=>VaultUpdateApply.Recover(collisionRoot,".subvault-update-pending","stage","previous"),"marker collision");

    string app=Path.Combine(baseRoot,"app"), stage=Path.Combine(baseRoot,"stage"), previous=Path.Combine(baseRoot,"previous");
    string marker=Path.Combine(baseRoot,".subvault-update-pending");
    Directory.CreateDirectory(app);Directory.CreateDirectory(stage);
    File.WriteAllText(Path.Combine(app,"SubVault.exe"),"original");
    File.WriteAllText(Path.Combine(stage,"SubVault.exe"),"candidate");
    RejectIo(()=>VaultUpdateApply.Swap(baseRoot,"app","stage","previous",()=>{throw new IOException("synthetic health");}),"swap health failure");
    Need(File.ReadAllText(Path.Combine(app,"SubVault.exe"))=="original"&&!Directory.Exists(previous)&&!File.Exists(marker),"failed swap rollback");
    Directory.CreateDirectory(previous);File.WriteAllText(Path.Combine(previous,"old"),"keep");
    RejectIo(()=>VaultUpdateApply.Swap(baseRoot,"app","stage","previous",()=>{}),"existing rollback accepted");
    Need(File.ReadAllText(Path.Combine(app,"SubVault.exe"))=="original"&&File.ReadAllText(Path.Combine(previous,"old"))=="keep","existing rollback touched");
    Directory.Delete(previous,true);
    File.WriteAllText(marker,"1");
    RejectIo(()=>VaultUpdateApply.Swap(baseRoot,"app","stage","previous",()=>{}),"existing journal accepted");
    Need(File.ReadAllText(Path.Combine(app,"SubVault.exe"))=="original"&&File.ReadAllText(Path.Combine(stage,"SubVault.exe"))=="candidate","existing journal touched files");
    File.Delete(marker);
    VaultUpdateApply.Swap(baseRoot,"app","stage","previous",()=>{});
    Need(File.ReadAllText(Path.Combine(app,"SubVault.exe"))=="candidate"&&File.ReadAllText(Path.Combine(previous,"SubVault.exe"))=="original"&&!Directory.Exists(stage)&&!File.Exists(marker),"successful swap");

    // Recovery crash windows.
    string crash=Path.Combine(root,"crash");Directory.CreateDirectory(crash);
    string cApp=Path.Combine(crash,"app"),cStage=Path.Combine(crash,"stage"),cPrev=Path.Combine(crash,"previous"),cMarker=Path.Combine(crash,".subvault-update-pending");
    Directory.CreateDirectory(cPrev);File.WriteAllText(Path.Combine(cPrev,"SubVault.exe"),"previous");
    File.WriteAllText(cMarker,"1");
    VaultUpdateApply.Recover(crash,"app","stage","previous");
    Need(File.ReadAllText(Path.Combine(cApp,"SubVault.exe"))=="previous"&&!Directory.Exists(cPrev)&&!File.Exists(cMarker),"crash before app swap");

    string crash2=Path.Combine(root,"crash2");Directory.CreateDirectory(crash2);
    string c2App=Path.Combine(crash2,"app"),c2Stage=Path.Combine(crash2,"stage"),c2Prev=Path.Combine(crash2,"previous"),c2Marker=Path.Combine(crash2,".subvault-update-pending");
    Directory.CreateDirectory(c2App);Directory.CreateDirectory(c2Prev);
    File.WriteAllText(Path.Combine(c2App,"SubVault.exe"),"candidate");
    File.WriteAllText(Path.Combine(c2Prev,"SubVault.exe"),"previous");
    File.WriteAllText(c2Marker,"1");
    VaultUpdateApply.Recover(crash2,"app","stage","previous");
    Need(File.ReadAllText(Path.Combine(c2App,"SubVault.exe"))=="previous"&&File.ReadAllText(Path.Combine(c2Stage,"SubVault.exe"))=="candidate"&&!File.Exists(c2Marker),"crash after candidate swap");
    string crash3=Path.Combine(root,"crash3");Directory.CreateDirectory(crash3);
    string c3App=Path.Combine(crash3,"app"),c3Stage=Path.Combine(crash3,"stage"),c3Prev=Path.Combine(crash3,"previous"),c3Marker=Path.Combine(crash3,".subvault-update-pending");
    Directory.CreateDirectory(c3App);Directory.CreateDirectory(c3Stage);Directory.CreateDirectory(c3Prev);
    File.WriteAllText(c3Marker,"1");
    RejectIo(()=>VaultUpdateApply.Recover(crash3,"app","stage","previous"),"unexpected third tree");
    Need(Directory.Exists(c3App)&&Directory.Exists(c3Stage)&&Directory.Exists(c3Prev)&&File.Exists(c3Marker),"third tree changed");
    string crash4=Path.Combine(root,"crash4");Directory.CreateDirectory(crash4);
    string c4App=Path.Combine(crash4,"app"),c4Marker=Path.Combine(crash4,".subvault-update-pending");
    Directory.CreateDirectory(c4App);File.WriteAllText(Path.Combine(c4App,"SubVault.exe"),"original");File.WriteAllText(c4Marker,"1");
    VaultUpdateApply.Recover(crash4,"app","stage","previous");
    Need(File.ReadAllText(Path.Combine(c4App,"SubVault.exe"))=="original"&&!File.Exists(c4Marker),"journal-only recovery");

    // Archive extraction and path protections.
    string zipRoot=Path.Combine(root,"zip");
    string okOut=Path.Combine(zipRoot,"ok");
    VaultUpdateWorker.Extract(new MemoryStream(RequiredZip()),okOut);
    Need(File.ReadAllText(Path.Combine(okOut,"site","index.html")).StartsWith("synthetic site/index.html"),"extracted content");
    Need(File.ReadAllText(Path.Combine(okOut,"SubVault.exe")).StartsWith("synthetic SubVault.exe"),"extracted exe");
    string caseOut=Path.Combine(zipRoot,"case");
    RejectIo(()=>VaultUpdateWorker.Extract(new MemoryStream(Zip("SubVault.exe","subvault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html")),caseOut),"case duplicate");
    foreach(var badEntries in new[]{
     new[]{"SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html","../escape.txt"},
     new[]{"SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html","site/../escape.txt"},
     new[]{"SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html","site\\evil.txt"},
     new[]{"SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html","site/con.txt"},
     new[]{"SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html","site/foo."},
     new[]{"SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html","site//a"},
     new[]{"SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html","other.txt"},
     new[]{"SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll"},
     new[]{"SubVault.exe","SubVault.exe","WebView2Loader.dll","Microsoft.Web.WebView2.Core.dll","Microsoft.Web.WebView2.WinForms.dll","site/index.html"}
    }){
     string outDir=Path.Combine(zipRoot,"bad-"+Guid.NewGuid().ToString("N"));
     RejectIo(()=>VaultUpdateWorker.Extract(new MemoryStream(Zip(badEntries)),outDir),"bad zip");
     Need(!File.Exists(Path.Combine(zipRoot,"escape.txt")),"zip escape");
     Need(!File.Exists(Path.Combine(root,"escape.txt")),"zip escape root");
    }
    var many=new List<string>();for(int i=0;i<1025;i++)many.Add("site/f"+i+".txt");
    string manyOut=Path.Combine(zipRoot,"many");
    RejectIo(()=>VaultUpdateWorker.Extract(new MemoryStream(Zip(many.ToArray())),manyOut),"entry limit");

    // Inactive mode: no feed identity is compiled into this source build.
    Need(!VaultUpdateRuntime.IsConfigured,"source build must stay unconfigured");
    Need(!VaultUpdateRuntime.CheckAsync(null,null).Result,"inactive check result");
    Need(VaultUpdateRuntime.RecoverPending()==3,"inactive recovery refuses to start helper");
    string helperFile=Path.Combine(root,"helper.bin");File.WriteAllBytes(helperFile,pkg);
    using(var helperStream=new FileStream(helperFile,FileMode.Open,FileAccess.Read))
     Need(!VaultUpdateRuntime.VerifyOpenHelper(helperStream),"helper stream hash check");

    Console.WriteLine("PASS manifest/envelope parsing, verification failures, feed selection, path handling, staging and rollback recovery, archive validation, inactive mode.");
    return 0;
   }finally{rsa.Dispose();}
  }catch(Exception e){
   Console.WriteLine("FAIL: "+e.Message);
   return 1;
  }finally{Clean(root);}
 }
}
