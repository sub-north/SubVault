using System;
using System.IO;
using System.Net;
using System.Text;
using System.Threading.Tasks;
using System.Collections.Generic;
using System.Globalization;
using System.Web.Script.Serialization;
using System.Text.RegularExpressions;

internal sealed class VaultGitHubFeed {
 internal const string ManifestName="subvault-win-x64.manifest";
 internal const string PayloadName="subvault-win-x64.zip";
 readonly string root; readonly long repoId;
 long payloadId;
 internal VaultGitHubFeed(string owner,string repo,long repositoryId,string publicKey){
  if(!Regex.IsMatch(owner??"",@"\A[A-Za-z0-9-]{1,39}\z")||!Regex.IsMatch(repo??"", @"\A[A-Za-z0-9_.-]{1,100}\z")||repo=="."||repo==".."||repositoryId<=0||
     String.IsNullOrEmpty(publicKey))throw new InvalidDataException("GitHub release feed is not configured.");
  root="https://api.github.com/repos/"+owner+"/"+repo;repoId=repositoryId;
 }
 Dictionary<string,object> Json(string url){
  using(var dest=new MemoryStream()){
   Transfer(new Uri(url),dest,1024*1024,false);
   var value=new JavaScriptSerializer{MaxJsonLength=1024*1024,RecursionLimit=20}.Deserialize<Dictionary<string,object>>(Encoding.UTF8.GetString(dest.ToArray()));
   if(value==null)throw new InvalidDataException("Invalid GitHub response.");
   return value;
  }
 }
 static long Id(Dictionary<string,object> item){
  object id;
  long result;
  if(!item.TryGetValue("id",out id)||!Int64.TryParse(Convert.ToString(id,CultureInfo.InvariantCulture),out result)||result<=0)throw new InvalidDataException("Invalid release ID.");
  return result;
 }
 internal static long[] SelectAssets(Dictionary<string,object> release){
  if(release==null||!Object.Equals(release["draft"],false)||!Object.Equals(release["prerelease"],false))throw new InvalidDataException("Not a stable release.");
  var assets=release["assets"] as System.Collections.IList;
  if(assets==null||assets.Count>128)throw new InvalidDataException("Invalid release assets.");
  long manifestId=0, archiveId=0;
  foreach(object item in assets){
   var a=item as Dictionary<string,object>;
   if(a==null)throw new InvalidDataException("Invalid release asset.");
   if(Object.Equals(a["name"],ManifestName)){
    if(manifestId!=0)throw new InvalidDataException("Duplicate update manifest.");manifestId=Id(a);
   }else if(Object.Equals(a["name"],PayloadName)){
    if(archiveId!=0)throw new InvalidDataException("Duplicate update package.");archiveId=Id(a);
   }
  }
  if(manifestId==0||archiveId==0||manifestId==archiveId)throw new InvalidDataException("Release assets missing.");
  return new[]{manifestId,archiveId};
 }
 Uri Asset(long id){return new Uri(root+"/releases/assets/"+id.ToString(CultureInfo.InvariantCulture));}
 bool IsPublicRepository(Dictionary<string,object> repo){return repo!=null&&Id(repo)==repoId&&Object.Equals(repo["private"],false);}
 internal byte[] FetchEnvelope(){
  var repo=Json(root);
  if(!IsPublicRepository(repo))throw new IOException("Repository identity or access changed.");
  var selected=SelectAssets(Json(root+"/releases/latest"));
  using(var dest=new MemoryStream()){Transfer(Asset(selected[0]),dest,2048,true);payloadId=selected[1];return dest.ToArray();}
 }
 internal Task FetchAsync(VaultUpdateManifest release,FileStream file){
  if(payloadId<=0||file.Length!=0||file.Position!=0)throw new IOException("No matching package is selected.");
  return Task.Run(()=>{Transfer(Asset(payloadId),file,release.Bytes,true);file.Flush(true);file.Position=0;release.VerifyPackage(file);});
 }
 internal static bool IsAssetCdn(Uri u){
  return u!=null&&u.IsAbsoluteUri&&u.Scheme=="https"&&u.IsDefaultPort&&u.UserInfo==""&&u.Fragment==""&&
      (u.IdnHost=="release-assets.githubusercontent.com"||u.IdnHost=="objects.githubusercontent.com");
 }
 HttpWebRequest Request(Uri uri,bool api,bool artifact){
  var request=(HttpWebRequest)WebRequest.Create(uri);
  request.AllowAutoRedirect=false;request.UseDefaultCredentials=false;request.Credentials=null;request.PreAuthenticate=false;
  request.UserAgent="SubVault-Update";request.Timeout=7000;request.ReadWriteTimeout=5000;
  request.Accept=artifact?"application/octet-stream":"application/vnd.github+json";
  if(api){
   if(uri.IdnHost!="api.github.com"||uri.Scheme!="https"||!uri.IsDefaultPort)throw new IOException("Invalid GitHub API endpoint.");
   request.Headers["X-GitHub-Api-Version"]="2022-11-28";
  }
  return request;
 }
 void Transfer(Uri url,Stream dest,long limit,bool asset){
  Uri redirect=null;
  using(var response=(HttpWebResponse)Request(url,true,asset).GetResponse()){
   if(response.StatusCode==HttpStatusCode.OK){Copy(response,dest,limit);return;}
   if(!asset||response.StatusCode!=HttpStatusCode.Redirect||!Uri.TryCreate(response.Headers["Location"],UriKind.Absolute,out redirect)||!IsAssetCdn(redirect))throw new IOException("Unexpected GitHub release response.");
  }
  // All requests are anonymous, including CDN requests.
  using(var response=(HttpWebResponse)Request(redirect,false,true).GetResponse())Copy(response,dest,limit);
 }
 static void Copy(HttpWebResponse response,Stream dest,long limit){
  if(response.StatusCode!=HttpStatusCode.OK||response.ContentLength>limit)throw new IOException("Invalid GitHub content response.");
  using(var src=response.GetResponseStream()){
   if(src==null)throw new IOException("Missing GitHub content.");
   var clock=System.Diagnostics.Stopwatch.StartNew();
   var buf=new byte[16384];long count=0;
   for(int n;(n=src.Read(buf,0,buf.Length))!=0;){count+=n;if(count>limit||clock.ElapsedMilliseconds>30000)throw new IOException("Release response exceeded its limit.");dest.Write(buf,0,n);}
  }
 }
}
