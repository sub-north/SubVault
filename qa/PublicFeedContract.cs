using System;
using System.IO;
using System.Net;
using System.Collections.Generic;
using System.Reflection;
class PublicFeedContract {
 static int Main(){
  var f=new VaultGitHubFeed("sub-north","public-test",123,"test-public-key-not-used");
  var flags=BindingFlags.Instance|BindingFlags.NonPublic;
  var request=(HttpWebRequest)typeof(VaultGitHubFeed).GetMethod("Request",flags).Invoke(f,new object[]{new Uri("https://api.github.com/repos/sub-north/public-test"),true,false});
  if(request.Headers[HttpRequestHeader.Authorization]!=null||request.UseDefaultCredentials||request.Credentials!=null||request.AllowAutoRedirect)return 1;
  var repoCheck=typeof(VaultGitHubFeed).GetMethod("IsPublicRepository",flags);
  if(repoCheck==null||!(bool)repoCheck.Invoke(f,new object[]{new Dictionary<string,object>{{"id",123},{"private",false}}})||(bool)repoCheck.Invoke(f,new object[]{new Dictionary<string,object>{{"id",123},{"private",true}}})||(bool)repoCheck.Invoke(f,new object[]{new Dictionary<string,object>{{"id",124},{"private",false}}}))return 2;
  Console.WriteLine("PASS no credential header, no implicit authentication, pinned public repository only.");
  return 0;
 }
}
