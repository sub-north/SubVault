using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

internal static class AutofillPair {
 const uint Query = 0x1000, Synchronize = 0x100000;
 [DllImport("kernel32.dll", SetLastError=true)] static extern SafeFileHandle OpenProcess(uint access,bool inherit,uint pid);
 [DllImport("kernel32.dll", CharSet=CharSet.Unicode,SetLastError=true)] static extern bool QueryFullProcessImageName(SafeFileHandle p,int flags,StringBuilder image,ref int length);
 [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(SafeFileHandle handle,uint milliseconds);

 internal sealed class Lease : IDisposable {
  readonly SafeFileHandle process;
  readonly FileStream image;
  internal Lease(SafeFileHandle p,FileStream f){process=p;image=f;}
  internal bool Alive(){return WaitForSingleObject(process,0)==258;}
  public void Dispose(){image.Dispose();process.Dispose();}
 }

 internal static bool CanonicalOrigin(string input) {
  if (String.IsNullOrEmpty(input)||input.Length>512||!Regex.IsMatch(input,@"\Ahttps://[a-z0-9.\-]+(?::[0-9]{1,5})?\z",RegexOptions.CultureInvariant)) return false;
  Uri u;
  return Uri.TryCreate(input,UriKind.Absolute,out u)&&!u.Host.EndsWith(".",StringComparison.Ordinal)
   &&u.UserInfo.Length==0&&String.Equals(u.GetComponents(UriComponents.SchemeAndServer,UriFormat.UriEscaped),input,StringComparison.Ordinal);
 }
 static string Hash(Stream s){using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(s)).Replace("-","").ToLowerInvariant();}
 internal static string Fingerprint(string p){using(var f=OpenStable(p)){return Hash(f);}}
 static FileStream OpenStable(string p){
  p=Path.GetFullPath(p);
  string r=Path.GetPathRoot(p);
  if(r==null||r.Length!=3||r[1]!=':')throw new IOException("A local executable is required.");
  string q=p;
  while(q!=r){
   if((File.GetAttributes(q)&FileAttributes.ReparsePoint)!=0)throw new IOException("Reparse path refused.");
   q=Path.GetDirectoryName(q);
  }
  if((File.GetAttributes(r)&FileAttributes.ReparsePoint)!=0)throw new IOException("Reparse drive refused.");
  return new FileStream(p,FileMode.Open,FileAccess.Read,FileShare.Read);
 }
 internal static Lease VerifyPeer(uint pid,string expectedExe,string pin){
  SafeFileHandle p=null;FileStream f=null;
  try{
   if(pid==0||String.IsNullOrEmpty(expectedExe)||!Path.IsPathRooted(expectedExe)||String.IsNullOrEmpty(pin)||pin.Length!=64)return null;
   p=OpenProcess(Query|Synchronize,false,pid);
   if(p.IsInvalid||WaitForSingleObject(p,0)!=258)return null;
   var path=new StringBuilder(32768);int n=path.Capacity;
   if(!QueryFullProcessImageName(p,0,path,ref n)||!String.Equals(Path.GetFullPath(path.ToString()),Path.GetFullPath(expectedExe),StringComparison.OrdinalIgnoreCase))return null;
   f=OpenStable(expectedExe);
   if(f.Length>128L*1024*1024||!EqualsToken(Hash(f),pin)||WaitForSingleObject(p,0)!=258)return null;
   var lease=new Lease(p,f);p=null;f=null;return lease;
  }catch{return null;}finally{if(f!=null)f.Dispose();if(p!=null)p.Dispose();}
 }
 internal static bool EqualsToken(string a,string b){
  if(a==null||b==null||a.Length!=b.Length)return false;
  int mismatch=0;for(int i=0;i<a.Length;i++)mismatch|=a[i]^b[i];return mismatch==0;
 }
}
