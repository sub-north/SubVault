using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

internal sealed class AutofillBridge : IDisposable {
 internal sealed class Link {
  public int version { get; set; }
  public string pipe { get; set; }
  public string token { get; set; }
  public string browser { get; set; }
  public string browserSha { get; set; }
  public string vault { get; set; }
  public string vaultSha { get; set; }
 }
 [DllImport("kernel32.dll",SetLastError=true)]
 static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe,out uint pid);
 [StructLayout(LayoutKind.Sequential)]
 struct PipeAttributes {
  public int Length;
  public IntPtr SecurityDescriptor;
  [MarshalAs(UnmanagedType.Bool)] public bool InheritHandle;
 }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern SafePipeHandle CreateNamedPipe(string name,uint openMode,uint pipeMode,uint instances,uint outSize,uint inSize,uint timeout,ref PipeAttributes attrs);
 static NamedPipeServerStream OpenLocalOnly(string name,PipeSecurity security){
  var descriptor=security.GetSecurityDescriptorBinaryForm();
  var pinned=GCHandle.Alloc(descriptor,GCHandleType.Pinned);
  SafePipeHandle handle=null;
  try{
   var attrs=new PipeAttributes{Length=Marshal.SizeOf(typeof(PipeAttributes)),SecurityDescriptor=pinned.AddrOfPinnedObject(),InheritHandle=false};
   const uint duplex=0x3, overlapped=0x40000000, firstInstance=0x00080000, rejectRemote=0x8;
   handle=CreateNamedPipe(@"\\.\pipe\"+name,duplex|overlapped|firstInstance,rejectRemote,1,8192,8192,1800,ref attrs);
   if(handle==null||handle.IsInvalid)throw new IOException("Could not open a local-only Vault pipe.");
   var pipe=new NamedPipeServerStream(PipeDirection.InOut,true,false,handle);handle=null;return pipe;
  } finally { if(handle!=null)handle.Dispose();pinned.Free(); }
 }
 const int Max=8192;
 static readonly Encoding Text=new UTF8Encoding(false,true);
 static JavaScriptSerializer Json(){return new JavaScriptSerializer{MaxJsonLength=Max,RecursionLimit=8};}
 readonly string file;
 readonly Func<string,Task<string>> lookup;
 readonly object gate=new object();
 volatile bool disposed;
 NamedPipeServerStream active;
 internal readonly Link Pair;
 internal AutofillBridge(string directory,Func<string,Task<string>> lookup) {
  this.lookup=lookup;
  file=Path.Combine(directory,"pair.bin");
  Pair=Load(file);
  // A replaced Vault binary never reuses an older pairing.
  if(Pair==null || !String.Equals(Path.GetFullPath(Pair.vault),Path.GetFullPath(System.Windows.Forms.Application.ExecutablePath),StringComparison.OrdinalIgnoreCase))return;
  try{if(!AutofillPair.EqualsToken(AutofillPair.Fingerprint(Pair.vault),Pair.vaultSha))return;}
  catch{return;}
  Task.Run((Func<Task>)Serve);
 }
 static Link Load(string path) {
  try{
   var f=new FileInfo(path);if(!f.Exists||f.Length>16384||(f.Attributes&FileAttributes.ReparsePoint)!=0)return null;
   var cipher=File.ReadAllBytes(path);
   var data=ProtectedData.Unprotect(cipher,null,DataProtectionScope.CurrentUser);
   try{
    var p=Json().Deserialize<Link>(Text.GetString(data));
    return p!=null&&p.version==1&&Hex(p.token,64)&&Hex(p.browserSha,64)&&Hex(p.vaultSha,64)
      &&p.pipe!=null&&Regex.IsMatch(p.pipe,@"\Asubvault-autofill-[0-9a-f]{32}\z")
      &&!String.IsNullOrEmpty(p.browser)&&!String.IsNullOrEmpty(p.vault)?p:null;
   }finally{Array.Clear(data,0,data.Length);}
  }catch{return null;}
 }
 static bool Hex(string s,int length){return s!=null&&s.Length==length&&Regex.IsMatch(s,@"\A[0-9a-f]+\z");}
 internal static void LinkBrowser(string directory,string browser,string vault) {
  browser=Path.GetFullPath(browser);vault=Path.GetFullPath(vault);
  if(!String.Equals(Path.GetFileName(browser),"sub-search.exe",StringComparison.OrdinalIgnoreCase)
   &&!String.Equals(Path.GetFileName(browser),"SubSearch.exe",StringComparison.OrdinalIgnoreCase)&&!String.Equals(Path.GetFileName(browser),"Sub Search.exe",StringComparison.OrdinalIgnoreCase))throw new IOException("Select the staged Sub Search executable.");
  string token;var random=new byte[32];
  using(var rng=RandomNumberGenerator.Create())rng.GetBytes(random);
  token=BitConverter.ToString(random).Replace("-","").ToLowerInvariant();Array.Clear(random,0,random.Length);
  var l=new Link{version=1,pipe="subvault-autofill-"+Guid.NewGuid().ToString("N"),token=token,browser=browser,browserSha=AutofillPair.Fingerprint(browser),vault=vault,vaultSha=AutofillPair.Fingerprint(vault)};
  Directory.CreateDirectory(directory);
  if((File.GetAttributes(directory)&FileAttributes.ReparsePoint)!=0)throw new IOException("Unsafe pairing directory.");
  string file=Path.Combine(directory,"pair.bin"), draft=Path.Combine(directory,Guid.NewGuid().ToString("N")+".tmp");
  var data=Text.GetBytes(Json().Serialize(l));
  try{
   var bytes=ProtectedData.Protect(data,null,DataProtectionScope.CurrentUser);
   using(var stream=new FileStream(draft,FileMode.CreateNew,FileAccess.Write,FileShare.None)){stream.Write(bytes,0,bytes.Length);stream.Flush(true);}
   // Do not overwrite another pairing: unlink explicitly first.
   File.Move(draft,file);
  }finally{Array.Clear(data,0,data.Length);if(File.Exists(draft))File.Delete(draft);}
 }
 internal static void Unlink(string directory){var p=Path.Combine(directory,"pair.bin");if(File.Exists(p)&&(File.GetAttributes(p)&FileAttributes.ReparsePoint)==0)File.Delete(p);}
 async Task Serve() {
  var sid=WindowsIdentity.GetCurrent().User;if(sid==null)return;
  var security=new PipeSecurity();
  security.SetAccessRuleProtection(true,false);
  security.AddAccessRule(new PipeAccessRule(sid,PipeAccessRights.FullControl,AccessControlType.Allow));
  var seen=new HashSet<string>(StringComparer.Ordinal);
  var order=new Queue<string>();
  while(!disposed){ bool recover=false;
   try{
    using(var pipe=OpenLocalOnly(Pair.pipe,security)){
     lock(gate){if(disposed)return;active=pipe;}
     try{
      await Task.Factory.FromAsync(pipe.BeginWaitForConnection,pipe.EndWaitForConnection,null).ConfigureAwait(false);
      uint pid;if(!GetNamedPipeClientProcessId(pipe.SafePipeHandle,out pid))continue;
      using(var peer=AutofillPair.VerifyPeer(pid,Pair.browser,Pair.browserSha)){
       if(peer==null)continue;
       using(var deadline=new CancellationTokenSource(1800)){
        using(deadline.Token.Register(()=>{try{pipe.Dispose();}catch{}})){
         await Handle(pipe,peer,seen,order,deadline.Token).ConfigureAwait(false);
        }
       }
      }
     }catch{}finally{lock(gate){if(Object.ReferenceEquals(active,pipe))active=null;}}
    }
   }catch{recover=true;} if(recover&&!disposed)await Task.Delay(200).ConfigureAwait(false);
  }
 }
 async Task Handle(Stream pipe,AutofillPair.Lease peer,HashSet<string> seen,Queue<string> order,CancellationToken cancel){
  byte[] header=new byte[4];await ReadAll(pipe,header,cancel).ConfigureAwait(false);
  int len=BitConverter.ToInt32(header,0);if(len<2||len>Max)return;
  byte[] payload=new byte[len];await ReadAll(pipe,payload,cancel).ConfigureAwait(false);
  Dictionary<string,object> o;
  try{o=Json().Deserialize<Dictionary<string,object>>(Text.GetString(payload));}finally{Array.Clear(payload,0,payload.Length);}
  object token,origin,nonce;
  if(o==null||o.Count!=3||!o.TryGetValue("token",out token)||!o.TryGetValue("origin",out origin)||!o.TryGetValue("nonce",out nonce))return;
  var site=origin as string;var id=nonce as string;
  if(!AutofillPair.EqualsToken(token as string,Pair.token)||!AutofillPair.CanonicalOrigin(site)||!Hex(id,32)||!seen.Add(id))return;
  order.Enqueue(id);if(order.Count>256)seen.Remove(order.Dequeue());
  if(disposed||!File.Exists(file)||!peer.Alive())return;
  var answer=lookup(site);
  if(await Task.WhenAny(answer,Task.Delay(1200,cancel)).ConfigureAwait(false)!=answer)return;
  if(disposed||cancel.IsCancellationRequested||!peer.Alive()||!File.Exists(file))return;
  var raw=await answer.ConfigureAwait(false);
  if(String.IsNullOrEmpty(raw)||raw.Length>Max)return;
  var login=Json().Deserialize<Dictionary<string,string>>(raw);
  if(login==null||login.Count!=2||!login.ContainsKey("username")||!login.ContainsKey("password")||String.IsNullOrEmpty(login["password"])||login["password"].Length>2048||String.IsNullOrEmpty(login["username"])||login["username"].Length>512)return;
  byte[] response=Text.GetBytes(Json().Serialize(new{nonce=id,origin=site,username=login["username"],password=login["password"]}));
  try{
   if(response.Length>Max)return;
   await pipe.WriteAsync(BitConverter.GetBytes(response.Length),0,4,cancel).ConfigureAwait(false);
   await pipe.WriteAsync(response,0,response.Length,cancel).ConfigureAwait(false);
   await pipe.FlushAsync(cancel).ConfigureAwait(false);
  }finally{Array.Clear(response,0,response.Length);}
 }
 static async Task ReadAll(Stream p,byte[] b,CancellationToken token){
  int off=0;while(off<b.Length){int n=await p.ReadAsync(b,off,b.Length-off,token).ConfigureAwait(false);if(n==0)throw new EndOfStreamException();off+=n;}
 }
 public void Dispose(){disposed=true;lock(gate){if(active!=null){try{active.Dispose();}catch{}active=null;}}}
}
