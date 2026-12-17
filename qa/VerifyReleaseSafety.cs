using System;
using System.IO;
using System.Text;
using System.Security.Cryptography;
class VerifyReleaseSafety {
 static void Need(bool ok,string name){if(!ok)throw new Exception(name);}
 static void Reject(Action action,string name){try{action();}catch(InvalidDataException){return;}throw new Exception(name);}
 static int Main(){
  byte[] pkg=Encoding.ASCII.GetBytes("disposable update bytes only");
  byte[] hash;
  using(var sha=SHA256.Create())hash=sha.ComputeHash(pkg);
  byte[] doc=Encoding.ASCII.GetBytes("SubVault/win-x64/stable/v1\n1.2.1\n"+pkg.Length+"\n"+BitConverter.ToString(hash).Replace("-","").ToLowerInvariant()+"\n");
  using(var rsa=new RSACryptoServiceProvider(3072)){
   rsa.PersistKeyInCsp=false;
   var pub=rsa.ToXmlString(false);var sig=rsa.SignData(doc,CryptoConfig.MapNameToOID("SHA256"));
   var trusted=VaultUpdateManifest.Read(doc,sig,pub,new Version(1,2,0));
   trusted.VerifyPackage(new MemoryStream(pkg));
   Reject(()=>VaultUpdateManifest.Read(doc,sig,pub,new Version(1,2,1)),"did not reject same version");
   Reject(()=>VaultUpdateManifest.Read(doc,sig,pub,new Version(1,2,2)),"did not reject old version");
   pkg[0]^=1;
   Reject(()=>trusted.VerifyPackage(new MemoryStream(pkg)),"did not reject changed package");
   doc[0]^=1;
   Reject(()=>VaultUpdateManifest.Read(doc,sig,pub,new Version(1,2,0)),"did not reject changed manifest");
  }
  var root=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"test-swap-"+Guid.NewGuid().ToString("N"));
  var app=Path.Combine(root,"app");var stage=Path.Combine(root,"stage");var previous=Path.Combine(root,"previous");
  var unrelated=Path.Combine(root,"dummy-vault-do-not-touch.txt");
  Directory.CreateDirectory(app);Directory.CreateDirectory(stage);
  File.WriteAllText(unrelated,"synthetic data outside application folders");
  File.WriteAllText(Path.Combine(app,"SubVault.exe"),"original test marker");
  File.WriteAllText(Path.Combine(stage,"SubVault.exe"),"candidate test marker");
  try{VaultUpdateApply.Swap(root,"app","stage","previous",()=>{throw new IOException("synthetic failed health");});throw new Exception("missing health failure");}catch(IOException e){Need(e.Message=="synthetic failed health","unexpected swap error");}
  Need(File.ReadAllText(Path.Combine(app,"SubVault.exe"))=="original test marker","original not restored");
  Need(!File.Exists(Path.Combine(root,".subvault-update-pending")),"journal not removed");
  VaultUpdateApply.Swap(root,"app","stage","previous",()=>{});
  Need(File.ReadAllText(Path.Combine(app,"SubVault.exe"))=="candidate test marker","candidate not installed");
  Need(File.ReadAllText(Path.Combine(previous,"SubVault.exe"))=="original test marker","previous lost");
  Need(File.ReadAllText(unrelated)=="synthetic data outside application folders","dummy data touched");
  Console.WriteLine("PASS: signed bytes, downgrade refusal, tamper refusal, failed application-only install rollback, successful swap, separate dummy data unchanged.");
  return 0;
 }
}
