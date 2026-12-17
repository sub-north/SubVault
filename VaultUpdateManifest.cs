using System;
using System.IO;
using System.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

// Verify the exact metadata bytes before using any field. No paths or commands in metadata.
internal sealed class VaultUpdateManifest {
 internal readonly Version Version;
 internal readonly long Bytes;
 private readonly string digest;
 VaultUpdateManifest(Version version,long bytes,string sha){Version=version;Bytes=bytes;digest=sha;}
 internal static VaultUpdateManifest Read(byte[] doc,byte[] sig,string embeddedPublicKey,Version running){
  if(doc==null||doc.Length>512||sig==null||sig.Length<256||sig.Length>512||string.IsNullOrEmpty(embeddedPublicKey))throw Bad();
  using(var key=new RSACryptoServiceProvider()){
   key.PersistKeyInCsp=false;
   try{
    key.FromXmlString(embeddedPublicKey);
    if(!key.PublicOnly||key.KeySize<3072||!key.VerifyData(doc,CryptoConfig.MapNameToOID("SHA256"),sig))throw Bad();
   }catch(CryptographicException){throw Bad();}
  }
  var raw=Encoding.ASCII.GetString(doc);
  if(!Regex.IsMatch(raw,@"\ASubVault/win-x64/stable/v1\n(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\n[1-9][0-9]{0,8}\n[a-f0-9]{64}\n\z"))throw Bad();
  var lines=raw.Split('\n');
  Version v;
  long bytes;
  if(!Version.TryParse(lines[1],out v)||v<=running||!long.TryParse(lines[2],NumberStyles.None,CultureInfo.InvariantCulture,out bytes)||bytes>150L*1024*1024)throw Bad();
  return new VaultUpdateManifest(v,bytes,lines[3]);
 }
 internal void VerifyPackage(Stream package){
  if(package==null||!package.CanSeek||package.Position!=0||package.Length!=Bytes)throw Bad();
  using(var sha=SHA256.Create()){
   string got=BitConverter.ToString(sha.ComputeHash(package)).Replace("-","").ToLowerInvariant();
   if(!String.Equals(got,digest,StringComparison.Ordinal))throw Bad();
  }
 }
 static InvalidDataException Bad(){return new InvalidDataException("Invalid or untrusted Sub Vault update.");}
}
