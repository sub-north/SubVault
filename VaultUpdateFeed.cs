using System;
using System.IO;
using System.Text.RegularExpressions;
internal static class VaultUpdateFeed {
 static bool Base64Line(string line){
  if(line.EndsWith("\r",StringComparison.Ordinal))line=line.Substring(0,line.Length-1);
  return Regex.IsMatch(line,@"\A[A-Za-z0-9+/]+={0,2}\z");
 }
 internal static VaultUpdateManifest ReadEnvelope(byte[] raw,string key,Version version){
  if(raw==null||raw.Length>2048)throw new InvalidDataException("Invalid release envelope.");
  var lines=System.Text.Encoding.ASCII.GetString(raw).Split('\n');
  if(lines.Length!=3||lines[2]!=""||!Base64Line(lines[0])||!Base64Line(lines[1]))throw new InvalidDataException("Invalid release envelope.");
  try{
   return VaultUpdateManifest.Read(Convert.FromBase64String(lines[0]),Convert.FromBase64String(lines[1]),key,version);
  }catch(FormatException){throw new InvalidDataException("Invalid release envelope.");}
 }
}
