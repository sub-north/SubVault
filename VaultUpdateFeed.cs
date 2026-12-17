using System;
using System.IO;
internal static class VaultUpdateFeed {
 internal static VaultUpdateManifest ReadEnvelope(byte[] raw,string key,Version version){
  if(raw==null||raw.Length>2048)throw new InvalidDataException("Invalid release envelope.");
  var lines=System.Text.Encoding.ASCII.GetString(raw).Split('\n');
  if(lines.Length!=3||lines[2]!=""||lines[0].Length==0||lines[1].Length==0)throw new InvalidDataException("Invalid release envelope.");
  return VaultUpdateManifest.Read(Convert.FromBase64String(lines[0]),Convert.FromBase64String(lines[1]),key,version);
 }
}
