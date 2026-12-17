using System;
using System.Threading.Tasks;
using System.Windows.Forms;

internal static class VaultUpdateConsent {
 internal static async Task<bool> AtStartupAsync(
  Form owner, Func<Task<VaultUpdateManifest>> checkVerifiedRelease,
  Func<VaultUpdateManifest,Task> stageAndHandoff, Func<IWin32Window,string,bool> prompt) {
  if(owner==null||!owner.Visible||checkVerifiedRelease==null||stageAndHandoff==null)return false;
  VaultUpdateManifest release;
  try {release=await checkVerifiedRelease();}
  catch {return false;} // A failed check must never prevent opening the vault.
  if(release==null||owner.IsDisposed||!owner.Visible)return false;
  string label="Sub Vault "+release.Version+" is available. Install it now? Sub Vault will close to apply the update.";
  if(!(prompt??Confirm)(owner,label))return false;
  try {await stageAndHandoff(release);return true;}
  catch {
   if(!owner.IsDisposed)MessageBox.Show(owner,"The update could not be applied. Your vault remains available.","Sub Vault update",MessageBoxButtons.OK,MessageBoxIcon.Warning);
   return false;
  }
 }
 static bool Confirm(IWin32Window owner,string label){
  return MessageBox.Show(owner,label,"Sub Vault update",MessageBoxButtons.YesNo,MessageBoxIcon.Information,MessageBoxDefaultButton.Button2)==DialogResult.Yes;
 }
}
