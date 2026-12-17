using System;
using System.IO;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
class Test {
 [STAThread] static int Main(){
  var dir=AppDomain.CurrentDomain.BaseDirectory;
  var profile=Path.Combine(dir,"synthetic-"+Guid.NewGuid().ToString("N"));
  var web=new WebView2{Dock=DockStyle.Fill};
  var form=new Form{Opacity=0,ShowInTaskbar=false,StartPosition=FormStartPosition.Manual,Location=new System.Drawing.Point(-30000,-30000)};
  form.Controls.Add(web);
  var timer=new Timer{Interval=30000};int result=1, downloads=0;
  timer.Tick+=(s,e)=>{Console.WriteLine("TIMEOUT");form.Close();};timer.Start();
  form.Shown+=async(s,e)=>{
    try {
     var env=await CoreWebView2Environment.CreateAsync(null,profile,new CoreWebView2EnvironmentOptions("--disable-background-networking --disable-sync --proxy-server=127.0.0.1:1"));
     await web.EnsureCoreWebView2Async(env);
     var core=web.CoreWebView2;
     core.SetVirtualHostNameToFolderMapping("vault.subvault-dev.invalid",Path.Combine(dir,"site"),CoreWebView2HostResourceAccessKind.Deny);
     core.DownloadStarting+=(a,b)=>{b.Cancel=true;downloads++;};
     core.PermissionRequested+=(a,b)=>b.State=CoreWebView2PermissionState.Deny;
     core.WebMessageReceived+=(a,b)=>{string msg=b.TryGetWebMessageAsString();Console.WriteLine("{0}; downloads={1}",msg,downloads);result=msg.StartsWith("PASS")&&downloads==0?0:1;form.Close();};
     core.Navigate("https://vault.subvault-dev.invalid/index.html");
    }catch(Exception err){Console.WriteLine(err.GetType().Name);form.Close();}
  };Application.Run(form);return result;
 }
}
