using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
class VaultApp : ApplicationContext {
 const string Origin="https://vault.subvault-dev.invalid";
 readonly Form form;
 readonly WebView2 web;
 readonly NotifyIcon tray;
 readonly ContextMenuStrip menu;
 readonly bool probe;
 readonly string exitProbe;
 readonly bool helloTest;
 readonly ToolStripItem exitMenu;
 bool closing;
 AutofillBridge autofill;
 string AutofillDirectory { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"SubVaultAutofill"); } }
 void StartAutofill() {
  if(probe||helloTest||autofill!=null)return;
  autofill=new AutofillBridge(AutofillDirectory,AutofillLookup);
 }
 Task<string> AutofillLookup(string origin) {
  var ready=new TaskCompletionSource<string>();
  try{form.BeginInvoke(new Action(async ()=>{
   try{
    var core=web.CoreWebView2;
    string value="null";
    if(!closing&&core!=null&&String.Equals(core.Source,Origin+"/index.html",StringComparison.Ordinal)){
     string arg=new System.Web.Script.Serialization.JavaScriptSerializer().Serialize(origin);
     value=await core.ExecuteScriptAsync("location.origin==='https://vault.subvault-dev.invalid' && typeof globalThis.__subVaultAutofillLookup==='function' ? globalThis.__subVaultAutofillLookup("+arg+") : null");
     if(closing||!String.Equals(core.Source,Origin+"/index.html",StringComparison.Ordinal))value="null";
    }
    ready.TrySetResult(value);
   }catch{ready.TrySetResult("null");}
  }));}catch{ready.TrySetResult("null");}
  return ready.Task;
 }
 void LinkAutofill(){
  if(probe||helloTest)return;
  try{
   if(File.Exists(Path.Combine(AutofillDirectory,"pair.bin"))){MessageBox.Show(form,"Sub Search is linked or has been updated. To relink, choose Unlink Sub Search first.","Sub Vault");return;}
   var browser=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Programs","Sub Search","Sub Search.exe");
   if(!File.Exists(browser)){MessageBox.Show(form,"The installed Sub Search app was not found.","Sub Vault");return;}
   if(MessageBox.Show(form,"Link the installed Sub Search? It can fill one exact saved HTTPS site while Vault is unlocked. Passwords are not copied into Sub Search, and forms are never submitted for you.","Link Sub Search",MessageBoxButtons.YesNo,MessageBoxIcon.Question)!=DialogResult.Yes)return;
   AutofillBridge.LinkBrowser(AutofillDirectory,browser,Application.ExecutablePath);
   if(autofill!=null)autofill.Dispose();autofill=null;StartAutofill();
   MessageBox.Show(form,"Linked. Sub Search can fill matching sign-ins while Vault is unlocked.","Sub Vault");
  }catch{MessageBox.Show(form,"The link was not created. The installed app could not be verified.","Sub Vault");}
 }
 void UnlinkAutofill(){
  if(autofill!=null)autofill.Dispose();autofill=null;
  try{AutofillBridge.Unlink(AutofillDirectory);}catch{MessageBox.Show(form,"Autofill stopped. The local pairing file could not be removed.","Sub Vault");}
 }
 [STAThread] static int Main(string[] args) {
#if SUBVAULT_PRODUCTION
  if(args.Length>0 && (args.Length!=1||args[0]!="--update-health"))return 2;
  string exitProbe=null;
  bool probe=args.Length==1;
  if(!probe&&VaultUpdateRuntime.IsConfigured&&String.Equals(Application.ExecutablePath,VaultUpdateRuntime.AppPath,StringComparison.OrdinalIgnoreCase)&&VaultUpdateRuntime.HasPendingJournal()){
   try{return VaultUpdateRuntime.RecoverPending();}catch{return 3;}
  }
  bool helloTest=false;
#else
  string exitProbe = Array.IndexOf(args,"--probe-close")>=0?"close":Array.IndexOf(args,"--probe-tray-exit")>=0?"tray":null;
  bool probe = exitProbe!=null || Array.IndexOf(args, "--probe") >= 0;
  bool helloTest=Array.IndexOf(args,"--hello-test")>=0;
#endif
  using(var mutex = new Mutex(false, probe ? "Local\\SubVaultProbe-"+Guid.NewGuid().ToString("N") : helloTest ? "Local\\SubVaultHelloDisposableTest" : VaultUpdateRuntime.AppMutex)) {
   bool acquired;
   try {acquired=mutex.WaitOne(0);} catch(AbandonedMutexException) {acquired=true;}
   if(!acquired)return 0;
   try { Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false); using(var app=new VaultApp(probe,exitProbe,helloTest)){Application.Run(app);return app.ok?0:1;} }
   finally {mutex.ReleaseMutex();}
  }
 }
 bool ok;
 string basePath=AppDomain.CurrentDomain.BaseDirectory;
 VaultApp(bool probeMode,string exitProbeMode,bool helloTestMode) {
  probe=probeMode;exitProbe=exitProbeMode;helloTest=helloTestMode;
  var icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
  form=new Form{Text=helloTest?"Sub Vault — disposable Hello test":"Sub Vault",Icon=icon,ClientSize=new Size(380,440),MinimumSize=new Size(350,430),
   BackColor=Color.FromArgb(17,22,29), AutoScaleMode=AutoScaleMode.Dpi,ShowInTaskbar=false,StartPosition=FormStartPosition.Manual};
  if(probe){form.StartPosition=FormStartPosition.Manual;form.Location=new Point(-1600,-1600);form.Opacity=0;}
  web=new WebView2{Dock=DockStyle.Fill,DefaultBackgroundColor=Color.FromArgb(17,22,29)};
  form.Controls.Add(web);
  menu=new ContextMenuStrip();
  menu.Items.Add("Show / hide Sub Vault",null,(s,e)=>Toggle());
  menu.Items.Insert(1,new ToolStripMenuItem("Link Sub Search...",null,(s,e)=>LinkAutofill()));
  menu.Items.Insert(2,new ToolStripMenuItem("Unlink Sub Search",null,(s,e)=>UnlinkAutofill()));
  exitMenu=menu.Items.Add("Exit",null,(s,e)=>Quit());
  tray=new NotifyIcon{Icon=icon,Text=helloTest?"Sub Vault Hello test":"Sub Vault",ContextMenuStrip=menu,Visible=!probe};
  tray.MouseClick+=(s,e)=>{if(e.Button==MouseButtons.Left)Toggle();};
  // Close (X / Alt+F4) exits. Only minimizing or the tray toggle hides the window.
  form.Resize+=(s,e)=>{if(!closing && form.WindowState==FormWindowState.Minimized)form.Hide();};
  form.FormClosing+=(s,e)=>{if(!e.Cancel){closing=true;tray.Visible=false;}};
  form.HandleCreated+=(s,e)=>ApplyCaption();
  form.Shown+=Init;
  MainForm=form;
  if(!probe)PlaceByTray();
  form.Show();
 }
 [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr window,int attribute,ref int value,int size);
 [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr window,int attribute,out int value,int size);
 int captionResult;
 const int CaptionCharcoal=0x1D1611; // COLORREF for CSS #11161D (Sub Search frosted charcoal).
 const int BorderCharcoal=0x40342A;  // COLORREF for CSS #2A3440.
 const int TextFrost=0xFBF4EF;       // COLORREF for CSS #EFF4FB.
 void ApplyCaption() {
  int dark=1,round=2,border=BorderCharcoal,color=CaptionCharcoal,text=TextFrost,acrylic=3;
  DwmSetWindowAttribute(form.Handle,20,ref dark,4);       // DWMWA_USE_IMMERSIVE_DARK_MODE
  DwmSetWindowAttribute(form.Handle,33,ref round,4);      // DWMWA_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND
  DwmSetWindowAttribute(form.Handle,34,ref border,4);     // DWMWA_BORDER_COLOR
  captionResult=DwmSetWindowAttribute(form.Handle,35,ref color,4); // DWMWA_CAPTION_COLOR
  DwmSetWindowAttribute(form.Handle,36,ref text,4);       // DWMWA_TEXT_COLOR
  DwmSetWindowAttribute(form.Handle,38,ref acrylic,4);    // DWMWA_SYSTEMBACKDROP_TYPE = DWMSBT_TRANSIENTWINDOW
 }
 string CaptionProof(){int actual;int status=DwmGetWindowAttribute(form.Handle,35,out actual,4);return "set HRESULT=0x"+captionResult.ToString("X8")+", get HRESULT=0x"+status.ToString("X8")+", value=0x"+actual.ToString("X8");}
 static bool Local(string raw) { Uri u; return Uri.TryCreate(raw,UriKind.Absolute,out u)&&u.Scheme=="https"&&u.Host=="vault.subvault-dev.invalid"&&u.IsDefaultPort; }
 async void Init(object sender,EventArgs args) {
  form.Shown-=Init;
  try{
#if SUBVAULT_PRODUCTION
   var profile=probe ? Path.Combine(Path.GetTempPath(),"SubVaultUpdateHealth-"+Guid.NewGuid().ToString("N"))
    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"SubVaultPublic","WebView2");
#else
   var profile=probe ? Path.Combine(basePath,"profile-probe-"+Guid.NewGuid().ToString("N")) : helloTest ? Path.Combine(basePath,"hello-test-profile") : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"SubVaultPublic","WebView2");
#endif
   var assets=Path.Combine(basePath,"site");
   var env=await CoreWebView2Environment.CreateAsync(null,profile,new CoreWebView2EnvironmentOptions("--disable-background-networking --disable-sync --proxy-server=127.0.0.1:1"));
   await web.EnsureCoreWebView2Async(env);
   var core=web.CoreWebView2;
   if(helloTest)await core.AddScriptToExecuteOnDocumentCreatedAsync("if(window===window.top&&location.origin==='https://vault.subvault-dev.invalid')Object.defineProperty(window,'__subVaultHelloDisposable',{value:true});");
   core.SetVirtualHostNameToFolderMapping("vault.subvault-dev.invalid",assets,CoreWebView2HostResourceAccessKind.Deny);
   core.Settings.IsPasswordAutosaveEnabled=false;
   core.Settings.IsGeneralAutofillEnabled=false;
   core.Settings.AreDefaultContextMenusEnabled=false;
   core.Settings.AreDevToolsEnabled=false;
   // The bundled desktop UI is a single document. A browser-style refresh discards
   // the in-memory unlocked state; upgrades are applied on the next app launch.
   core.Settings.AreBrowserAcceleratorKeysEnabled=false;
   bool startingBundledPage=true;
   core.NavigationStarting+=(s,e)=>{
    if(!startingBundledPage || !string.Equals(e.Uri,Origin+"/index.html",StringComparison.Ordinal)){e.Cancel=true;return;}
    startingBundledPage=false;
   };
   core.NewWindowRequested+=(s,e)=>e.Handled=true;
   core.PermissionRequested+=(s,e)=>e.State=CoreWebView2PermissionState.Deny;
   core.DownloadStarting+=(s,e)=>e.Cancel=true;
   core.AddWebResourceRequestedFilter("*",CoreWebView2WebResourceContext.All,CoreWebView2WebResourceRequestSourceKinds.All);
   core.WebResourceRequested+=(s,e)=>{var uri=e.Request.Uri;if(!Local(uri)&&!uri.StartsWith("data:",StringComparison.OrdinalIgnoreCase)&&!uri.StartsWith("blob:"+Origin+"/",StringComparison.OrdinalIgnoreCase))e.Response=env.CreateWebResourceResponse(null,403,"Forbidden","");};
   core.NavigationCompleted+=async (s,e)=>{
    if(!probe){if(e.IsSuccess)StartAutofill();return;}
    try {
     if(!e.IsSuccess)throw new Exception("asset navigation failed");
     string ready="";
     for(int i=0;i<35;i++){ready=await core.ExecuteScriptAsync("({setup:document.body.innerText.includes('Create Your 100% Local Vault'),scroll:document.documentElement.scrollWidth<=window.innerWidth&&document.documentElement.scrollHeight<=window.innerHeight,brand:!!document.querySelector('img[data-subvault-brand]')?.naturalWidth})");
      if(ready.Contains("\"setup\":true"))break;await Task.Delay(150);}
     if(!ready.Contains("\"setup\":true")||!ready.Contains("\"scroll\":true")||!ready.Contains("\"brand\":true"))throw new Exception("setup controls missing, logo failed, or horizontal overflow");
     Toggle(); if(form.Visible)throw new Exception("hide failed"); Toggle(); if(!form.Visible)throw new Exception("show failed");
#if !SUBVAULT_PRODUCTION
     File.WriteAllText(Path.Combine(basePath,"native-proof.txt"),"PASS: own native form; offline Chrome S assets; fresh setup visible; no horizontal or vertical overflow; tray toggler hide/show. Client "+form.ClientSize.Width+"x"+form.ClientSize.Height+"; caption="+CaptionProof());
#endif
     ok=true;
     if(exitProbe!=null){
      File.WriteAllText(Path.Combine(basePath,"lifecycle-"+exitProbe+".txt"),"Dispatching "+exitProbe+" after real WebView2 startup.");
      if(exitProbe=="tray"){form.Hide();if(form.Visible)throw new Exception("tray close precondition failed");exitMenu.PerformClick();}
      else form.Close();
      return;
     }
     Quit();
    }catch(Exception ex){Fail(ex);}
   };
   core.Navigate(Origin+"/index.html");
   if(!probe)ok=true;
#if SUBVAULT_PRODUCTION
   if(!probe)await VaultUpdateRuntime.CheckAsync(form,Quit);
#endif
  } catch(Exception ex){Fail(ex);}
 }
 void Fail(Exception ex){File.WriteAllText(Path.Combine(basePath,probe?"native-probe-error.txt":"native-runtime-error.txt"),ex.GetType().Name+": "+ex.Message);Quit();}
 void PlaceByTray(){var screen=Screen.FromPoint(Cursor.Position);var work=screen.WorkingArea;var bounds=screen.Bounds;bool left=work.Left>bounds.Left,top=work.Top>bounds.Top;int x=left?work.Left+8:Math.Max(work.Left,work.Right-form.Width-8);int y=top?work.Top+8:Math.Max(work.Top,work.Bottom-form.Height-8);form.Location=new Point(x,y);}
 void Toggle(){if(form.Visible&&form.WindowState!=FormWindowState.Minimized)form.Hide(); else{if(!probe)PlaceByTray();form.Show();form.WindowState=FormWindowState.Normal;if(!probe)form.Activate();}}
 void Quit(){
  if(closing)return;
  closing=true;
  tray.Visible=false;
  try { if(!form.IsDisposed)form.Close(); }
  finally { ExitThread(); }
 }
 protected override void Dispose(bool disposing){if(disposing){if(autofill!=null)autofill.Dispose();tray.Visible=false;tray.Dispose();menu.Dispose();form.Dispose();}base.Dispose(disposing);}
}
