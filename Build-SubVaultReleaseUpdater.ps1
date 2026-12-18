param(
 [Parameter(Mandatory=$true)][string]$FrontendPayload,
 [Parameter(Mandatory=$true)][ValidatePattern('^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$')][string]$Version,
 [string]$PublicKeyXml,
 [ValidatePattern('^[A-Za-z0-9-]{1,39}$')][string]$PublicOwner,
 [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$')][string]$PublicRepository,
 [ValidateRange(1,[long]::MaxValue)][long]$PublicRepositoryId,
 [string]$StableHelper,
 [ValidatePattern('^[A-Fa-f0-9]{64}$')][string]$StableHelperSha
)
$ErrorActionPreference='Stop'
function Replace-Once([string]$text,[string]$old,[string]$new,[string]$label){
 $first=$text.IndexOf($old,[StringComparison]::Ordinal)
 if($first -lt 0 -or $text.IndexOf($old,$first+$old.Length,[StringComparison]::Ordinal) -ge 0){throw "Missing or ambiguous $label placeholder in VaultUpdateRuntime.cs."}
 return $text.Substring(0,$first)+$new+$text.Substring($first+$old.Length)
}
$base=(Resolve-Path -LiteralPath $FrontendPayload).Path
if(!$base.StartsWith($PSScriptRoot+'\', [StringComparison]::OrdinalIgnoreCase)){throw 'Use the reviewed app staging tree'}
if(((Get-Item -LiteralPath $base).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Use a plain reviewed app staging tree'}
$stage=Join-Path $PSScriptRoot ('release-native-updater-'+[Guid]::NewGuid().ToString('N').Substring(0,8))
$app=Join-Path $stage 'payload';$helper=Join-Path $stage 'helper'
New-Item -ItemType Directory -Path $app,$helper|Out-Null
foreach($n in @('site','WebView2Loader.dll','Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.WinForms.dll')){
 $item=Get-Item -LiteralPath (Join-Path $base $n)
 if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or ($item.PSIsContainer -and (Get-ChildItem -LiteralPath $item.FullName -Force -Recurse -Attributes ReparsePoint))){throw 'Redirected payload asset.'}
 Copy-Item -LiteralPath $item.FullName -Destination $app -Recurse
}
$v=Join-Path $stage 'AssemblyVersion.cs'
'[assembly:System.Reflection.AssemblyVersion("'+$Version+'.0")]'|Set-Content -LiteralPath $v -Encoding ascii
@(
 '[assembly:System.Reflection.AssemblyTitle("Sub Vault")]',
 '[assembly:System.Reflection.AssemblyProduct("Sub Vault")]',
 '[assembly:System.Reflection.AssemblyDescription("Local password, authenticator and recovery-code vault")]',
 ('[assembly:System.Reflection.AssemblyFileVersion("'+$Version+'.0")]'),
 ('[assembly:System.Reflection.AssemblyInformationalVersion("'+$Version+'-candidate")]')
) | Add-Content -LiteralPath $v -Encoding ascii
$runtime=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'VaultUpdateRuntime.cs') -Raw
if($PublicOwner -or $PublicRepository -or $PublicRepositoryId -or $PublicKeyXml){
 if(!$PublicOwner -or !$PublicRepository -or !$PublicRepositoryId -or !$PublicKeyXml){throw 'Configure public repository, immutable numeric identity, and public verification key together.'}
 if($PublicRepositoryId -eq 1499840621 -or ($PublicOwner -eq 'sub-north' -and $PublicRepository -eq 'subvault-releases')){throw 'Do not point this public candidate at the private Vault feed.'}
 $runtime=Replace-Once $runtime 'Owner="", Repository=""; internal static readonly long RepositoryId=0;' ('Owner="'+$PublicOwner+'", Repository="'+$PublicRepository+'"; internal static readonly long RepositoryId='+$PublicRepositoryId.ToString([Globalization.CultureInfo]::InvariantCulture)+';') 'repository'
 $xml=[IO.File]::ReadAllText((Resolve-Path -LiteralPath $PublicKeyXml).Path).Trim()
 if($xml -cnotmatch '^<RSAKeyValue><Modulus>[A-Za-z0-9+/=]+</Modulus><Exponent>[A-Za-z0-9+/=]+</Exponent></RSAKeyValue>$'){throw 'Expected compact RSA public XML only.'}
 $rsa=[Security.Cryptography.RSACryptoServiceProvider]::new()
 try{$rsa.PersistKeyInCsp=$false;$rsa.FromXmlString($xml);if(!$rsa.PublicOnly -or $rsa.KeySize -lt 3072){throw 'Expected RSA-3072 or stronger public key.'}}finally{$rsa.Dispose()}
 $runtime=Replace-Once $runtime 'PublicKey="";' ('PublicKey="'+$xml+'";') 'public key'
}
$runtimePath=Join-Path $stage 'VaultUpdateRuntime.release.cs'
Set-Content -LiteralPath $runtimePath -Value $runtime -Encoding ascii
$csc='C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
Push-Location -LiteralPath $PSScriptRoot
try {
 $shared=@($runtimePath,'VaultUpdateManifest.cs','VaultUpdateConsent.cs','VaultUpdateFeed.cs','VaultGitHubFeed.cs','/reference:System.Security.dll','/reference:System.Web.Extensions.dll','/reference:System.Windows.Forms.dll',$v)
 $workerPath=Join-Path $helper 'SubVaultUpdater.exe'
 if($StableHelper){
  if(!$StableHelperSha -or (Get-FileHash -LiteralPath $StableHelper).Hash -ne $StableHelperSha){throw 'Stable helper pin mismatch'}
  Copy-Item -LiteralPath $StableHelper -Destination $workerPath
 }else{
  & $csc /nologo /target:winexe /platform:x64 "/out:$workerPath" "/win32icon:$app\site\subvault-brand.ico" /reference:System.IO.Compression.dll VaultUpdateWorker.cs VaultUpdateApply.cs @shared
  if($LASTEXITCODE){throw 'Updater compilation failed.'}
 }
 $workerHash=(Get-FileHash -LiteralPath $workerPath).Hash
 $runtimeWithHash=Replace-Once $runtime 'HelperSha256="";' ('HelperSha256="'+$workerHash+'";') 'helper hash'
 Set-Content -LiteralPath $runtimePath -Value $runtimeWithHash -Encoding ascii
 & $csc /nologo /target:winexe /platform:x64 /define:SUBVAULT_PRODUCTION "/out:$app\SubVault.exe" "/win32icon:$app\site\subvault-brand.ico" "/reference:$app\Microsoft.Web.WebView2.Core.dll" "/reference:$app\Microsoft.Web.WebView2.WinForms.dll" /reference:System.Drawing.dll NativeVault.cs AutofillPair.cs AutofillBridge.cs @shared
 if($LASTEXITCODE){throw 'Application compilation failed.'}
 $probe=Start-Process -FilePath "$app\SubVault.exe" -ArgumentList '--update-health' -WorkingDirectory $app -WindowStyle Hidden -PassThru
 if(!$probe.WaitForExit(30000) -or $probe.ExitCode -ne 0){throw 'Disposable native startup probe failed.'}
 foreach($arg in @('--hello-test','--probe')){
  $bad=Start-Process -FilePath "$app\SubVault.exe" -ArgumentList $arg -WorkingDirectory $app -WindowStyle Hidden -PassThru
  if(!$bad.WaitForExit(3000) -or $bad.ExitCode -ne 2){throw 'Production entry point accepted a diagnostic switch.'}
 }
 [pscustomobject]@{stage=$stage;hasTrust=[bool]$PublicKeyXml;appHash=(Get-FileHash "$app\SubVault.exe").Hash;helperHash=(Get-FileHash "$helper\SubVaultUpdater.exe").Hash}|ConvertTo-Json -Compress
}finally{Pop-Location}
