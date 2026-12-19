$ErrorActionPreference = 'Stop'
Set-Location -LiteralPath $PSScriptRoot
$framework = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$wpf = Join-Path $framework 'WPF'
$compiler = Join-Path $framework 'csc.exe'
& cmake -S . -B build -G 'Visual Studio 18 2026' -A x64
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& cmake --build build --config Release --parallel
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& python -I scripts\prepare.py
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /utf8output /codepage:65001 /out:TraceGuard.Classic.exe /resource:desktop\Shell.xaml,Shell.xaml /reference:"$wpf\PresentationFramework.dll" /reference:"$wpf\PresentationCore.dll" /reference:"$wpf\WindowsBase.dll" /reference:"$framework\System.Xaml.dll" /reference:"$framework\System.Web.Extensions.dll" desktop\Shell.cs
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& python -I scripts\get_webview.py
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& python -I scripts\dependencies.py
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& (Join-Path $PSScriptRoot 'scripts\studio-icon.ps1')
& $compiler /nologo /target:winexe /platform:x64 /optimize+ /utf8output /codepage:65001 /win32icon:build\studio.ico /out:TraceGuard.exe /reference:"$wpf\PresentationFramework.dll" /reference:"$wpf\PresentationCore.dll" /reference:"$wpf\WindowsBase.dll" /reference:"$framework\System.Xaml.dll" /reference:"$framework\System.Web.Extensions.dll" /reference:"$framework\System.Drawing.dll" /reference:Microsoft.Web.WebView2.Core.dll /reference:Microsoft.Web.WebView2.Wpf.dll desktop\Studio.cs
exit $LASTEXITCODE
