from pathlib import Path
import urllib.request
import hashlib
import zipfile

ROOT = Path(__file__).resolve().parents[1]
v = '1.0.4370.26'
package = ROOT/'build/webview2.nupkg'
package.parent.mkdir(exist_ok=True)
if not package.exists():
    url=f'https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/{v}/microsoft.web.webview2.{v}.nupkg'
    package.write_bytes(urllib.request.urlopen(url,timeout=60).read())
if hashlib.sha256(package.read_bytes()).hexdigest()!='1c0dacac84b70109b3fd42f90c53a0ba942abc3a87590d7a4e0ccd86e4a06cf4':
    raise ValueError('WebView2 package differs from the verified build input')
with zipfile.ZipFile(package) as z:
    for name in z.namelist():
        if name in ('lib/net462/Microsoft.Web.WebView2.Core.dll','lib/net462/Microsoft.Web.WebView2.Wpf.dll',
                    'runtimes/win-x64/native/WebView2Loader.dll','LICENSE.txt','LICENSE','NOTICE.txt'):
            out=ROOT/('WebView2-'+name if not name.endswith('.dll') else Path(name).name)
            if not out.exists() or out.read_bytes()!=z.read(name):
                out.write_bytes(z.read(name))
            print(name)
    print([x for x in z.namelist() if 'license' in x.lower()][:5])
