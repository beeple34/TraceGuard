using System;
using System.IO;
using System.Diagnostics;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Media;
using System.Windows.Shell;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.Wpf;
using Microsoft.Win32;

class Studio : Window {
    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd,int attribute,ref int value,int size);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern int GetSystemMetricsForDpi(int index,uint dpi);
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern uint GetDpiForWindow(IntPtr hwnd);
    readonly WebView2 view = new WebView2();
    static readonly string root = AppDomain.CurrentDomain.BaseDirectory;
    static readonly string work = Path.Combine(root,"work");
    static readonly string page = new Uri(Path.Combine(root,"desktop","ui","index.html")).AbsoluteUri;
    static readonly UTF8Encoding utf8 = new UTF8Encoding(false);
    static readonly JavaScriptSerializer json = new JavaScriptSerializer {MaxJsonLength=42000000,RecursionLimit=80};
    readonly bool test;
    readonly string session;
    readonly Dictionary<string,string> paths = new Dictionary<string,string>();
    void SetLaunchSize() {
        var area=SystemParameters.WorkArea;
        Width=Math.Min(1050,area.Width-32);
        Height=Math.Min(660,area.Height-32);
        MinWidth=Math.Min(950,Width);
        MinHeight=Math.Min(640,Height);
    }
    void UpdateFrame(){
        // A maximized Win32 window extends its resize frame beyond the monitor work area.
        if(WindowState!=WindowState.Maximized){view.Margin=new Thickness(4);return;}
        var dpi=GetDpiForWindow(new System.Windows.Interop.WindowInteropHelper(this).Handle);
        const int sizeFrame=32,paddedBorder=92;
        var inset=GetSystemMetricsForDpi(sizeFrame,dpi)+GetSystemMetricsForDpi(paddedBorder,dpi);
        view.Margin=new Thickness(inset*96.0/dpi);
    }
    Studio(bool check) {
        test=check;
        session=check?Guid.NewGuid().ToString("N"):"desktop";
        Title="TraceGuard 3.1";
        WindowChrome.SetWindowChrome(this,new WindowChrome{
            CaptionHeight=0,GlassFrameThickness=new Thickness(0),
            ResizeBorderThickness=new Thickness(6),UseAeroCaptionButtons=false
        });
        // Keep a narrow WPF hit area outside the WebView child window for resizing.
        UpdateFrame();
        DpiChanged+=(s,e)=>UpdateFrame();
        StateChanged+=(s,e)=>{
            if(WindowState==WindowState.Minimized)return;
            bool maximized=WindowState==WindowState.Maximized;
            UpdateFrame();
            if(view.CoreWebView2!=null)
                view.CoreWebView2.PostWebMessageAsJson(json.Serialize(new{maximized=maximized}));
        };
        SourceInitialized+=(s,e)=>{
            var handle=new System.Windows.Interop.WindowInteropHelper(this).Handle;
            int dark=1, rounded=2;
            DwmSetWindowAttribute(handle,20,ref dark,4);
            DwmSetWindowAttribute(handle,33,ref rounded,4);
        };
        WindowState=WindowState.Normal;
        SetLaunchSize();
        // Center on the display rather than the space above the taskbar.
        var area=SystemParameters.WorkArea;
        WindowStartupLocation=WindowStartupLocation.Manual;
        Left=area.Left+(area.Width-Width)/2;
        Top=Math.Max(area.Top,Math.Min((SystemParameters.PrimaryScreenHeight-Height)/2,area.Bottom-Height));
        Background=new SolidColorBrush(Color.FromRgb(25,25,28));
        Content=view;
        Loaded+=async(s,e)=>{
            try {
                var env=await CoreWebView2Environment.CreateAsync(null,Path.Combine(work,"webview-"+session));
                await view.EnsureCoreWebView2Async(env);
                view.DefaultBackgroundColor=System.Drawing.Color.FromArgb(19,19,21);
                var core=view.CoreWebView2;
                core.Settings.IsNonClientRegionSupportEnabled=true;
                core.Settings.AreDevToolsEnabled=false;
                core.Settings.AreDefaultContextMenusEnabled=false;
                core.Settings.IsStatusBarEnabled=false;
                core.NewWindowRequested+=(a,b)=>b.Handled=true;
                core.NavigationStarting+=(a,b)=>b.Cancel=b.Uri!=page;
                core.PermissionRequested+=(a,b)=>b.State=CoreWebView2PermissionState.Deny;
                core.WebMessageReceived+=Message;
                core.NavigationCompleted+=(a,b)=>{if(!b.IsSuccess)Fail("Navigation "+b.WebErrorStatus);};
                core.Navigate(page);
                if(test){await Task.Delay(150000);if(IsLoaded)Fail("Studio test timed out");}
            }catch(Exception ex){Fail(ex.ToString());}
        };
        Closed+=(s,e)=>view.Dispose();
    }
    void Fail(string message){
        File.WriteAllText(Path.Combine(work,"studio-error.log"),message);
        if(!test)MessageBox.Show(message,"TraceGuard");
        Application.Current.Shutdown(1);
    }
    string Call(string request){
        var info=new ProcessStartInfo("python.exe","-I -S traceguard.py studio"){
            WorkingDirectory=root,UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,
            StandardOutputEncoding=utf8,StandardErrorEncoding=utf8
        };
        if(test) info.EnvironmentVariables["TRACEGUARD_TEST_SESSION"]=session;
        using(var proc=Process.Start(info)){
            var output=proc.StandardOutput.ReadToEndAsync();
            var errors=proc.StandardError.ReadToEndAsync();
            var bytes=utf8.GetBytes(request);
            proc.StandardInput.BaseStream.Write(bytes,0,bytes.Length);
            proc.StandardInput.Close();
            if(!proc.WaitForExit(240000)){proc.Kill();throw new TimeoutException("Analysis timeout");}
            if(proc.ExitCode!=0) throw new Exception(errors.Result.Trim());
            return output.Result;
        }
    }
    string RegisterFile(string path){
        var token=Guid.NewGuid().ToString("N");
        paths[token]=path;
        return token;
    }
    async void Message(object sender, CoreWebView2WebMessageReceivedEventArgs ev){
        if(ev.Source!=page)return;
        int seq=-1;
        try{
            var data=json.Deserialize<Dictionary<string,object>>(ev.WebMessageAsJson);
            string action=(string)data["action"];
            if(action=="caption"){
                switch((string)data["command"]){
                    case "minimize": SystemCommands.MinimizeWindow(this);break;
                    case "maximize":
                        if(WindowState==WindowState.Maximized)SystemCommands.RestoreWindow(this);
                        else SystemCommands.MaximizeWindow(this);
                        break;
                    case "close": SystemCommands.CloseWindow(this);break;
                }
                return;
            }
            seq=Convert.ToInt32(data["seq"]);
            string result;
            if(action=="init"){
                result=json.Serialize(new{test=test,maximized=WindowState==WindowState.Maximized,probe=RegisterFile(Path.Combine(root,"build","lab","probe1.exe")),
                    sensor=RegisterFile(Path.Combine(root,"build","lab","sensor1.dll"))});
            }else if(action=="window" && !test){
                Process.Start(Path.Combine(root,"TraceGuard.exe"));
                result="true";
            }else if(action=="snapshot"){
                var path=Path.Combine(work,Guid.NewGuid().ToString("N")+".png");
                using(var stream=File.Create(path))
                    await view.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,stream);
                result=json.Serialize(new{token=RegisterFile(path),name=Path.GetFileName(path)});
            }else if(action=="pick"){
                if(test)throw new Exception("Test cannot open user files");
                var dialog=new OpenFileDialog{Title=(string)data["title"],Filter=(string)data["filter"],CheckFileExists=true};
                result=dialog.ShowDialog(this)==true?json.Serialize(new{token=RegisterFile(dialog.FileName),name=Path.GetFileName(dialog.FileName)}):"null";
            }else if(test && action=="captureUI"){
                string screen=(string)data["screen"];
                if(!System.Text.RegularExpressions.Regex.IsMatch(screen,"^[a-z0-9-]{1,28}$"))throw new Exception("Invalid capture id");
                if(screen=="compact"){Width=MinWidth;Height=MinHeight;}
                if(screen=="restored")SetLaunchSize();
                await Task.Delay(260);
                using(var stream=File.Create(Path.Combine(work,"ui-"+screen+".png")))
                    await view.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,stream);
                result="true";
            }else if(test && action=="testDone"){
                if(data.ContainsKey("error")){Fail((string)data["error"]);return;}
                using(var stream=File.Create(Path.Combine(work,"studio.png")))
                    await view.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,stream);
                File.WriteAllText(Path.Combine(work,"studio-check.json"),ev.WebMessageAsJson);
                Application.Current.Shutdown(0);
                return;
            }else{
                if(data.ContainsKey("files")){
                    var tokens=(System.Collections.IList)data["files"];
                    data["files"]=tokens.Cast<string>().Select(t=>paths[t]).ToArray();
                }
                if(action=="pdf")data["action"]="paper";
                var request=json.Serialize(data);
                result=await Task.Run(()=>Call(request));
                if(action=="pdf"){
                    var file=json.Deserialize<Dictionary<string,object>>(result)["file"].ToString();
                    var pdf=Path.ChangeExtension(file,".pdf");
                    var print=new WebView2();
                    var host=new Window{Content=print,ShowInTaskbar=false,ShowActivated=false,Width=920,Height=760,Opacity=0};
                    host.Show();
                    try {
                        await print.EnsureCoreWebView2Async(view.CoreWebView2.Environment);
                        var ready=new TaskCompletionSource<bool>();
                        print.CoreWebView2.Settings.IsScriptEnabled=false;
                        print.CoreWebView2.NavigationCompleted+=(s,e)=>ready.TrySetResult(e.IsSuccess);
                        print.CoreWebView2.Navigate(new Uri(file).AbsoluteUri);
                        if(await Task.WhenAny(ready.Task,Task.Delay(20000))!=ready.Task || !ready.Task.Result ||
                           !await print.CoreWebView2.PrintToPdfAsync(pdf)) throw new Exception("PDF export failed");
                        result=json.Serialize(new{file=pdf});
                    }finally{print.Dispose();host.Close();}
                }
                if(!test && new[]{"attachment","bundle","paper","export","sbom","csv","pdf"}.Contains(action)){
                    var response=json.Deserialize<Dictionary<string,object>>(result);
                    var path=Path.GetFullPath((string)response["file"]);
                    if(path.StartsWith(Path.Combine(root,"reports")+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))
                        Process.Start("explorer.exe","/select,\""+path+"\"");
                }
            }
            if(IsLoaded)view.CoreWebView2.PostWebMessageAsJson("{\"seq\":"+seq+",\"value\":"+result+"}");
        }catch(Exception ex){
            if(IsLoaded)view.CoreWebView2.PostWebMessageAsJson(json.Serialize(new{seq=seq,error=ex.Message}));
        }
    }
    [STAThread] public static int Main(string[] args){
        Directory.CreateDirectory(work);
        var app=new Application();
        return app.Run(new Studio(args.Contains("--check-view")));
    }
}
