using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows;
using System.Windows.Media;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Markup;
using System.Web.Script.Serialization;
using System.Diagnostics;
using System.Collections.Generic;
using System.Reflection;
using System.Threading.Tasks;
using Microsoft.Win32;
using Dict = System.Collections.Generic.Dictionary<string,object>;

public class Item {
    public string Id {get;set;}
    public string Title {get;set;}
    public string Caption {get;set;}
    public string Status {get;set;}
    public string Content {get;set;}
    public bool Alert {get;set;}
    public string Tint { get {return Alert ? "#FFF0D7" : Status=="Match" ? "#DCF6EC" : "#E8EFF5";} }
    public string Ink { get {return Alert ? "#924509" : Status=="Match" ? "#076756" : "#315872";} }
}
class Shell {
    static readonly string Root=AppDomain.CurrentDomain.BaseDirectory;
    static readonly UTF8Encoding Utf8=new UTF8Encoding(false);
    readonly Window win;
    readonly List<Item> rows=new List<Item>();
    readonly Dictionary<string,string> drafts=new Dictionary<string,string>();
    string current="", notes="", evidence="", mode="Detail";
    bool updating, busy, alerts;
    T Get<T>(string name) where T:class {return (T)win.FindName(name);}
    Button Btn(string name){return Get<Button>(name);}
    TextBlock Label(string name){return Get<TextBlock>(name);}
    ListBox List(string name){return Get<ListBox>(name);}
    TextBox Box(string name){return Get<TextBox>(name);}
    static string S(Dict d,string k){return Convert.ToString(d[k]);}
    static IEnumerable<Dict> Objects(Dict d,string k){return ((System.Collections.IList)d[k]).Cast<Dict>();}
    static string Format(object v,int indent=0){
        if(v==null)return "—";
        var pad=new string(' ',indent);
        if(v is Dict)return string.Join("\n",((Dict)v).Select(p=>pad+p.Key+"  "+(p.Value is Dict||p.Value is System.Collections.IList ? "\n" : "")+Format(p.Value,indent+2)));
        if(v is System.Collections.IList)return string.Join("\n",((System.Collections.IList)v).Cast<object>().Select(x=>pad+"• "+Format(x,indent+2)));
        return Convert.ToString(v);
    }

    static Dict Call(object request){
        var json=new JavaScriptSerializer {MaxJsonLength=32000000,RecursionLimit=70};
        var info=new ProcessStartInfo("python.exe","-I traceguard.py desktop"){
            WorkingDirectory=Root,UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardInput=true,RedirectStandardOutput=true,RedirectStandardError=true,
            StandardOutputEncoding=Utf8,StandardErrorEncoding=Utf8
        };
        using(var proc=Process.Start(info)){
            var output=proc.StandardOutput.ReadToEndAsync();
            var errors=proc.StandardError.ReadToEndAsync();
            var bytes=Utf8.GetBytes(json.Serialize(request));
            proc.StandardInput.BaseStream.Write(bytes,0,bytes.Length);
            proc.StandardInput.Close();
            if(!proc.WaitForExit(300000)){proc.Kill();throw new TimeoutException("Analysis timed out");}
            if(proc.ExitCode!=0) throw new Exception(errors.Result.Trim());
            return json.Deserialize<Dict>(output.Result);
        }
    }

    async Task Run(object request,string action){
        if(busy)return;
        busy=true;
        var bar=Get<ProgressBar>("Progress");
        bar.Visibility=Visibility.Visible;bar.IsIndeterminate=true;
        Label("Status").Text=action+"…";
        ((Grid)win.Content).IsEnabled=false;
        try{
            var result=await Task.Run(()=>Call(request));
            if(result.ContainsKey("directory")){
                Label("Status").Text=S(result,"directory");
                Process.Start("explorer.exe","\""+S(result,"directory")+"\"");
                return;
            }
            var history=result.ContainsKey("items")?result:await Task.Run(()=>Call(new{op="list"}));
            var items=Objects(history,"items").Select(h=>new Item{Title=S(h,"title"),Id=S(h,"id"),
                Caption=S(h,"kind")+"  ·  "+DateTimeOffset.Parse(S(h,"created")).ToLocalTime().ToString("dd.MM HH:mm:ss")}).ToList();
            updating=true;
            List("History").ItemsSource=items;
            if(items.Count==0){
                Label("Status").Text="Run a study with two test builds or open a log.";
                return;
            }
            if(result.ContainsKey("items")){
                var initial=items[0].Id;
                result=await Task.Run(()=>Call(new{op="open",id=initial}));
            }
            if(current!="") drafts[current]=Box("Draft").Text;
            current=S(result,"id");
            Box("Draft").Text=drafts.ContainsKey(current)?drafts[current]:"";
            List("History").SelectedItem=items.Find(x=>x.Id==current);
            Display(result);
            Label("Status").Text="Saved locally   /   "+current+"   ·   "+S(result,"created");
        }catch(Exception e){
            Label("Status").Text="Operation failed";
            MessageBox.Show(win,e.Message,"TraceGuard",MessageBoxButton.OK,MessageBoxImage.Warning);
        }finally{
            updating=false;busy=false;
            ((Grid)win.Content).IsEnabled=true;
            bar.IsIndeterminate=false;bar.Visibility=Visibility.Hidden;
            Btn("Export").IsEnabled=current!="";
            Btn("Save").IsEnabled=current!="";
        }
    }

    void Metric(string title,string value,string comment){
        var stack=new StackPanel();
        stack.Children.Add(new TextBlock{Text=title,Foreground=Brushes.SlateGray,FontSize=12});
        stack.Children.Add(new TextBlock{Text=value,FontSize=23,FontWeight=FontWeights.SemiBold,Margin=new Thickness(0,3,0,2)});
        stack.Children.Add(new TextBlock{Text=comment,Foreground=Brushes.SlateGray,FontSize=11,TextTrimming=TextTrimming.CharacterEllipsis});
        Get<UniformGrid>("Metrics").Children.Add(new Border{Background=Brushes.White,CornerRadius=new CornerRadius(8),
            Padding=new Thickness(14,10,10,11),Margin=new Thickness(0,0,10,0),Child=stack});
    }
    void Display(Dict doc){
        Label("Kicker").Text="TRACEGUARD     /     "+S(doc,"kind").ToUpperInvariant();
        Label("Heading").Text=S(doc,"title");Label("Summary").Text=S(doc,"summary");
        rows.Clear();
        foreach(var d in Objects(doc,"rows")){
            var status=S(d,"status");
            rows.Add(new Item{Title=S(d,"name"),Caption=S(d,"info"),Status=status,
                Alert=new[]{"Review","Unknown","Exception","Added","Removed","Changed"}.Contains(status),Content=Format(d["detail"])});
        }
        var meta=(Dict)doc["evidence"];
        evidence=Format(meta);
        notes=string.Join("\n\n",Objects(doc,"notes").Select(n=>S(n,"created")+"\n"+S(n,"body")));
        Get<UniformGrid>("Metrics").Children.Clear();
        if(meta.ContainsKey("scores")){
            var scores=(Dict)meta["scores"];
            Metric("Runs",S(meta,"samples"),"Two builds · four scenarios");
            foreach(string k in new[]{"static_imports","frozen_v1","versioned"}){
                var data=(Dict)scores[k];
                Metric(k=="static_imports"?"PE imports":k=="frozen_v1"?"Profile v1":"Build profile",
                    "FP  "+S(data,"fp"),"Missed  "+S(data,"fn")+"   ·   TP  "+S(data,"tp"));
            }
            evidence="FP — false positives. TP — detected deviations. Three rules are compared on benign DLLs. Repeated runs are not independent samples. Labels reflect deviations from the build contents.\n\n"+evidence;
        }else{
            Metric("Rows",rows.Count.ToString(),"Total in report");
            Metric("Review",rows.Count(x=>x.Alert).ToString(),"Including unknown");
            Metric("Notes",Objects(doc,"notes").Count().ToString(),"In this study");
            Metric("Analysis",S(doc,"elapsed_ms")+" ms","Processing time");
        }
        alerts=false;Box("Search").Clear();Filter();
        ShowMode("Detail");
    }
    void Filter(){
        string s=Box("Search").Text;
        var visible=rows.Where(x=>(!alerts||x.Alert)&&(x.Title+" "+x.Caption+" "+x.Status).IndexOf(s,StringComparison.OrdinalIgnoreCase)>=0).ToList();
        List("Rows").ItemsSource=visible;
        Label("Count").Text=visible.Count+" / "+rows.Count;
        Btn("Alerts").Background=alerts?Brushes.PeachPuff:Brushes.AliceBlue;
        Btn("All").Background=alerts?Brushes.AliceBlue:Brushes.LightCyan;
        if(visible.Count>0)List("Rows").SelectedIndex=0;
        else ShowMode(mode);
    }
    void ShowMode(string view){
        mode=view;
        var item=List("Rows").SelectedItem as Item;
        Get<StackPanel>("NoteBox").Visibility=view=="Notes"?Visibility.Visible:Visibility.Collapsed;
        foreach(var n in new[]{"Detail","Evidence","Notes"})Btn(n).Background=n==view?Brushes.PaleTurquoise:Brushes.AliceBlue;
        Box("Text").Text=view=="Evidence"?evidence:view=="Notes"?(notes==""?"No notes yet":notes):item==null?"No row selected":item.Content;
        Box("Text").ScrollToHome();
    }
    async void Pick(string op,string filter,string first,string second=null){
        var files=new List<string>();
        foreach(var title in new[]{first,second}){
            if(title==null)continue;
            var dialog=new OpenFileDialog{Title=title,Filter=filter,CheckFileExists=true};
            if(dialog.ShowDialog(win)!=true)return;
            files.Add(dialog.FileName);
        }
        await Run(new{op=op,files=files},"Analyzing files");
    }
    Shell(bool test=false){
        using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("Shell.xaml"))
            win=(Window)XamlReader.Load(stream);
        if(!test)win.Loaded+=async (s,e)=>await Run(new{op="list"},"Opening database");
        Btn("Study").Click+=async (s,e)=>await Run(new{op="study"},"Measuring DLL loads across 24 runs");
        Btn("Example").Click+=async (s,e)=>await Run(new{op="demo"},"Parsing synthetic sample");
        Btn("Inspect").Click+=(s,e)=>Pick("pe","Windows x64|*.exe;*.dll","Open file for static analysis");
        Btn("Compare").Click+=(s,e)=>Pick("pe","Windows x64|*.exe;*.dll","1/2 · Original build","2/2 · Updated build");
        Btn("Crash").Click+=(s,e)=>Pick("crash","Minidump or report ReverseLab|*.dmp;*.mdmp;*.json","Open saved report");
        Btn("Logs").Click+=(s,e)=>Pick("logs","Sysmon Event ID 7|*.xml;*.evtx","1/2 · Baseline log for the same program","2/2 · Log to check");
        Btn("Export").Click+=async (s,e)=>await Run(new{op="export",id=current},"Export HTML, JSON and Markdown");
        Btn("Save").Click+=async (s,e)=>{
            var draft=Box("Draft").Text;
            if(string.IsNullOrWhiteSpace(draft))return;
            Box("Draft").Clear();
            await Run(new{op="note",id=current,body=draft},"Saving note");
            if(!notes.Contains(draft.Trim()))Box("Draft").Text=draft;
            ShowMode("Notes");
        };
        List("History").SelectionChanged+=async (s,e)=>{
            var item=List("History").SelectedItem as Item;
            if(!updating&&item!=null&&item.Id!=current)await Run(new{op="open",id=item.Id},"Opening");
        };
        List("Rows").SelectionChanged+=(s,e)=>ShowMode("Detail");
        Box("Search").TextChanged+=(s,e)=>Filter();
        foreach(var name in new[]{"Detail","Evidence","Notes"})Btn(name).Click+=(s,e)=>ShowMode(((Button)s).Name);
        Btn("All").Click+=(s,e)=>{alerts=false;Filter();};
        Btn("Alerts").Click+=(s,e)=>{alerts=true;Filter();};
    }
    void CheckView(){
        var fixture=Call(new{op="list"});
        var study=Objects(fixture,"items").First(x=>S(x,"kind")=="Study");
        current=S(study,"id");
        var result=Call(new{op="open",id=current});
        List("History").ItemsSource=Objects(fixture,"items").Select(h=>new Item{
            Title=S(h,"title"),Id=S(h,"id"),Caption=S(h,"kind")}).ToList();
        Display(result);
        alerts=true;Filter();
        if(List("Rows").Items.Count!=rows.Count(x=>x.Status=="Review") || List("Rows").Items.Count==0)
            throw new Exception("Study filtering failed");
        ShowMode("Evidence");
        if(!Box("Text").Text.Contains("false_positive_rate"))throw new Exception("Evidence not rendered");
        ShowMode("Detail");
        var view=(Grid)win.Content;
        var size=new Size(1200,750);
        view.Measure(size);view.Arrange(new Rect(size));view.UpdateLayout();
        var image=new System.Windows.Media.Imaging.RenderTargetBitmap(1200,750,96,96,PixelFormats.Pbgra32);
        image.Render(view);
        var encoder=new System.Windows.Media.Imaging.PngBitmapEncoder();
        encoder.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(image));
        Directory.CreateDirectory(Path.Combine(Root,"work"));
        using(var file=File.Create(Path.Combine(Root,"work","view-test.png")))encoder.Save(file);
    }
    [STAThread] public static int Main(string[] args){
        try{
            var app=new Application();
            bool test=args.Length==1 && args[0]=="--check-view";
            var shell=new Shell(test);
            if(test){shell.CheckView();return 0;}
            return app.Run(shell.win);
        }catch(Exception ex){
            Directory.CreateDirectory(Path.Combine(Root,"work"));
            File.WriteAllText(Path.Combine(Root,"work","desktop-error.log"),ex.ToString());
            return 1;
        }
    }
}
