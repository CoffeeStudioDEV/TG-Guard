namespace TgGuard;

// The tray entry requests UAC itself when administrator startup is selected.
internal static class StartupEntry
{
    internal static bool Configure(bool? enable=null,string? testFolder=null)
    {
        var dir=testFolder ?? Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        if (string.IsNullOrEmpty(dir)) throw new IOException("找不到当前用户的启动目录。");
        var path=Path.Combine(dir,"TG-Guard.lnk");
        var exe=Environment.ProcessPath ?? throw new IOException("找不到当前程序。");
        var entry=GuardLinks.Entry(exe);
        if (!File.Exists(path) && enable!=true) return false;
        if (enable==true)
        {
            if (!Path.GetFileName(exe).Equals("TG-Guard.exe",StringComparison.OrdinalIgnoreCase))
                throw new IOException("请从 TG-Guard.exe 设置开机自启动。");
            Directory.CreateDirectory(dir);
        }
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true)!)!;
        dynamic link=shell.CreateShortcut(path);
        if (File.Exists(path))
        {
            var target=(string)link.TargetPath;
            if (!GuardLinks.KnownName(target)
                || (string)link.Arguments!="--tray")
                throw new IOException("启动目录存在其他同名快捷方式，未修改。");
            if (enable==null) return GuardLinks.BelongsTo(target,exe);
            if (!enable.Value)
            {
                if (!GuardLinks.BelongsTo(target,exe))
                    throw new IOException("启动项指向另一份程序，未修改。");
                File.Delete(path);
                return false;
            }
        }
        link.TargetPath=entry;
        link.Arguments="--tray";
        link.WorkingDirectory=AppContext.BaseDirectory;
        link.Description="登录后在托盘运行 TG-Guard";
        link.IconLocation=entry+",0";
        link.Save();
        if (!Configure(null,testFolder)) throw new IOException("无法确认开机启动项已保存。");
        return true;
    }
}

internal sealed partial class GuardForm
{
    Button startupButton=null!;
    Label startupStatus=null!;
    bool startupOn;
    void BuildStartupOptions(Panel card)
    {
        Ui.Label(card,"开机自启动",20,16,200,36,Ui.Bold);
        startupStatus=Ui.Label(card,"",230,16,145,36,Ui.Small,Ui.Accent);
        startupButton=Ui.Button(card,"",387,16,202);
        Ui.Label(card,"登录 Windows 后自动在托盘运行，不会自动解锁加密卷。\n"+UiText.LoginUac,20,61,570,62,Ui.Small,Ui.Muted);
        void Apply(bool change)
        {
            try
            {
                startupOn=!testing && StartupEntry.Configure(change ? !startupOn : null);
                startupStatus.ForeColor=startupOn ? Ui.Accent : Ui.Muted;
                startupStatus.Text=startupOn ? "已开启" : "已关闭";
            }
            catch (Exception ex)
            {
                startupStatus.ForeColor=Color.Firebrick;
                startupStatus.Text="启动项异常";
                if (change) MessageBox.Show(this,ex.Message,"开机自启动",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            }
            startupButton.Text=startupOn ? "关闭自启动" : "开启自启动";
        }
        startupButton.Click+=(_,_)=>Apply(true);
        Apply(false);
    }
}
