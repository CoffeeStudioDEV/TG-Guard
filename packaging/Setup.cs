using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Principal;
using System.Windows.Forms;

internal static class Setup
{
    [DataContract]
    sealed class LaunchSettings
    {
        [DataMember] public string Telegram { get; set; }
    }

    static string SavedTelegram(string path)
    {
        if (!File.Exists(path)) return "";
        try
        {
            using (var input=File.OpenRead(path))
            {
                var serializer=new DataContractJsonSerializer(typeof(LaunchSettings));
                var saved=serializer.ReadObject(input) as LaunchSettings;
                return saved==null ? "" : saved.Telegram;
            }
        }
        catch (SerializationException) { return ""; }
    }

    static readonly string[] files = { "tgcore.dll", "tgusage.exe", "VeraCrypt-License.txt", "TG-Guard.exe", TgGuard.FileProtection.LauncherName };

    static string ResolveFolder(string input)
    {
        string path=Environment.ExpandEnvironmentVariables(input.Trim().Trim('"'));
        if (path.Length<3 || path[1]!=':' || (path[2]!='\\' && path[2]!='/'))
            throw new IOException(@"请填写完整的安装路径，例如 D:\Apps\TG-Guard。");
        string root=Path.GetFullPath(path).TrimEnd('\\');
        if (root.Length<=2) throw new IOException("请在磁盘下选择一个文件夹。");
        if (root.Length>220) throw new IOException("安装路径过长，请选择较短的路径。");
        if (File.Exists(root)) throw new IOException("所选位置是文件，请选择文件夹。");
        for (var dir=new DirectoryInfo(root);dir!=null;dir=dir.Parent)
            if (dir.Exists && (dir.Attributes & FileAttributes.ReparsePoint)!=0)
                throw new IOException("安装路径中包含目录链接，请选择其他位置。");
        return root;
    }

    static string ChooseFolder(string initial)
    {
        using (var ui=new Form())
        {
            ui.Text="TG-Guard 安装";
            ui.Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            ui.StartPosition=FormStartPosition.CenterScreen;
            ui.FormBorderStyle=FormBorderStyle.FixedDialog;
            ui.MaximizeBox=false;
            ui.AutoScaleMode=AutoScaleMode.Dpi;
            ui.AutoScaleDimensions=new SizeF(96,96);
            ui.Font=new Font("Microsoft YaHei UI",9.5f);
            ui.BackColor=Color.White;
            ui.ForeColor=Color.FromArgb(27,43,63);
            ui.ClientSize=new Size(600,368);
            string version=Assembly.GetExecutingAssembly().GetName().Version.ToString(3);
            var title=new Label { Text="安装 TG-Guard "+version, Font=new Font(ui.Font.FontFamily,16,FontStyle.Bold) };
            title.SetBounds(24,18,550,45);
            var caption=new Label { Text="安装位置",Font=new Font(ui.Font,FontStyle.Bold) };
            caption.SetBounds(26,77,240,29);
            var path=new TextBox { Text=initial,AccessibleName="安装位置" };
            path.SetBounds(26,113,442,30);
            var browse=new Button { Text="浏览…" };
            browse.SetBounds(478,109,96,36);
            var note=new Label { ForeColor=Color.FromArgb(82,102,123),
                Text="已有加密卷和设置保留在原位置。需要 .NET 9 桌面运行时（x64）。\n自动复用运行中的 VeraCrypt 驱动，缺少时仅安装内置的签名驱动。\n启动或安装驱动时需要管理员确认。" };
            var protect=new CheckBox { Checked=true,Text="保护 TG-Guard（推荐）  新安装采用推荐权限，升级保留严格模式" };
            protect.SetBounds(26,158,550,38);
            note.SetBounds(26,206,550,93);
            var cancel=new Button { Text="取消",DialogResult=DialogResult.Cancel };
            cancel.SetBounds(332,307,110,38);
            var install=new Button { Text="安装",FlatStyle=FlatStyle.Flat,BackColor=Color.FromArgb(0,113,111),ForeColor=Color.White };
            install.SetBounds(454,307,120,38);
            ui.Controls.AddRange(new Control[]{title,caption,path,browse,protect,note,cancel,install});
            ui.CancelButton=cancel;
            ui.AcceptButton=install;
            browse.Click+=delegate {
                using (var folder=new FolderBrowserDialog { Description="选择 TG-Guard 安装目录",ShowNewFolderButton=true })
                {
                    if (Directory.Exists(path.Text)) folder.SelectedPath=path.Text;
                    if (folder.ShowDialog(ui)==DialogResult.OK) path.Text=folder.SelectedPath;
                }
            };
            string selected=null;
            install.Click+=delegate {
                try
                {
                    string root=ResolveFolder(path.Text);
                    if (Process.GetProcessesByName("TG-Guard").Length!=0)
                        throw new IOException("请从系统托盘退出 TG-Guard 后再安装。");
                    foreach (string name in files)
                    {
                        if (!File.Exists(Path.Combine(root,name))) continue;
                        if (MessageBox.Show(ui,"此位置已有同名程序文件，继续将替换这些文件。\n\n"+root,
                            "确认更新",MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.OK) return;
                        break;
                    }
                    install.Enabled=browse.Enabled=path.Enabled=cancel.Enabled=protect.Enabled=false;
                    install.Text="检查驱动…";
                    install.Refresh();
                    if (!DriverPrerequisite.Ensure(ui)) return;
                    install.Text="安装中…";
                    install.Refresh();
                    var start=new ProcessStartInfo(Application.ExecutablePath,
                        (protect.Checked ? "--install-protected " : "--install-files ")+"\""+root+"\"")
                        { Verb="runas",UseShellExecute=true };
                    using (var child=Process.Start(start))
                    {
                        child.WaitForExit();
                        if (child.ExitCode!=0) return;
                    }
                    selected=root;
                    ui.DialogResult=DialogResult.OK;
                }
                catch (Exception ex)
                {
                    MessageBox.Show(ui,ex.Message,"暂时无法安装",MessageBoxButtons.OK,MessageBoxIcon.Warning);
                    path.Focus();
                }
                finally
                {
                    install.Enabled=browse.Enabled=path.Enabled=cancel.Enabled=protect.Enabled=true;
                    install.Text="安装";
                }
            };
            return ui.ShowDialog()==DialogResult.OK ? selected : null;
        }
    }

    static void Install(string root)
    {
        Directory.CreateDirectory(root);
        if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("安装目录不能是链接。");
        foreach (string name in files)
        {
            string target = Path.Combine(root,name);
            if (File.Exists(target) && (File.GetAttributes(target)&FileAttributes.ReparsePoint)!=0)
                throw new IOException("不能替换链接文件。");
            string temp = Path.Combine(root,Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                using (var source = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
                using (var output = new FileStream(temp, FileMode.CreateNew, FileAccess.Write))
                    source.CopyTo(output);
                if (File.Exists(target)) File.Replace(temp,target,null);
                else File.Move(temp,target);
            }
            finally { File.Delete(temp); }
        }
    }

    [STAThread]
    static int Main(string[] args)
    {
        Application.EnableVisualStyles();
        try
        {
            if (args.Length == 1 && args[0]=="--install-bundled-driver")
                return DriverPrerequisite.InstallElevated();
            if (args.Length == 1 && args[0]=="--verify-package")
            {
                DriverPrerequisite.Verify();
                var temp = Path.Combine(Path.GetTempPath(), "TG-Guard-Package-"+Guid.NewGuid().ToString("N"));
                string testRoot=ResolveFolder(Path.Combine(temp,"中文目录 With Spaces","TG-Guard"));
                Install(testRoot);
                string links=Path.Combine(temp,"Links");
                string program=Path.Combine(testRoot,"TG-Guard.exe");
                TgGuard.GuardLinks.Create(program,links,false);
                dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true));
                foreach (string name in new[]{"TG-Guard 设置.lnk","Telegram (TG-Guard).lnk"})
                {
                    string shortcut=Path.Combine(links,name);
                    dynamic link=shell.CreateShortcut(shortcut);
                    if ((string)link.TargetPath!=Path.Combine(testRoot,TgGuard.FileProtection.LauncherName) || (string)link.WorkingDirectory!=testRoot)
                        throw new IOException("快捷方式验证失败。");
                    File.Delete(shortcut);
                }
                Directory.Delete(links);
                foreach (string file in files) File.Delete(Path.Combine(testRoot,file));
                Directory.Delete(testRoot);
                Directory.Delete(Path.GetDirectoryName(testRoot));
                Directory.Delete(temp);
                return 0;
            }
            if (args.Length==2 && (args[0]=="--install-protected" || args[0]=="--install-files"))
            {
                using (var identity=WindowsIdentity.GetCurrent())
                    if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 2;
                bool protect=args[0]=="--install-protected";
                string destination=ResolveFolder(args[1]);
                if (new DriveInfo(Path.GetPathRoot(destination)).DriveType!=DriveType.Fixed)
                    throw new IOException("请使用本地固定磁盘。");
                string main=Path.Combine(destination,"TG-Guard.exe");
                bool strict=false;
                if (protect && File.Exists(main) && File.Exists(Path.Combine(destination,"tgcore.dll")) &&
                    File.Exists(Path.Combine(destination,"tgusage.exe")))
                    strict=TgGuard.FileProtection.Status(TgGuard.FileProtection.Targets(main,false))==TgGuard.FileProtection.StrictStatus;
                string policy=strict ? "保留仅管理员访问模式。普通用户可读取并运行 UAC 启动入口。" :
                    protect ? "管理员可修改，普通用户可读和运行。" : "不额外设置程序文件权限。";
                if (MessageBox.Show("确认在此目录安装或替换 TG-Guard 程序文件？\n\n"+destination+"\n\n"+policy,
                    "TG-Guard 安装  /  管理员确认",MessageBoxButtons.OKCancel,MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button2)!=DialogResult.OK) return 2;
                if (Process.GetProcessesByName("TG-Guard").Length!=0)
                    throw new IOException("请先退出 TG-Guard 并确认所有退出提醒。");
                Install(destination);
                if (protect) TgGuard.FileProtection.Apply(TgGuard.FileProtection.Targets(main,false),strict);
                return 0;
            }
            if (args.Length!=0) return 2;
            string root=ChooseFolder(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),"TG-Guard"));
            if (root==null) return 0;
            string exe=Path.Combine(root,"TG-Guard.exe");
            string settings=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"TG-Guard","settings.json");
            try
            {
                TgGuard.GuardLinks.Create(exe,"",!File.Exists(settings),SavedTelegram(settings));
            }
            catch (Exception ex) { MessageBox.Show(ex.Message,"快捷方式创建结果"); }
            Process.Start(new ProcessStartInfo(TgGuard.GuardLinks.Entry(exe),"--settings") { WorkingDirectory=root });
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message,"安装失败",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }
}
