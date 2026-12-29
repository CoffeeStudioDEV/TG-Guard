using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using Microsoft.Win32;

namespace TgGuard;

internal static class PermissionReview
{
    const string PolicyKey=@"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    static readonly string[] names=["EnableLUA","ConsentPromptBehaviorAdmin","PromptOnSecureDesktop"];
    static int[] Read(RegistryKey key) => names.Select(n=>key.GetValue(n) is int v ? v : -1).ToArray();
    internal static bool Maximum(int[] values) => values is [1,1 or 2,1];
    internal static bool AtMaximum()
    {
        using var key=Registry.LocalMachine.OpenSubKey(PolicyKey) ?? throw new IOException("无法读取 UAC 状态。");
        return Maximum(Read(key));
    }

    static void RaiseUac()
    {
        using var key=Registry.LocalMachine.OpenSubKey(PolicyKey,true) ?? throw new IOException("无法修改 UAC。");
        var before=Read(key);
        // Keep a policy that already requires credentials on the secure desktop.
        int[] target=[1,before[1] is 1 or 3 ? 1 : 2,1];
        foreach (int i in new[]{2,1,0})
            if (before[i]!=target[i]) key.SetValue(names[i],target[i],RegistryValueKind.DWord);
        if (!Maximum(Read(key))) throw new IOException("UAC 设置未全部生效，请检查系统策略。");
        MessageBox.Show(before[0]!=1 ? "已保存。请重启 Windows 以启用 UAC。" : "已设置为始终通知。","TG-Guard");
    }

    // Command line requests may only bring up a review. No unattended changes.
    internal static int Review(string[] args)
    {
        try
        {
            using var identity=WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)) return 2;
            if (args is ["--review-access","uac"])
            {
                if (AtMaximum()) return 0;
                if (!Confirm("要将这台电脑的 UAC 调至第 4 级（始终通知）吗？\n\n此操作会影响所有用户。若 UAC 原先已关闭，需要重启 Windows。")) return 2;
                RaiseUac();
                return 0;
            }
            if (args is not ["--review-access","guard" or "telegram","recommended" or "strict",var path]) return 2;
            bool tg=args[1]=="telegram", strict=args[2]=="strict";
            if (!tg && !String.Equals(path,Environment.ProcessPath,StringComparison.OrdinalIgnoreCase)) return 2;
            var files=FileProtection.Targets(path,tg);
            if (!tg && strict && GuardLinks.Entry(path)==path)
                throw new IOException("缺少 TG-Guard-Start.exe。请先用安装包修复启动入口，再启用严格权限。");
            string mode=!strict ? "管理员和系统可修改，普通用户可读取和运行。"
                : tg ? "Telegram.exe 仅管理员和系统可访问。请通过已提权的 TG-Guard 启动。"
                : "主程序及其组件仅管理员和系统可访问。普通用户可以运行 TG-Guard-Start.exe，确认 UAC 后启动主程序。";
            if (!Confirm("要替换以下程序文件的访问权限吗？\n\n"+String.Join("\n",files)+"\n\n"+mode+
                (tg ? "\nTelegram 自动更新可能失败。" : "")+"\n不会修改聊天数据或父目录。")) return 2;
            FileProtection.Apply(files,strict);
            return 0;
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message,"请检查权限设置",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            return 1;
        }
    }

    static bool Confirm(string text) => MessageBox.Show(text,"TG-Guard  /  管理员确认",MessageBoxButtons.YesNo,
        MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.Yes;
}

internal sealed partial class GuardForm
{
    readonly List<Action> permissionChecks=[];
    void RefreshPermissions()
    {
        foreach (var check in permissionChecks) check();
    }

    static string LaunchSummary(bool elevate)
    {
        string mode=elevate ? "下次启动将请求管理员确认。" : "下次启动将使用普通用户权限。";
        return elevate==LaunchPrivileges.Elevated ? mode : mode+"\n"+UiText.Restart;
    }

    async Task ReviewAccess(params string[] request)
    {
        if (testing) return;
        var start=new ProcessStartInfo(Environment.ProcessPath!) { UseShellExecute=true, Verb="runas", WorkingDirectory=AppContext.BaseDirectory };
        start.ArgumentList.Add("--review-access");
        foreach (var value in request) start.ArgumentList.Add(value);
        try
        {
            using var review=Process.Start(start) ?? throw new IOException("无法打开管理员确认窗口。");
            await review.WaitForExitAsync();
            if (review.ExitCode!=0 || request[0]=="uac") return;
            try
            {
                bool elevate=GuardLinks.SyncPrivileges(Environment.ProcessPath!,telegram.Text);
                MessageBox.Show(this,"文件权限已应用。\n"+LaunchSummary(elevate),"权限管理");
            }
            catch (Exception ex)
            {
                MessageBox.Show(this,"文件权限已应用，快捷方式同步失败。请在「启动与托盘」更新快捷方式。\n"+ex.Message,
                    "权限管理",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            }
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode==1223) { }
        finally { RefreshPermissions(); }
    }

    void BuildPermissions(Panel guardCard,Panel telegramCard,Panel uacCard)
    {
        void Files(Panel card,bool tg)
        {
            string Target() => tg ? telegram.Text : Environment.ProcessPath!;
            Ui.Label(card,tg ? "Telegram" : "TG-Guard",20,9,175,32,Ui.Bold);
            var status=Ui.Label(card,"",202,9,380,32,Ui.Small,Ui.Accent);
            var recommended=Ui.At(card,new RadioButton{Checked=true,Text="推荐模式　普通用户可读和运行，管理员可修改"},22,45,421,31);
            var strict=Ui.At(card,new RadioButton{Text="严格模式　仅管理员可读写和运行"},22,78,421,31);
            var apply=ActionButton(card,"应用权限",451,54,138,() =>
                ReviewAccess(tg ? "telegram" : "guard",strict.Checked ? "strict" : "recommended",Target()));
            Ui.Label(card,tg ? "仅应用于选中的 Telegram.exe。严格模式可能影响自动更新。\n请通过 TG-Guard 快捷方式启动 Telegram。"
                : "应用于 TG-Guard.exe、tgcore.dll 和 tgusage.exe。\n严格模式下，请通过 TG-Guard 快捷方式启动。",20,110,570,49,Ui.Small,Ui.Muted);
            permissionChecks.Add(()=>
            {
                apply.Enabled=!testing && (!tg || Profile.ValidExe(Target()));
                try
                {
                    if (tg && !Profile.ValidExe(Target()))
                    {
                        status.Text="请先在「文件加密」选择程序";
                        return;
                    }
                    string mode=FileProtection.Status(FileProtection.Targets(Target(),tg));
                    status.Text="当前  ·  "+mode;
                    status.ForeColor=mode==FileProtection.RecommendedStatus || mode==FileProtection.StrictStatus ? Ui.Accent : Ui.Muted;
                    if (mode==FileProtection.StrictStatus) strict.Checked=true;
                    else recommended.Checked=true;
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode==5)
                {
                    status.Text="需管理员权限才能查看";
                    status.ForeColor=Ui.Warning;
                    strict.Checked=true;
                }
                catch { status.Text="无法读取当前权限"; }
            });
        }
        Files(guardCard,false);
        Files(telegramCard,true);
        Ui.Label(uacCard,"用户账户控制（UAC）",20,16,202,36,Ui.Bold);
        var stateLabel=Ui.Label(uacCard,"",225,16,186,36,Ui.Small,Ui.Accent);
        Ui.Label(uacCard,"设为最高级后，应用或你更改 Windows 设置时都会在安全桌面提示。\n此设置影响本机所有用户。",20,60,570,59,Ui.Small,Ui.Muted);
        var raise=ActionButton(uacCard,"设为最高级",451,16,138,()=>ReviewAccess("uac"));
        permissionChecks.Add(()=>
        {
            raise.Enabled=!testing;
            try
            {
                bool max=PermissionReview.AtMaximum();
                stateLabel.Text=max ? "最高级 · 始终通知" : "未设为最高级";
                raise.Text=max ? "已设为最高级" : "设为最高级";
                if (max) raise.Enabled=false;
            }
            catch { stateLabel.Text="无法读取当前策略"; }
        });
        Ui.Label(pages[Section.Permissions],UiText.LoginUac+"\n两项权限都选推荐模式并取消勾选 Sysmon 后，恢复普通启动。",4,503,600,60,Ui.Small,Ui.Muted);
    }
}
