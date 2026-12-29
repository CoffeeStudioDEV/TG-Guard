namespace TgGuard;

internal sealed partial class GuardForm
{
    Label volumeState=null!,capacityText=null!;
    Panel capacityTrack=null!,capacityFill=null!;
    Button expand=null!;
    int warnedAt;
    string? warnedContainer;

    void BuildCapacityCard(Panel card)
    {
        Ui.Label(card,"容器管理",18,8,116,30,Ui.Bold);
        volumeState=Ui.Label(card,"",140,8,298,30,Ui.Small,Ui.Accent);
        capacityTrack=Ui.At(card,new Panel { BackColor=Ui.Canvas },18,48,421,9);
        capacityFill=Ui.At(capacityTrack,new Panel { BackColor=Ui.Accent },0,0,0,9);
        capacityText=Ui.Label(card,"",18,64,575,32,Ui.Small,Ui.Muted);
        expand=ActionButton(card,"扩容",450,18,142,ExpandVolume);
    }

    static string Units(long bytes)=>bytes>=1073741824 ? $"{bytes/1073741824d:0.##} GiB" : $"{bytes/1048576d:0.##} MiB";
    internal static int WarningBand(double usage) => usage>=95 ? 95 : usage>=90 ? 90 : usage>=80 ? 80 : 0;

    void RefreshCapacity()
    {
        expand.Enabled=false;
        void Clear(string stateText,string detail)
        {
            expand.Text="扩容";
            capacityFill.Width=0;
            volumeState.ForeColor=Ui.Muted;
            volumeState.Text=stateText;
            capacityText.Text=detail;
        }
        if (busy) { Clear("处理中","操作完成后将刷新磁盘用量。"); return; }
        if (scanError!=null) { Clear("状态未知","暂时无法核实挂载状态。"); return; }
        if (!unlocked)
        {
            warnedAt=0;
            Clear(File.Exists(container.Text) ? "未挂载" : "","解锁后可查看加密卷用量。扩容前请先退出 Telegram。");
            return;
        }
        try
        {
            var v=vault!;
            var disk=new DriveInfo(v.Letter.ToString());
            long total=disk.TotalSize,free=disk.AvailableFreeSpace;
            string fs=disk.DriveFormat;
            if (total<=0 || free<0 || free>total) throw new IOException();
            long used=total-free;
            double percent=used*100d/total;
            var level=WarningBand(percent);
            volumeState.ForeColor=capacityFill.BackColor=level>=90 ? Color.Firebrick : level>=80 ? Color.DarkOrange : Ui.Accent;
            capacityFill.Width=(int)Math.Round(capacityTrack.Width*percent/100);
            volumeState.Text=$"{v.Letter}:   ·   {fs}   ·   已用 {percent:0.#}%"+(level>=80 ? "   空间不足" : "");
            capacityText.Text=$"总容量 {Units(total)}     已用 {Units(used)}     剩余 {Units(free)}";
            bool supported=fs is "FAT" or "FAT32" or "exFAT";
            bool atLimit=total>=63L*1073741824 && new FileInfo(v.Container).Length>=64L*1073741824;
            expand.Text=client!=null?"退出后扩容":!supported?"暂不支持扩容":atLimit?"已达上限":"扩容";
            expand.Enabled=client==null && supported && !atLimit;
            if (warnedContainer!=v.Container) { warnedContainer=v.Container; warnedAt=0; }
            if (level>warnedAt && tray!=null)
                ShowNotification("加密卷空间不足",$"{v.Letter}: 已用 {percent:0.#}%，剩余 {Units(free)}。请清理缓存或退出 Telegram 后扩容。",ToolTipIcon.Warning);
            if (tray!=null) warnedAt=level;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Clear("暂时无法读取","请检查卷状态。程序会自动重试。");
        }
    }

    Vault.CreateProgress CreationProgress(int capacity,IProgress<string> progress)
    {
        int last=-1;
        return written=>
        {
            if (emergencyPending) return false;
            int percent=written*100/capacity;
            if (last!=percent)
            {
                last=percent;
                progress.Report($"正在创建加密卷   ·   {percent}%   ·   {capacity:N0} MiB");
            }
            return true;
        };
    }

    string? pendingExpansion;

    Task ExpandVolume()
    {
        RequireStopped();
        if (client!=null || vault==null) throw new IOException("请先退出 Telegram，再点击「仅解锁」。");
        UnlockDialog? prompt=null;
        var progress=new Progress<string>(s=>{ if (prompt is { IsDisposed:false }) prompt.Progress(s); });
        var operation=new VolumeExpansion(vault,progress,()=>emergencyPending,RequireStopped);
        using var dialog=new UnlockDialog(false,null,0,container:vault.Container,exFatOnly:operation.ExFatOnly,
            currentMiB:operation.CurrentMiB);
        prompt=dialog;
        string? backup=null;
        dialog.Verify=async (secret,capacity)=>
        {
            backup=await operation.Run(secret,capacity,dialog.ExFat,CreationProgress(capacity,progress));
        };
        var result=dialog.ShowDialog(this);
        prompt=null;
        if (dialog.Failure!=null)
        {
            if (emergencyPending && operation.Target.Owned) pendingExpansion=operation.Target.Container;
            if (emergencyPending && !operation.Target.Owned) throw new OperationCanceledException();
            if (File.Exists(operation.Target.Container))
                throw new IOException(dialog.Failure.Message+"\n请检查新卷的挂载状态和未切换的文件。\n"+operation.Target.Container,dialog.Failure);
            throw dialog.Failure;
        }
        if (result==DialogResult.OK && backup!=null && !emergencyPending)
            MessageBox.Show(this,$"扩容完成，已校验并上锁。原路径和密码不变。\n\n旧卷备份\n{backup}\n\n请确认新卷可用后再处理备份。","TG-Guard");
        return Task.CompletedTask;
    }
}
