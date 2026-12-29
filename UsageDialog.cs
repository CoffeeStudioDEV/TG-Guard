namespace TgGuard;

internal sealed class UsageDialog : ProtectedForm
{
    readonly Vault vault;
    readonly ListView rows = new() { View = View.Details, FullRowSelect = true, HeaderStyle = ColumnHeaderStyle.Nonclickable };
    readonly Label status = new() { ForeColor = Ui.Warning };
    readonly Button refresh = new() { Text = "刷新占用" };
    readonly Button retry = new() { Text = "重试上锁" };
    readonly Button force = new() { Text = "强制上锁", ForeColor = Color.Firebrick };
    readonly Button back = new() { Text = "返回" };
    readonly CheckBox automatic = new() { Text = "窗口打开时，每 10 秒重试上锁" };
    readonly System.Windows.Forms.Timer timer = new() { Interval = 10000 };
    readonly System.Windows.Forms.Timer watch = new() { Interval = 2000 };
    bool busy;
    bool returnToGuard;
    internal void ReturnForEmergency()
    {
        returnToGuard=true;
        timer.Stop();
        if (!busy) DialogResult=DialogResult.Cancel;
    }
    enum Operation { Inspect, Retry, Force }

    internal UsageDialog(Vault vault, bool pending)
    {
        this.vault = vault;
        Text = $"TG-Guard   /   {vault.Letter}:  占用检测";
        Font = Ui.Body;
        ForeColor = Ui.Ink;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(560,385);
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        BackColor = Color.White;
        status.SetBounds(20,18,520,54);
        rows.SetBounds(20,74,520,146);
        rows.Columns.Add("进程",270);
        rows.Columns.Add("PID",110);
        rows.Columns.Add("句柄数",112);
        var help = new Label { Text = "请先保存文件，再关闭占用程序或相关文件夹。\n检测范围限当前会话，部分系统服务和驱动可能无法显示。", ForeColor=Ui.Muted, Font=Ui.Small };
        help.SetBounds(20,232,520,49);
        automatic.SetBounds(20,280,520,30);
        automatic.Checked = pending;
        refresh.SetBounds(20,326,120,38);
        back.SetBounds(176,326,96,38);
        retry.SetBounds(284,326,122,38);
        force.SetBounds(418,326,122,38);
        Controls.AddRange([status,rows,help,automatic,refresh,back,retry,force]);

        Shown += async (_,_) => await Run(Operation.Inspect);
        refresh.Click += async (_,_) => await Run(Operation.Inspect);
        retry.Click += async (_,_) => await Run(Operation.Retry);
        force.Click += async (_,_) => await Run(Operation.Force);
        back.Click += (_,_) => Close();
        timer.Tick += async (_,_) => await Run(Operation.Retry);
        automatic.CheckedChanged += (_,_) => timer.Enabled = automatic.Checked && !busy;
        FormClosing += (_,e) => e.Cancel = busy && e.CloseReason == CloseReason.UserClosing;
        watch.Tick += (_,_) =>
        {
            if (busy) return;
            try
            {
                if (!vault.StillMounted()) DialogResult = DialogResult.OK;
            }
            catch (Exception ex)
            {
                automatic.Checked = false;
                status.Text = "挂载状态未知。" + ex.Message;
            }
        };
        watch.Start();
        Disposed += (_,_) => { timer.Dispose(); watch.Dispose(); };
    }

    async Task Run(Operation operation)
    {
        if (busy) return;
        timer.Stop();
        busy = true;
        force.Enabled = automatic.Enabled = retry.Enabled = refresh.Enabled = back.Enabled = false;
        try
        {
            if (operation==Operation.Force)
            {
                GuardForm.RequireStopped();
                int identity=vault.MountIdentity();
                if (MessageBox.Show(this,
                    $"确定强制上锁 {vault.Letter}: 吗？\n{vault.Container}\n\n"+
                    UiText.ForceRisk+"\n\n"+
                    "请先保存工作，并确认文件导入和写入均已停止。",
                    "TG-Guard  /  强制上锁",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
                GuardForm.RequireStopped();
                status.Text = $"正在卸载 {vault.Letter}:，如仍有文件占用将强制上锁…";
                await vault.ForceLock(identity);
                return;
            }
            if (operation==Operation.Retry)
            {
                GuardForm.RequireStopped();
                status.Text = "正在尝试正常卸载…";
                try { await vault.Lock(); }
                catch (VolumeBusyException) { }
                if (!vault.Owned) return;
            }
            status.Text = UiText.StillMounted+"正在检测占用进程…";
            rows.Items.Clear();
            var report = await vault.Inspect();
            foreach (var user in report.Users)
                rows.Items.Add(new ListViewItem([user.Name,user.Pid.ToString(),user.Handles.ToString()]));
            status.Text = report.Users.Length == 0
                ? UiText.NoVisibleUsers
                : UiText.StillMounted+$"检测到 {report.Users.Length} 个占用进程。";
            if (report.Incomplete) status.Text += "\n部分设备查询超时，结果可能不完整。";
        }
        catch (Exception ex)
        {
            status.Text = ex.Message;
            automatic.Checked = false;
        }
        finally
        {
            busy = false;
            force.Enabled = automatic.Enabled = retry.Enabled = refresh.Enabled = back.Enabled = true;
            if (!vault.Owned) DialogResult = DialogResult.OK;
            else if (returnToGuard) DialogResult = DialogResult.Cancel;
            else timer.Enabled = automatic.Checked;
        }
    }
}
