using System.ComponentModel;
using System.Diagnostics;

namespace TgGuard;

internal record VolumeUser(int Pid, string Name, int Handles);
internal record UsageReport(VolumeUser[] Users, bool Incomplete)
{
    public static async Task<UsageReport> Read(char drive)
    {
        var options = new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "tgusage.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true
        };
        options.ArgumentList.Add(drive.ToString());
        using var helper = Process.Start(options) ?? throw new IOException("无法启动占用检测。");
        var output = helper.StandardOutput.ReadToEndAsync();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        try { await helper.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            if (!helper.HasExited) helper.Kill();
            throw new IOException("占用检测超时，请稍后刷新。");
        }
        if (helper.ExitCode is not (0 or 6))
            throw new IOException($"占用检测不可用（{helper.ExitCode}）。请检查卷是否仍处于挂载状态。");

        var counts = new Dictionary<(int pid, long started), int>();
        foreach (var line in (await output).Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var fields = line.Trim().Split(' ');
            if (fields.Length != 3 || !int.TryParse(fields[0], out var pid)
                || !long.TryParse(fields[1], out var started) || !int.TryParse(fields[2], out var count)) continue;
            counts[(pid,started)] = counts.GetValueOrDefault((pid,started)) + count;
        }

        var users = new List<VolumeUser>();
        foreach (var ((pid,started),count) in counts)
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                if (p.StartTime.ToFileTimeUtc() == started && !p.HasExited)
                    users.Add(new(pid,p.ProcessName,count));
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
            {
                // Process exited or became inaccessible between the snapshot and the UI.
            }
        }
        return new(users.OrderByDescending(p => p.Handles).ToArray(), helper.ExitCode == 6);
    }
}
