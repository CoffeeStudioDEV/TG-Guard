using Microsoft.Win32;
using System.Diagnostics;
using System.Text.Json;

namespace TgGuard;

internal sealed record Profile(string Telegram, string Container, string Drive, bool Screen, string? Source = null,
    bool CaptureAlerts = true)
{
    internal static readonly string DirectoryPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TG-Guard");
    static string Settings => Path.Combine(DirectoryPath,"settings.json");
    internal static string DefaultVolume
    {
        get
        {
            var legacy=Path.Combine(AppContext.BaseDirectory,"TG-Guard.hc");
            return File.Exists(legacy) ? legacy : Path.Combine(DirectoryPath,"TG-Guard.hc");
        }
    }

    internal static Profile? Load()
    {
        if (!File.Exists(Settings)) return null;
        var saved = JsonSerializer.Deserialize<Profile>(File.ReadAllText(Settings));
        if (saved == null || string.IsNullOrEmpty(saved.Container) || !Path.IsPathFullyQualified(saved.Container)
            || saved.Drive is not { Length: 1 } || saved.Drive[0] is < 'D' or > 'Z')
            throw new InvalidDataException("配置无效，请重新选择 Telegram 和容器。");
        return saved;
    }

    internal void Save()
    {
        Directory.CreateDirectory(DirectoryPath);
        var temp = Settings + "." + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllText(temp,JsonSerializer.Serialize(this));
            File.Move(temp,Settings,true);
        }
        finally { File.Delete(temp); }
    }

    public static bool ValidExe(string? path) => !string.IsNullOrEmpty(path)
        && Path.IsPathFullyQualified(path) && !path.StartsWith('\\') && File.Exists(path)
        && Path.GetFileName(path).Equals("Telegram.exe",StringComparison.OrdinalIgnoreCase);

    static IEnumerable<string?> Candidates()
    {
        foreach (var p in Process.GetProcessesByName("Telegram"))
        {
            string? exe = null;
            using (p)
            {
                try { exe = p.MainModule?.FileName; }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            }
            yield return exe;
        }
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
        {
            using var registered = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\App Paths\Telegram.exe");
            yield return (registered?.GetValue("") as string)?.Trim('"');
            using var handler = hive.OpenSubKey(@"Software\Classes\tg\shell\open\command");
            if (handler?.GetValue("") is string command && command.StartsWith('"') && command.IndexOf('"',1) is > 1)
                yield return command.Split('"')[1];
        }
        yield return Path.Combine(AppContext.BaseDirectory,"Telegram.exe");
        foreach (var folder in new[] { Environment.SpecialFolder.ApplicationData,
            Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.ProgramFiles,
            Environment.SpecialFolder.ProgramFilesX86 })
            yield return Path.Combine(Environment.GetFolderPath(folder),"Telegram Desktop","Telegram.exe");
        foreach (var disk in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed))
            foreach (var sub in new[] { "Program", "Program Files", "Apps", "" })
                yield return Path.Combine(disk.Name,sub,"Telegram Desktop","Telegram.exe");
    }

    public static string Detect()
    {
        var candidates = Candidates().Where(ValidExe).OfType<string>().Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        return candidates.FirstOrDefault(p => Directory.Exists(Path.Combine(Path.GetDirectoryName(p)!,"tdata")))
            ?? candidates.FirstOrDefault() ?? "";
    }

    internal static string LaunchTelegramPath()
    {
        try
        {
            string? saved=Load()?.Telegram;
            return ValidExe(saved) ? saved! : Detect();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            // The settings window handles an invalid profile after startup.
            return "";
        }
    }

    internal static void CreateLinks(string testFolder = "",string telegram = "") =>
        GuardLinks.Create(Environment.ProcessPath ?? throw new IOException("未找到启动器。"),testFolder,false,telegram);
}
