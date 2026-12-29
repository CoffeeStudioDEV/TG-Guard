using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
namespace TgGuard;

internal sealed class VolumeBusyException() : IOException("加密卷被占用。"+UiText.StillMounted);

internal sealed class Vault(string container, char letter)
{
    const string Core = CoreLibrary.FileName;
    internal delegate bool CreateProgress(int mib);
    [DllImport(Core, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgCreateEx(string path, int mb, IntPtr password, bool exFat, CreateProgress? progress);
    [DllImport(Core, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgMountEx(string path, int letter, IntPtr password, bool readOnly);
    [DllImport(Core, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgCheckMigration(string path,int letter,int identity,bool readOnly);
    [DllImport(Core, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgCheck(string path, int letter);
    [DllImport(Core, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgMountedPaths([Out] char[] paths, int chars);
    [DllImport(Core, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgUnmount(string path, int letter);
    [DllImport(Core, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgMountIdentity(string path, int letter, out int identity);
    [DllImport(Core, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgForceUnmount(string path, int letter, int identity);
    [DllImport(Core, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgLocate(string exe, StringBuilder result, int length);

    public string Root => $@"{letter}:\TG-Guard";
    public string Container => container;
    public char Letter => letter;
    public string Work => Path.Combine(Root, "Desktop");
    public string Data => Path.Combine(Work, "tdata");
    public string Archive => Path.Combine(Root, "Archive");
    public string Downloads => Path.Combine(Root, "Downloads");
    public bool Owned { get; private set; }

    public static Dictionary<char,string> ReadMounts()
    {
        const int stride = 260;
        var buffer = new char[26*stride];
        Check(TgMountedPaths(buffer,buffer.Length));
        var mounts = new Dictionary<char,string>();
        for (int i=0;i<26;i++)
        {
            var start = i*stride;
            if (buffer[start] == 0) continue;
            int end = Array.IndexOf(buffer,'\0',start,stride);
            if (end < 0) throw new IOException("挂载记录不完整。");
            mounts.Add((char)('A'+i),new string(buffer,start,end-start));
        }
        return mounts;
    }

    public static Vault? FindMounted(string path, Dictionary<char,string>? mounts = null)
    {
        Vault? found = null;
        foreach (var (drive,file) in mounts ?? ReadMounts())
        {
            if (!file.Equals(path,StringComparison.OrdinalIgnoreCase)) continue;
            if (found != null) throw new IOException("同一容器出现多个盘符，请在 VeraCrypt 中核实。");
            Check(TgCheck(path,drive));
            found = new Vault(path,drive) { Owned = true };
        }
        return found;
    }

    public bool StillMounted()
    {
        var current = FindMounted(container);
        if (current != null && current.Letter != letter)
            throw new IOException($"卷已改挂到 {current.Letter}:，请返回主窗口刷新。");
        return Owned = current != null;
    }

    public static string? Locate(string exe)
    {
        if (string.IsNullOrEmpty(exe)) return null;
        var portable = Path.Combine(Path.GetDirectoryName(exe)!, "TelegramForcePortable", "tdata");
        if (Directory.Exists(portable))
        {
            Import.CheckPath(portable);
            return portable;
        }
        var buffer = new StringBuilder(260);
        int rc = TgLocate(exe,buffer,buffer.Capacity);
        if (rc == 3) return null;
        Check(rc);
        return buffer.ToString();
    }

    static void Check(int rc, bool unmount = false)
    {
        if (rc == 0) return;
        if (!unmount && rc == 0x20000003)
            throw new UnauthorizedAccessException("密码不正确或容器无法验证，请重试。");
        if ((rc & 0x20000000) != 0)
            throw new IOException(unmount
                ? $"VeraCrypt 驱动拒绝卸载，错误码 {rc & 0xffff}。请检查卷状态和访问权限。"
                : $"VeraCrypt 无法挂载，请检查密码、卷及驱动版本。错误码 {rc & 0xffff}。");
        if (unmount && rc == 170) throw new VolumeBusyException();
        throw new IOException(rc switch {
            86 => "密码必须为 1 至 128 个 UTF-8 字节。",
            34 => "盘符、容器或挂载实例已变化，已停止操作。请重新检测。",
            _ => new Win32Exception(rc).Message + $" ({rc})"
        });
    }

    public async Task<UsageReport> Inspect()
    {
        if (!Owned) throw new InvalidOperationException("加密卷未挂载。");
        Check(TgCheck(container,letter));
        var report = await UsageReport.Read(letter);
        Check(TgCheck(container,letter));
        return report;
    }

    public async Task Unlock(IntPtr password, int createMiB = 0, bool exFat=false, CreateProgress? progress=null)
    {
        await Mount(password,createMiB,exFat,false,progress);
        Prepare();
    }

    internal void CheckMigration(int id,bool readOnly) => Check(TgCheckMigration(container,letter,id,readOnly));

    internal async Task Mount(IntPtr password, int createMiB, bool exFat, bool readOnly, CreateProgress? progress=null)
    {
        if (FindMounted(container) != null) throw new IOException("此容器已挂载，请直接使用已解锁的加密卷。");
        if (letter < 'D' || letter > 'Z' || container.Length > 250
            || !Path.IsPathFullyQualified(container) || container.StartsWith('\\'))
            throw new IOException("请选择本地容器路径（最多 250 个字符）。");
        if (Environment.GetLogicalDrives().Contains($@"{letter}:\"))
            throw new IOException("盘符已被占用，请选择空闲盘符。");
        await Task.Run(() =>
        {
            if (createMiB != 0)
            {
                int result=TgCreateEx(container,createMiB,password,exFat,progress);
                if (result==1223) throw new OperationCanceledException();
                Check(result);
            }
            Check(TgMountEx(container,letter,password,readOnly));
        });
        Owned = true;
        Check(TgCheck(container,letter));
        if (createMiB>0)
        {
            string fs=new DriveInfo(letter.ToString()).DriveFormat;
            if (!(exFat ? fs.Equals("exFAT",StringComparison.OrdinalIgnoreCase) : fs is "FAT" or "FAT32"))
                throw new IOException("Windows 未识别所选文件系统，已停止写入。");
        }
    }

    public void Prepare()
    {
        Check(TgCheck(container,letter));
        foreach (var path in new[] { Root, Work, Archive, Downloads })
        {
            Directory.CreateDirectory(path);
            Import.CheckPath(path);
        }
        if (Directory.Exists(Data)) Import.CheckPath(Data);
    }

#if DEBUG
    internal async Task ReleaseSample()
    {
        Check(TgCheck(container,letter));
        Owned = true;
        await Lock();
    }
#endif

    internal int MountIdentity()
    {
        if (!Owned || !StillMounted()) throw new IOException("加密卷已卸载。");
        Check(TgMountIdentity(container,letter,out int identity));
        return identity;
    }

    public Task Lock() => Dismount(null);
    internal Task ForceLock(int confirmedIdentity) => Dismount(confirmedIdentity);

    async Task Dismount(int? confirmedIdentity)
    {
        if (!Owned || !StillMounted()) return;
        Check(await Task.Run(() => confirmedIdentity is int id
            ? TgForceUnmount(container,letter,id) : TgUnmount(container,letter)), unmount: true);
        if (StillMounted()) throw new IOException("驱动仍报告此卷已挂载。");
    }
}
