using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace TgGuard;

internal static class CoreLibrary
{
    internal const string FileName = "tgcore.dll";
    static readonly string FullPath = Path.Combine(AppContext.BaseDirectory, FileName);

    // Keep the read-only share and the same mapping for the entire process.
    sealed record VerifiedImage(nint Handle, string Hash, FileStream ReadLock);
    static readonly Lazy<VerifiedImage> Image = new(LoadVerified);

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern nint GetModuleHandleW(string name);

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern nint LoadLibraryExW(string file, nint reserved, uint flags);

    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool GetModuleHandleExW(uint flags, string name, out nint module);

    internal static void RegisterResolver()
    {
        // Returning zero for the core would allow the default DLL search to run.
        NativeLibrary.SetDllImportResolver(typeof(CoreLibrary).Assembly, (name, _, _) =>
            name.Equals(FileName, StringComparison.OrdinalIgnoreCase) ? Image.Value.Handle : 0);
    }

    internal static void EnsureLoaded() => _ = Image.Value;

    internal static bool IsVerifiedModule(nint address) =>
        Image.IsValueCreated && address == Image.Value.Handle;

    internal static bool IsVerified =>
        IsVerifiedModule(GetModuleHandleW(FullPath)) && Image.Value.ReadLock.CanRead;

    internal static string? VerifiedHashFor(string path) =>
        Image.IsValueCreated && FullPath.Equals(path, StringComparison.OrdinalIgnoreCase)
            ? Image.Value.Hash : null;

#if DEBUG
    internal static int TestLoad()
    {
        try { EnsureLoaded(); }
        catch (Exception ex)
        {
            if (Image.IsValueCreated || GetModuleHandleW(FileName) != 0)
                throw new IOException("Rejected sample was mapped", ex);
            Console.Error.WriteLine("REJECT before load: " + ex.Message);
            return 19;
        }
        if (!IsVerified)
            throw new IOException("Missing verified module");
        try
        {
            using var writer = File.OpenHandle(FullPath, FileMode.Open, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
            throw new InvalidOperationException("Core could be opened for writing");
        }
        catch (IOException ex) when ((ex.HResult & 0xffff) == 32) { }
        Console.WriteLine("PASS verified module and write exclusion: " + VerifiedHashFor(FullPath));
        return 0;
    }
#endif

    static VerifiedImage LoadVerified()
    {
        using var resource = typeof(CoreLibrary).Assembly.GetManifestResourceStream("TgGuard.tgcore.sha256")
            ?? throw new IOException("主程序缺少加密核心校验信息。");
        using var reader = new StreamReader(resource);
        string expected = reader.ReadToEnd();

        using var parents = FileProtection.HoldParents(AppContext.BaseDirectory);
        FileStream? file = null;
        try
        {
            file = new FileStream(FileProtection.HoldForLoad(FullPath, directory:false), FileAccess.Read);
            string actual = Convert.ToHexString(SHA256.HashData(file));
            if (!actual.Equals(expected, StringComparison.Ordinal))
                throw new IOException("tgcore.dll 的 SHA-256 与主程序内置值不符，文件可能已被替换或版本不匹配。");
            if (GetModuleHandleW(FileName) != 0)
                throw new IOException("校验前已有同名的 tgcore.dll 加载到当前进程。");

            const uint searchSystem32 = 0x800, pin = 1;
            nint module = LoadLibraryExW(FullPath, 0, searchSystem32);
            if (module == 0) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!GetModuleHandleExW(pin, FullPath, out nint pinned) || pinned != module)
            {
                NativeLibrary.Free(module);
                throw new IOException("无法确认已加载的 tgcore.dll 对应安装目录中的已校验文件。");
            }
            return new VerifiedImage(module, actual, file);
        }
        catch
        {
            file?.Dispose();
            throw;
        }
    }
}
