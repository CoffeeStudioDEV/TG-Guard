using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TgGuard;

internal static class GuardProcessProtection
{
    const int ExtensionPolicy=6, ImagePolicy=10;
    const uint DisableLegacyExtensions=1, NoRemoteImages=1, NoLowIntegrityImages=2, PreferSystem32=4;
    const uint Dacl=4;
    // Only restrict new handles seeking CREATE_THREAD, VM_OPERATION or VM_WRITE.
    // tgusage still needs DUP_HANDLE for the open-file report.
    const int RestrictedRights=0x0002 | 0x0008 | 0x0020;

    [DllImport("kernel32.dll")]
    static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool SetProcessMitigationPolicy(int policy,ref uint value,nuint size);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetProcessMitigationPolicy(IntPtr process,int policy,out uint value,nuint size);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool GetKernelObjectSecurity(IntPtr handle,uint info,byte[] buffer,uint size,out uint needed);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool SetKernelObjectSecurity(IntPtr handle,uint info,byte[] descriptor);

    internal readonly record struct Status(bool Extensions,bool Remote,bool LowIntegrity,bool SystemFirst,bool Access)
    {
        internal bool Complete=>Extensions && Remote && LowIntegrity && SystemFirst && Access;
    }

    static uint ReadPolicy(int policy)
    {
        if (!GetProcessMitigationPolicy(GetCurrentProcess(),policy,out var flags,sizeof(uint)))
            throw new Win32Exception();
        return flags;
    }

    static void EnablePolicy(int policy,uint requested)
    {
        var flags=ReadPolicy(policy);
        if ((flags & requested)==requested) return;
        flags|=requested;
        if (!SetProcessMitigationPolicy(policy,ref flags,sizeof(uint))) throw new Win32Exception();
    }

    static RawSecurityDescriptor ReadDescriptor()
    {
        var bytes=new byte[2048];
        if (!GetKernelObjectSecurity(GetCurrentProcess(),Dacl,bytes,(uint)bytes.Length,out uint needed))
        {
            if (needed<=bytes.Length || needed>65536+128) throw new Win32Exception();
            bytes=new byte[needed];
            if (!GetKernelObjectSecurity(GetCurrentProcess(),Dacl,bytes,needed,out _)) throw new Win32Exception();
        }
        return new RawSecurityDescriptor(bytes,0);
    }

    static SecurityIdentifier CurrentUser()
    {
        using var identity=WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        return identity.User ?? throw new InvalidOperationException("无法读取当前用户身份。");
    }

    static bool HasRestriction(RawAcl? acl,SecurityIdentifier user)
    {
        if (acl==null) return false;
        int denied=0;
        foreach (GenericAce entry in acl)
        {
            if ((entry.AceFlags & AceFlags.InheritOnly)!=0) continue;
            if (entry is not CommonAce ace || ace.AceQualifier!=AceQualifier.AccessDenied) break;
            if (!ace.IsCallback && ace.SecurityIdentifier==user) denied|=ace.AccessMask;
            if ((denied & RestrictedRights)==RestrictedRights) return true;
        }
        return false;
    }

    static void RestrictSelf()
    {
        var descriptor=ReadDescriptor();
        var acl=descriptor.DiscretionaryAcl;
        if (acl==null) return;
        var user=CurrentUser();
        if (HasRestriction(acl,user)) return;
        acl.InsertAce(0,new CommonAce(AceFlags.None,AceQualifier.AccessDenied,RestrictedRights,user,false,null));
        var bytes=new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(bytes,0);
        if (!SetKernelObjectSecurity(GetCurrentProcess(),Dacl,bytes)) throw new Win32Exception();
    }

    // Unsupported policies must not prevent opening an existing vault to lock it.
    // Report only the independent readback, never a successful API call alone.
    static void Attempt(Action action)
    {
        try { action(); }
        catch (Exception ex) when (ex is Win32Exception or EntryPointNotFoundException or
            UnauthorizedAccessException or InvalidOperationException or ArgumentException or OverflowException) { }
    }

    internal static void Enable()
    {
        Attempt(()=>EnablePolicy(ExtensionPolicy,DisableLegacyExtensions));
        Attempt(()=>EnablePolicy(ImagePolicy,NoRemoteImages|NoLowIntegrityImages));
        Attempt(()=>EnablePolicy(ImagePolicy,PreferSystem32));
        Attempt(RestrictSelf);
    }

    internal static bool? CheckAccess()
    {
        bool? access=null;
        Attempt(()=>access=HasRestriction(ReadDescriptor().DiscretionaryAcl,CurrentUser()));
        return access;
    }

    internal static Status Inspect()
    {
        uint extension=0,images=0;
        Attempt(()=>extension=ReadPolicy(ExtensionPolicy));
        Attempt(()=>images=ReadPolicy(ImagePolicy));
        return new((extension & DisableLegacyExtensions)!=0,(images & NoRemoteImages)!=0,
            (images & NoLowIntegrityImages)!=0,(images & PreferSystem32)!=0,CheckAccess()==true);
    }

    [DllImport("kernel32.dll",SetLastError=true)]
    static extern Microsoft.Win32.SafeHandles.SafeProcessHandle OpenProcess(int rights,bool inherit,int pid);

    // An ACL can be reordered or replaced by an equivalent policy. Verify that
    // at least one permission can actually be obtained before escalating.
    internal static bool LostRestriction()
    {
        foreach (int right in new[]{0x0002,0x0008,0x0020})
        {
            using var handle=OpenProcess(right,false,Environment.ProcessId);
            if (!handle.IsInvalid) return true;
        }
        return false;
    }

#if DEBUG
    internal static void Test()
    {
        Enable();
        var status=Inspect();
        Console.WriteLine(status);
        if (!status.Complete || LostRestriction()) throw new IOException("Windows did not confirm all process protections");
        foreach (int right in new[]{0x0002,0x0008,0x0020})
        {
            using var blocked=OpenProcess(right,false,Environment.ProcessId);
            if (!blocked.IsInvalid || Marshal.GetLastWin32Error()!=5)
                throw new IOException($"Expected access denied for 0x{right:X}");
        }
        using var allowed=OpenProcess(0x1000|0x0040|0x0001,false,Environment.ProcessId);
        if (allowed.IsInvalid) throw new Win32Exception();
        Console.WriteLine("PASS current process only: restricted write and thread requests, allowed query, diagnostics and exit");
    }
#endif
}
