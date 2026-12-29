# TG-Guard 3.8.1

Windows x64 原版 Telegram Desktop 启动器。需要 .NET 9 桌面运行时（x64）。轻量安装包内含 TG-Guard 加密核心和从 [VeraCrypt 官方 x64 发行包](https://veracrypt.io/en/Downloads.html) 提取的 1.26.31 签名驱动。单独复制发布目录时，TG-Guard-Start.exe、TG-Guard.exe、tgcore.dll、tgusage.exe 和 VeraCrypt-License.txt 需放在一起，目标机器还需有可用的 VeraCrypt 驱动。

[用 Visual Studio 2022 编译](#vs2022)

## 安装与启动

安装器在写入应用文件前只读检查 VeraCrypt 设备及接口版本。

- 驱动可用时直接继续，无需再次加载、升级或停止。检测不执行卷的挂载或卸载。
- 已安装但已停止时请求 Windows 启动原服务，正在启动则等待就绪。无法确定状态、权限不足或接口不兼容时会提示并停止，不覆盖已有驱动。
- 未安装时，Windows 请求管理员授权。确认后安装器只将内置 veracrypt.sys 安装到系统驱动目录，注册 veracrypt 服务并试启动。接口验证通过后设置为随系统加载。不会安装 VeraCrypt 桌面程序，也不会配置系统盘加密或磁盘过滤器。若发现已有同名驱动文件但服务缺失，会停止并保留文件。驱动为系统级组件，移动或删除 TG-Guard 目录不会移除驱动。

构建时优先使用 obj/veracrypt.sys。缺失时 packaging/extract-driver.ps1 下载并校验官方 x64 MSI，只读提取驱动。构建前再核对驱动的 SHA-256、Authenticode 签名和微软签名证书指纹。MSI 和完整安装向导都不会打进发布包。更新版本时应同步核对 packaging/extract-driver.ps1、packaging/prepare-driver.ps1 和 packaging/DriverPrerequisite.cs 中的校验值。安装包的 --verify-package 自测只解包、检查完整性、验证判断逻辑并在临时目录测试快捷方式，不启动服务或安装驱动。

运行[编译生成](#vs2022)的 `TG-Guard-Setup.exe`，默认位置为 %ProgramFiles%\TG-Guard。可输入其他位置或点「浏览」选择本地文件夹。安装程序会请求管理员授权，默认勾选保护 TG-Guard。快捷方式和托盘由启动安装器的账户创建和运行。原地升级请选择原程序所在文件夹。更换位置不会移动已有加密卷，若原容器尚未保存到配置中，请在「文件加密」中重新选择。设置文件在 %LOCALAPPDATA%\TG-Guard\settings.json，保存路径、盘符和防截屏选项，不存储密码。

- 用桌面或开始菜单的 **Telegram (TG-Guard)** 启动。启动器仅使用独立的快捷方式，不接管系统进程创建。原版 Telegram.exe、任务栏旧图标、tg:// 链接及其他入口可能启动卷外会话，建议将新入口固定到任务栏并关闭 Telegram 自带的自启动。
- 配置完成后，从快捷方式或托盘启动 Telegram 时只显示密码框。若设置窗口已打开，会先收起。点「取消」返回托盘，点「设置」打开主界面。
- 主界面「仅解锁」成功后，点击「启动 Telegram」直接使用本次挂载，无需再次输入卷密码。上锁、重新挂载或重启程序后失效。快捷方式和外部启动请求仍需验证密码。
- 设置窗口关闭或最小化后仍在系统托盘运行，双击盾牌显示设置，右键可启动 Telegram、检测占用、卸载或退出。从「文件加密」管理容器与导入，从「防截屏」即时调整遮挡与提醒，从「启动与托盘」创建或修复启动入口。需要退出时使用托盘菜单。
- TG-Guard.exe 无参数或 --open 表示启动受保护会话。--settings 只打开设置窗口，--inspect 检查已挂载卷的占用。第二次调用时由原托盘实例处理启动、设置和检查请求。快捷方式由安装器在用户确认后创建，也可在界面创建。旧参数 --shortcuts、--installed 以及未知或组合参数均返回退出码 2。
- 正式版不提供通过命令行或托盘实例间通信修改防截屏、截图提醒、开机自启、紧急快捷键和结果显示的接口。这不能阻止同权限程序直接改写用户配置文件或操作界面。

## 权限管理

- 安装时默认保护 TG-Guard.exe、tgcore.dll 和 tgusage.exe。管理员和系统可修改，普通用户可读和运行。Telegram.exe 需手动应用，可能影响自动更新。两项均可在「权限管理」中切换模式，按「应用权限」并在管理员窗口核对路径后生效。按钮上方的状态来自文件当前的权限，单选项仅表示要应用的模式。
- 严格模式下，TG-Guard.exe、tgcore.dll 和 tgusage.exe 仅管理员和系统可访问。桌面、开始菜单和开机启动项使用 TG-Guard-Start.exe。普通用户可以读取和运行这个入口，管理员和系统可以修改。确认 UAC 后，入口会核验同目录主程序的 SHA-256 再启动。需要更改权限时，打开开始菜单的「TG-Guard 设置」。原地升级勾选保护选项会保留已经启用的严格模式。[Windows UAC 工作原理](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- 应用任一模式会替换所列程序文件的访问控制列表，不递归更改父目录、tdata、容器、配置和其他文件。若上级目录允许删除或替换子项，文件仍可能被替换。建议选择受管理员保护的目录。程序文件权限不能阻止进程注入或限制其他程序访问已解锁卷。
- 「设为最高级」需要手动确认，会为本机开启 UAC、安全桌面和始终通知。保留已有的管理员凭据要求。若 UAC 原本已关闭，需要重启 Windows。受管理设备的策略可能覆盖此选择。参见 [Microsoft UAC 策略说明](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration)。

## 进程防护

TG-Guard 在显示密码框前核验安装目录中的 tgcore.dll。构建时计算 SHA-256，随主程序一起发布。启动时以只读共享打开文件，核验成功后按绝对路径加载，并在本次运行中固定使用这个模块。文件缺失、内容不匹配、路径包含链接或有其他程序正在写入时，程序会提示并停止启动。可用可信安装包恢复配套文件。核验依赖主程序和构建环境的完整性。[Windows 加载选项](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw) · [.NET 原生库解析](https://learn.microsoft.com/en-us/dotnet/standard/native-interop/native-library-loading)

每次启动 TG-Guard 时，程序都会向 Windows 申请禁用旧式扩展点、阻止远程和低完整性映像、优先在 System32 查找系统库，并限制当前账户对本进程新申请的创建线程、操作内存和写入内存权限。「进程防护」页显示逐项回读的结果。旧式输入法和依赖全局钩子的工具可能受影响。参见 [Windows 进程缓解策略](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessmitigationpolicy)。

TG-Guard 或当前选中的 Telegram 应用了「仅管理员可读写和运行」，或勾选了「Sysmon（需管理员启动）」时，桌面和开始菜单的快捷方式会请求 UAC 确认。两个程序都恢复推荐权限且取消勾选 Sysmon 后，快捷方式恢复普通用户启动。Sysmon 默认关闭。升级时沿用旧版的管理员启动选项。文件权限以点击「应用权限」并确认后的实际结果为准。如果需要切换正在运行的 TG-Guard 的权限，请从托盘退出后重新打开。

更改 Sysmon 选项时，程序先保存选项，再逐个更新桌面和开始菜单入口。开机启动目录不可写时也可以保存。快捷方式更新失败时，可在「启动与托盘」点击「创建或更新快捷方式」重试。

TG-Guard 在输入密码前检查当前进程对 Telegram.exe 的读取和运行权限。Windows 默认以调用方权限打开可执行文件，Telegram 子进程使用当前账户的普通权限。严格模式可能影响 Telegram 后续读取自身文件或自动更新。[Windows 进程创建与访问上下文](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)

在「进程防护」中可单独勾选「本地扫描」和「Sysmon（需管理员启动）」。勾选至少一种检测方式后可设置自动上锁。两项都关闭时暂停检测和自动上锁，重新勾选后恢复之前的上锁选项。

本地扫描默认开启，检查 TG-Guard 和通过它启动的 Telegram。已锁定且空闲时约每 2 秒检查一次，解锁或执行操作时约每 250 毫秒检查一次。本地扫描对新出现的本地固定磁盘 DLL 执行离线签名验证，识别没有嵌入签名且找不到系统目录签名记录的模块，以及摘要错误或已知吊销的签名。临时目录和默认下载目录保留来源提醒。只短暂加载的模块可能漏报。

勾选 Sysmon 后，TG-Guard 以管理员身份启动时会订阅事件 7、8、25，按进程路径、PID 和启动时间核对身份，并回查最近一分钟内属于本次进程的启动事件。取消勾选会立即停止订阅。运行中重新开启时只处理重新开启后的事件。记录范围取决于系统规则。请复制[规则模板](integrations/sysmon.example.xml)为 `integrations/sysmon.local.xml`，将其中的 `__TG_GUARD_EXE__` 和 `__TELEGRAM_EXE__` 分别替换为两个程序的完整路径，再将规则合并到现有 Sysmon 配置。安装包不覆盖已有 Sysmon 配置。参见 [微软 Sysmon 事件说明](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon)。

「检测到未签名或签名无效的外部 DLL」默认开启。系统目录 System32、SysWOW64、WinSxS 和 .NET 共享运行时目录通常排除在外。对于 tgcore.dll，本地扫描仅放行当前 TG-Guard 进程已经核验并固定的模块。Sysmon 若记录了该模块的 SHA-256，程序还会核对事件中的值。其他同名 DLL 按外部模块检查。签名信息不足时仅提醒。正常的未签名插件也可能触发上锁。写入限制被移除、映像篡改和远程线程调用系统 DLL 加载函数使用另一个开关，默认关闭。

触发后暂停解锁，取消尚未完成的启动和导入，等待正在进行的写入安全返回。程序结束受管 Telegram，先尝试正常卸载加密卷，遇到文件占用时核对挂载身份并强制卸载。未保存的内容可能丢失。确认客户端已退出、卷已卸载后 TG-Guard 才会退出。失败时保留界面并告警。安全响应独立于手动紧急退出的快捷方式清理选项。

这些限制从托管入口开始生效。已有句柄、复制句柄、具备更高权限的进程和已进入进程的代码仍可能影响保护。占用检测需要复制句柄权限。检测和上锁依赖 TG-Guard 本身正常运行。详见 [Windows 进程访问权限](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)。

## 开机自启动与紧急情况

「启动与托盘」中的意外退出通知默认开启。普通和管理员模式均使用 [Windows 任务计划程序](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions) 在当前桌面会话执行临时任务。任务名以 TG-Guard Exit Notice 开头，仅按需运行一次，没有定时或登录触发器。程序无需常驻看门狗、用户密码或 Sysmon 退出事件。

管理员启动时，TG-Guard 在获得管理员权限后才注册同权限的临时任务，限定系统和管理员访问，回读任务权限并核对启动交接。普通启动使用普通权限任务。两种模式均可在「启动与托盘」看到意外退出通知「已开启」。参见 [Windows 计划任务安全上下文](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)。

1. Windows 先运行托盘主程序。主程序持有一个空的退出标记文件。关闭设置窗口只会隐藏到托盘。正常从托盘退出、收到正常关机退出通知或手动关闭退出通知时，会清除标记。
2. 主程序结束后，Windows 再运行一次退出检查。若本次仍有标记，检查程序会弹出置顶警告。确认后清除标记并清理临时任务。检查程序不启动 Telegram，不重新拉起托盘，不操作加密卷。
3. 如果整个任务被终止、系统断电、检查程序启动失败或警告未确认，保留下来的标记供下次启动时补报。重新打开「启动与托盘」会核对当前任务的运行状态。若标记无法写入或被删除，补报也可能失效。

任务计划服务不可用、Windows 拒绝注册或任务权限校验失败时，界面显示「仅下次启动时提醒」。Windows 需要等托盘进程实际结束才能执行后续检查，程序卡住时可能有延迟。启动时已关闭通知、运行中才开启的用户，需从托盘正常退出后重新打开，才能启用即时提醒。开机自启动由下方的独立开关控制。

在「启动与托盘」点「开启自启动」。默认关闭。开启后，TG-Guard 会在当前 Windows 用户的启动文件夹中创建 TG-Guard.lnk，登录时以 --tray 参数驻留。开机启动项保留普通启动标记，由启动器或主程序按同一规则在需要时请求 UAC。若程序已运行，重复的 --tray 请求直接退出。此入口不会打开 Telegram、要求密码或挂载加密卷。点「关闭自启动」可移除本程序的启动快捷方式。

在「紧急情况」页点击快捷键输入框，按下 Ctrl 或 Alt 与字母、数字、F1 至 F11 的组合，可额外搭配 Shift。点「保存并启用」后，只要 TG-Guard 正在运行，切换到其他应用或隐藏到托盘也能使用。初始建议为 Ctrl + Alt + F9，默认未注册。快捷键保存在当前用户的 %LOCALAPPDATA%\TG-Guard\emergency.key，独立于容器配置。「停用快捷键」会释放并清除快捷键。若组合已被占用，请换一个。

按下已启用的快捷键或点击「关闭 Telegram 并上锁」后，不再弹出确认。程序立即结束本次由 TG-Guard 启动的 Telegram 进程，等待其退出，再核实当前容器。只解锁了卷也可紧急上锁。先正常卸载，只有驱动确认存在打开的文件时，才对同一次挂载自动强制卸载。若正在导入，会等待当前操作结束。上锁失败或挂载状态无法确认时，保留托盘和快捷方式，始终发出警告。

「紧急上锁」下面的两个选项独立保存，同时适用于按钮和全局快捷键。

- 「上锁后退出 TG-Guard 并清理快捷方式」默认关闭。结束受管客户端或卸载卷后，确认当前卷已上锁才退出。Windows 退出检查会在主进程结束后清理当前用户桌面和开始菜单里的 Telegram (TG-Guard)，以及开始菜单里的 TG-Guard 设置。只处理目标路径和参数均匹配的入口，不清理开机自启动、原版 Telegram、其他安装副本、配置或加密卷。未使用 Windows 计划任务时，在窗口和托盘关闭后由主程序完成清理。要恢复快捷方式，运行安装目录中的 TG-Guard-Start.exe，在「启动与托盘」点「创建或更新快捷方式」。
- 「紧急上锁完成后通知我」默认开启。保留托盘时使用托盘通知，同时退出 TG-Guard 时在清理后显示 Windows 提示。关闭后仍会提醒上锁或快捷方式清理失败。正常退出、普通上锁和意外退出不会触发紧急清理。

「紧急情况」中的「显示最近一次操作」默认关闭。勾选后只显示此后本次运行中最近一次紧急操作的时间和结果。取消勾选立即清空，不影响 Windows 即时通知和当前卷状态。程序用 %LOCALAPPDATA%\TG-Guard\show-emergency-result.enabled 空文件保存开启偏好，不写入操作详情。

**未保存的修改可能丢失，正在写入的文件可能损坏。** 其他程序、独立启动的 Telegram 和其他容器不在紧急关闭范围内。平时请使用常规退出和上锁。

## 首次加密

1. 从系统托盘彻底退出 Telegram，并关闭原版自动启动。打开 TG-Guard。
2. 核对界面显示的 Telegram 和会话路径。默认优先匹配所选 Telegram.exe 同目录的 tdata，再查找当前用户 AppData\Roaming\Telegram Desktop\tdata。便携版优先识别 TelegramForcePortable 下的会话。若匹配不对，点「设置」指定 Telegram.exe 与会话来源。
3. 新卷默认保存至 %LOCALAPPDATA%\TG-Guard\TG-Guard.hc。已有配置或程序旁已有 TG-Guard.hc 时沿用原路径。可用「新建」换路径，或用「选择」打开已有的标准文件卷。首次设置并确认密码，核对容量、文件系统及来源。只有点击「加密并启动 Telegram」或「创建并解锁」才会开始写入。新卷默认至少 4096 MiB，按会话大小调高，最大 65536 MiB。新卷固定占用所选空间。FAT 单文件须小于 4 GiB。需要更大的附件时请选择 exFAT。检测到已有大文件时自动选择 exFAT。也可打开已有的 NTFS VeraCrypt 标准卷。暂不支持密钥文件、自定义 PIM 和隐藏卷保护。
4. 首次创建并导入 tdata 时，程序会复制和校验文件，重新挂载新卷后询问是否清理原目录。核对两个路径并确认已保管密码。选择「保留原件」或关闭提示不会清理。选择「覆盖并删除原件」会再次逐文件比对，检查通过后覆盖原文件、刷新写入并直接删除，不经过回收站。期间请勿启动 Telegram 或改动目录。文件变化、占用、链接或不支持的文件属性会阻止清理。覆盖开始后若中断，可能只清理了一部分，务必保留加密卷。SSD 磨损均衡、旧版本、系统快照、云端或其他备份可能留下副本，无法保证物理不可恢复。普通解锁、手动导入及扩容不会触发清理。
5. 旧聊天导出及附件可以在「仅解锁」后选择「导入聊天记录或附件」，例如用户下载目录下的 Telegram Desktop。请勿选择包含卷文件的父目录。将 Telegram 的下载位置改为 T:\TG-Guard\Downloads，将聊天导出到 T:\TG-Guard\Archive。盘符不同请相应替换。
6. 从系统托盘退出客户端，确认卷已卸载。再次打开并核对聊天和附件，确认有可用备份后自行处理旧 tdata、导出、下载和回收站中的明文副本。原件未清理前仍可被读取。

## 容器管理

「文件加密」下的「容器管理」在解锁后显示虚拟盘的文件系统、总容量、已用比例和剩余空间，每两秒更新。文件系统和卷头会占用少量空间，因此总容量可能小于容器文件大小。用量进入 80%、90%、95% 区间时会尝试通过系统托盘提醒。不会自动删除文件或扩容。

1. 退出 Telegram，点击「仅解锁」。关闭占用虚拟盘的文件和资源管理器窗口，在「容器管理」点击「扩容」。
2. 选择扩容后的总大小（MiB），输入当前卷密码。支持应用管理的 FAT 和 exFAT 标准文件卷，最高 64 GiB。可在扩容时将 FAT 升级至 exFAT。原卷所在磁盘需额外容纳一整个新卷并留出工作空间，还需要一个临时空闲盘符。例如 4 GiB 扩至 8 GiB，需要额外约 8 GiB 空间。
3. 程序普通卸载原卷并用当前密码只读重挂，向同目录的独立加密卷复制文件和空目录，包括 TG-Guard 目录外的用户文件。跳过系统卷信息目录和回收站，不支持重解析点。新卷会再次以只读方式挂载，逐个核对文件长度与内容。两卷卸载且校验通过后才切换。不要在此期间手动挂载、卸载或修改卷文件。
4. 成功后两卷均已上锁。原文件名和密码继续用于新卷。同目录内 TG-Guard-backup-*.hc 是旧卷的加密备份，确认新卷可用前请保留。若扩容中断，请先检查挂载状态和提示的文件路径。TG-Guard-expanding-*.hc 可能尚未完成校验。

## 日常使用

程序启动、切换容器或回到主窗口时，会读取 VeraCrypt 驱动的挂载列表，并在空闲时每 2 秒复查。选择的容器已经挂载时，程序会核对设备映射、显示「已解锁」和实际盘符，可以检测占用或普通卸载。挂载查询失败时会显示「挂载状态未知」并暂停相关操作。

默认容器不存在且只发现一个具有 TG-Guard 工作目录的已挂载文件卷时，会优先显示该卷。存在多个候选项时，用「切换加密卷」选择。识别本身不会启动 Telegram、创建目录或修改文件。关闭设置窗口不会卸载，退出托盘程序时会尝试普通卸载。

- 用「解锁并启动 Telegram」。默认自动选中程序旁的 TG-Guard.hc，其他位置请选原容器和相同盘符。密码只在本程序输入，未保存或传给外部命令行。请妥善保管密码。核对驱动挂载路径和盘符映射后，程序用 -workdir 指向卷内 Desktop 目录。旧快捷方式和外部链接可能开启卷外的客户端。
- 完全退出本程序启动的 Telegram 后自动尝试卸载，托盘最小化不会上锁。仅导入时请点「卸载并上锁」。占用、崩溃、重启或外部卸载后可在 VeraCrypt 中检查状态。不要强制卸载正在写入的卷。
- 保护范围为卷卸载后的本地文件，不改变云端或通信加密。卷挂载期间同一账户下的软件仍可能读取数据。不能抵御已控制电脑或记录口令的木马，也不包括卷外日志和系统缓存。

## 防截屏与截图提醒

「防截屏」页顶部的「TG-Guard 窗口防截屏」独立于 Telegram 开关，默认黑屏。选择后主窗口立即切换，新打开的创建密码框、解锁框、占用检测和导入进度窗口沿用这个选择。偏好保存在当前用户目录，命令行无法切换。

- 选择「无」允许截图和录屏捕获 TG-Guard 窗口及密码框，不影响 Telegram 的独立设置。
- 黑屏模式使截图中的窗口区域变黑。
- 透明模式让截图跳过这个窗口，**会露出后面的桌面或其他应用**。需要 Windows 10 2004 或更高版本。系统无法应用透明保护时，新建窗口会尝试黑屏。

两种模式都不改变本机窗口外观。保护依赖 Windows 的 [SetWindowDisplayAffinity](https://learn.microsoft.com/zh-cn/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity)，限支持该机制的捕获方式。系统文件选择器、标准消息框、托盘菜单和通知不在上述窗口保护范围内。

在「防截屏」页勾选「Telegram 防截屏」，从受保护入口打开 Telegram。聊天窗口不显示额外提示。状态栏分别统计已确认原生保护和使用跟随遮挡的可见窗口。

**原版客户端**使用跟随遮挡。TG-Guard 订阅该客户端进程的[窗口位置和拖动事件](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwineventhook)，收到事件后更新遮挡位置。移动时各边临时增加 64 像素，收到移动结束事件或约 75 毫秒没有位置变化后恢复。另每 150 毫秒复查可见窗口和重叠区域。窗口最小化或隐藏后移除遮挡。事件异步送达，快速移动、缩放、跨屏和特殊形状窗口仍可能短暂露出内容。直接捕获单个窗口、部分录屏方式和外部摄像可能绕过保护。

**可选的原生保护**需要客户端配合。[Windows](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity) 要求由窗口所属进程设置显示保护。仓库附带适用于 [Telegram Desktop Windows 主窗口](https://github.com/telegramdesktop/tdesktop/blob/dev/Telegram/SourceFiles/platform/win/main_window_win.cpp) 的[源码补丁](integrations/tdesktop-window-protection.patch)。补丁需要在 Telegram Desktop 源码根目录用 git apply 应用并单独构建，安装包不包含修改后的 Telegram。TG-Guard 不会替换客户端或向其注入代码。

TG-Guard 启动客户端时通过环境变量 TG_GUARD_WINDOW_PROTECTION 传递开关。值为 1 时，带补丁的客户端在初始化主窗口时请求 WDA_MONITOR。修改这项原生设置需退出并重新启动客户端。TG-Guard 仅对 Windows 确认已启用显示保护的窗口撤掉遮挡，无法确认时继续跟随。独立媒体窗口等其他窗口也逐个检查。任何模式都不能保证抵御已控制本机的恶意软件。

勾选「截图和录屏提醒」，从 TG-Guard 启动 Telegram。程序监听 Windows 实时事件，在 Telegram 窗口可见或刚被遮住的 3 秒内发送 Windows 通知。点击通知可查看最近 30 条提醒。进程编号仅用于关联事件和去重，不查询进程名，不显示来源程序。记录仅保存在内存中，不监视剪贴板、截图文件或其他程序的日志。

| 提醒 | 依据与限制 |
| --- | --- |
| 检测到截图或录屏活动 | 收到 [Windows Graphics Capture](https://learn.microsoft.com/en-us/windows/apps/develop/media-authoring-processing/screen-capture) 的捕获启动事件。 |
| 检测到桌面复制会话 | 发现 [DXGI 桌面复制](https://learn.microsoft.com/en-us/windows/win32/direct3ddxgi/desktop-dup-api) 会话创建，无法确认是否已读取画面。 |
| 疑似有程序读取屏幕 | 根据 Win32k 图形对象的创建和释放顺序推断 GDI 桌面读取。取色等操作也可能触发。不同系统版本、显卡和接口可能产生不同结果。 |

点「截图自测」可独立检测 GDI 事件和通知通路。自测只读取按钮上的一个像素，不保存画面，无需解锁容器。若历史中已有结果但没有弹窗，请检查 Windows 通知和勿扰设置。若未收到 GDI 事件，请查看连接状态和系统支持情况。状态栏列出已连接的事件源，连接成功不保证覆盖所有截图方式。

上述提醒均无法确认截图是否包含 Telegram。直接读取单个窗口、监听前已开始的录制或其他方式可能漏报。提醒本身不会阻止截图。连续读屏会合并提醒，避免反复弹窗。

若 Windows 不允许[启动实时事件跟踪](https://learn.microsoft.com/en-us/windows/win32/api/evntrace/nf-evntrace-starttracew)，防截屏页会提示订阅失败。TG-Guard 不会自行提权或修改账户权限。关闭提醒、退出客户端或关闭 TG-Guard 时停止订阅。检测是否可用不影响窗口保护。

## 退出后提示占用

如旧版托盘仍在运行，可用新版 TG-Guard.exe --usage-dialog 单独打开已保存容器的占用检测。该入口默认不自动重试，不启动 Telegram，也不会自动上锁。请先暂停旧窗口的定时重试，确认导入和写入已结束。

从 Telegram 托盘菜单退出后，程序先通知 Windows 即将移除该盘符，再请求 VeraCrypt 正常卸载。驱动报告卷被占用时，TG-Guard 会打开检测窗口，列出当前会话中可访问的占用进程、PID 和打开的句柄数。若只是想检查，先退出客户端，在已解锁的主界面点「检测占用」。

可从托盘选择「检测占用」或运行 TG-Guard.exe --inspect。手动检查默认不自动卸载。

保存工作并关闭相关文档或文件夹窗口，点「刷新占用」或「重试上锁」。自动弹出的检测窗口默认每 10 秒尝试普通卸载，关闭窗口会停止重试。手动打开时可自行勾选定时重试。请以卸载成功为准，列表为空不代表卷已锁定。

若普通卸载仍报告文件占用，请先完全退出 Telegram，保存工作并停止对该卷的写入。点「重试上锁」右侧的「强制上锁」，核对确认框中的盘符与容器路径。默认选「否」。确认后程序核对挂载实例并先尝试普通卸载，仅在仍有文件占用时请求 VeraCrypt 强制卸载当前卷。程序不会结束占用进程。强制卸载可能导致未保存的修改丢失或正在写入的文件损坏。请等待驱动确认卷已卸载。自动重试不会执行强制卸载。

检测器只汇总指向目标卷的磁盘句柄，不读文件内容，不记录文件名。受权限、系统服务、驱动或设备响应时间影响，结果可能不完整。部分查询超时会提示。若始终无法卸载，请先关掉浏览该盘的资源管理器窗口，检查是否仍有终端以卷内目录为当前目录。

## Windows 隔离与防注入方案（评估中）

以下是后续开发建议。卷解锁期间，同一账户下的其他程序仍可能读写文件。

### 优先保护程序文件

检查安装目录和可替换该目录的上级目录，日常使用的账户只需读取和执行。将可写的容器、设置、缓存与程序文件分开，并验证 Telegram 的更新流程。不要直接对整个 Telegram 目录递归收紧权限。

启动前可先核对 Telegram 的发布者和签名。自编译客户端与 TG-Guard 组件需要单独的信任依据，例如受保护的发布清单和签名。仅检查文件名或将校验值放在同一个可写目录，无法抵御程序与清单同时被替换。可参考 [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust) 和 [Windows 动态库加载安全](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-security)。

### 限制已解锁卷的访问

- FAT 和 exFAT 不提供文件访问控制列表。NTFS 支持权限控制，但系统按访问令牌中的身份授权。同一账户的普通桌面程序通常共享该身份，不能只靠 NTFS 区分 Telegram 与其他程序。隐藏盘符不会改变权限。详见 [文件系统能力对比](https://learn.microsoft.com/en-us/windows/win32/fileio/filesystem-functionality-comparison) 和 [文件访问检查](https://learn.microsoft.com/en-us/windows/win32/fileio/file-security-and-access-rights)。
- 不新增驱动时，优先试验专用标准账户和独立登录会话。在该会话内运行 TG-Guard 与 Telegram，用已有的标准 NTFS 加密卷。由专用账户控制容器文件、卷内目录及其所有权，普通桌面账户不获得读取和修改权限。逐项检查根目录继承、已有子项和显式授权。先在新样本卷验证，保留旧卷。当前新建和扩容仅支持 FAT 与 exFAT，不能直接把原卷就地改成 NTFS。
- 专用账户中运行的其他程序仍可能访问数据。需要进一步隔离时，可在独立的 Hyper-V 虚拟机内解锁和运行客户端，关闭不需要的剪贴板和驱动器共享。若需导出，使用明确选择文件的出口。给日常桌面的 Explorer 普遍授权，会重新开放同身份程序的访问。参见 [Hyper-V 设备共享](https://learn.microsoft.com/en-us/windows-server/virtualization/hyper-v/enhanced-session-mode)。
- 这些设计主要防范普通权限的其他应用。管理员、内核恶意代码、已被控制的受信进程和宿主机上的键盘或屏幕窃取仍需单独考虑。

### 降低进程注入风险

1. TG-Guard 已在托管入口启用进程保护，具体状态见「进程防护」。后续可评估进程创建阶段的策略。
2. Telegram 在 GuardForm.StartClient 启动。要从创建时生效，可通过 [进程创建属性](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute) 为这个子进程单独设置策略。保持原有工作目录、独立参数和环境变量，并校验实际应用结果。旧式扩展点保护可能影响输入法和辅助功能，应单独验证。
3. 这些限制不会全面禁止跨进程内存写入或线程操作。进一步隔离需结合不同账户和 [进程对象的访问权限](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)，同时保留 TG-Guard 等待、检测退出和紧急关闭受管进程的能力。不要一律启用仅微软签名或禁止动态代码，前者会影响第三方模块，后者会影响 .NET 即时编译。参见 [Windows 漏洞利用防护说明](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)。

验收时在独立样本环境检查普通账户对卷根目录和已知文件路径的读写均被拒绝，专用账户仍可读写。重复挂载、切换账户和重启后复查。分别回归中文输入、文件选择、Telegram 更新、通话、托盘、密码框、自动上锁和紧急上锁。策略应用失败时应显示真实状态。

## 源码与构建

C 核心位于 [native/core.c](native/core.c)。[vendor](native/vendor) 包含 [VeraCrypt 1.26.24](https://github.com/veracrypt/VeraCrypt/tree/VeraCrypt_1.26.24) 的源文件和[许可](native/vendor/License.txt)。构建时从 Fat.c 选取文件系统初始化逻辑，链接原版 AES、XTS、CRC 和字节序模块。卷头布局改编自 Volumes.c，主备卷头使用独立盐，Windows CNG 提供随机数和标准 PBKDF2-HMAC-SHA512。C 核心使用 Apidrvr.h 对接已安装的驱动，实现实时透明加解密。C# WinForms 管理窗口、流程与目录遍历，逐文件复制和校验由 C 执行。未包含自制驱动。

<a id="vs2022"></a>
### 用 Visual Studio 2022 编译

1. 用 Visual Studio Installer 导入 [VS2022/.vsconfig](VS2022/.vsconfig)，或手动选择「.NET 桌面开发」和「使用 C++ 的桌面开发」。确认已安装 .NET 9 SDK、.NET Framework 4.8 目标包、MSVC v143 x64 和 Windows SDK。
2. 打开 [VS2022/TG-Guard.sln](VS2022/TG-Guard.sln)，等待项目还原。选择 `x64` 和下表中的配置，按 `Ctrl+Shift+B` 生成解决方案。
3. 调试时将 `TG-Guard` 设为启动项目，按 `F5` 打开设置。普通启动会使用当前用户的配置，可能唤起已有托盘实例或请求管理员权限。只看样例界面可选 `TG-Guard (Debug UI sample)`，仅限 Debug。

| 配置 | 默认生成的项目 | 主要输出 |
| --- | --- | --- |
| Debug | TG-Guard、tgcore、tgusage、CustomWindow 测试程序 | `bin\Debug\net9.0-windows\TG-Guard.exe` 和 `obj\probe\CustomWindow.exe` |
| Release | TG-Guard、tgcore、tgusage、TG-Guard-Start、TG-Guard-Setup | `bin\VS2022\Release\TG-Guard\` 和 `bin\VS2022\Release\TG-Guard-Setup.exe` |

Release 会生成单文件主程序，依次校验核心、生成启动器、校验驱动并打包。首次打包若没有缓存的驱动或 MSI，需要联网下载官方 MSI。构建过程只提取和校验驱动。解决方案中的 Integrations 收录了可选的 Sysmon 规则与 Telegram 源码补丁，不会自动应用。

### 自定义构建

在解决方案的 Build 文件夹中打开 [TG-Guard.props](VS2022/TG-Guard.props)。`TgVersion` 统一设置主程序、启动器和安装器的版本号，`TgToolset` 和 `TgWindowsSdk` 控制原生项目的工具集和 SDK。只在本机生效的设置可写入 `VS2022\Local.props`，保存后重新加载解决方案。以下示例将 Release 输出改为 `bin\MyOutput\Release\`，把驱动缓存放在 `obj\drivers\`。

~~~xml
<Project>
  <PropertyGroup>
    <TgPackageRoot>$(TgRoot)bin\MyOutput</TgPackageRoot>
    <TgDriverCache>$(TgRoot)obj\drivers</TgDriverCache>
  </PropertyGroup>
</Project>
~~~

从项目根目录也可以用 Windows PowerShell 或 PowerShell 7 调用相同的 VS 2022 构建流程。去掉 `-Rebuild` 即可增量生成。

~~~powershell
powershell.exe -NoProfile -File .\VS2022\build.ps1 -Configuration Debug
powershell.exe -NoProfile -File .\VS2022\build.ps1 -Configuration Release -Rebuild
~~~

运行 `dotnet build -c Debug` 可单独编译主程序及其两个原生组件。要生成安装包，请使用上面的 Release 命令。

### 样本测试

volume 测试需要空闲 T 盘及 512 MiB 空间。仅 Debug 测试用一次性随机口令调用官方客户端检查互操作。gate 测试使用单独的 32 MiB 临时卷及模拟客户端验证取消、错误密码、正确密码、托盘唤起和上锁。测试不加载个人会话。

~~~powershell
dotnet build -c Debug
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test files
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test busy
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test force-lock
bin/Debug/net9.0-windows/TG-Guard.exe --self-test emergency
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test startup
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test volume
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test screen
bin/Debug/net9.0-windows/TG-Guard.exe --self-test own-window
bin/Debug/net9.0-windows/TG-Guard.exe --self-test formats
bin/Debug/net9.0-windows/TG-Guard.exe --self-test expand
bin/Debug/net9.0-windows/TG-Guard.exe --self-test grow-4g
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test motion
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test notification
powershell.exe -NoProfile -File .\VS2022\build.ps1 -Configuration Debug -Target CaptureSample
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test capture-events
dotnet bin/Debug/net9.0-windows/TG-Guard.dll --self-test ui
bin/Debug/net9.0-windows/TG-Guard.exe --self-test core
bin/Debug/net9.0-windows/TG-Guard.exe --self-test launch-modes
bin/Debug/net9.0-windows/TG-Guard.exe --self-test protection
bin/Debug/net9.0-windows/TG-Guard.exe --self-test gate
~~~

参考 [VeraCrypt 卷格式](https://veracrypt.io/en/VeraCrypt%20Volume%20Format%20Specification.html)、[安全模型](https://veracrypt.io/en/Security%20Model.html)、[Telegram 启动参数](https://github.com/telegramdesktop/tdesktop/blob/dev/Telegram/SourceFiles/core/launcher.cpp) 和 [Windows 显示保护接口](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowdisplayaffinity)。
