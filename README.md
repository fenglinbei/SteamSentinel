# SteamSentinel Steam 红信安全工具

<img src="SteamSentinel.App/Assets/App.png" width="96" height="96" alt="SteamSentinel 应用图标" />

SteamSentinel 是面向 Windows 的本地优先扫描、辨别、隔离与 Steam 恢复工具，针对已观察到的 Steam / Wallpaper Engine / VPet“假红信”诈骗链及相近落地方式。当前源码版本为 **0.5.2 预发布版**，支持 Schema v3 规则热更新（向下兼容 v1/v2，默认基线规则版本 `2026.12.13.1`）。本版核心能力包括：

1. **Schema v2 声明式规则大脑与防降级水位线**：支持 `RevokedRuleIds` 误报撤回、`DeclarativeFamilyDefinition` 声明式家族拓展（安全路径模板 + Broker 闭环校验）、`%PROGRAMDATA%` / `%LOCALAPPDATA%` 双层签名规则库取高版本、`HKLM` 单调防降级水位线与 `RemoteUpdateManifest` RSA-PSS/SHA-256 验签。
2. **检测纵深升级**：新增基于官方清单与离线 Authenticode 签名的 Steam 敏感目录未知无签名侧载 PE 差集检测（`STEAM-UNLISTED-UNSIGNED-BINARY`）、`BoundedPayloadUnpacker`（16 MiB/深度 3 纯内存 `GZip` / `Deflate` / `Costura.Fody`、`AES-CBC` / `AES-ECB` `.cctor` 解密与 PowerShell `-enc`/`FromBase64String` 静态展开），以及开始菜单 `Startup` 目录 `.lnk` / 脚本 / PE 查杀。
3. **透明联网更新、证书钉扎直下与静默安装**：首次启动弹出透明联网引导（默认推荐「自动更新病毒规则库 + 新版本提醒」，也可切换「纯离线手动模式」）；所有规则与清单经本地内置公钥 RSA-PSS 验签，安装包下载强制执行 `SHA-256`、离线 Authenticode 与内置发布者证书指纹钉扎（仅对匹配指纹且缺本地信任根的官方安装包放行，免打开发布页即可按 `/SP- /SILENT /CLOSEAPPLICATIONS /NORESTART` 静默升级并优雅退场，失败即物理删档）。
4. **零 PII 加密诊断短码（阿里云 `https://sentinel.yoxu.me`）**：支持一键生成经 `TelemetrySanitizer` 脱敏瘦身（抹除 Windows 用户名/主机名/SID 与非工坊私人文件名，保留公开工坊路径与恶意证据）的 `Brotli` + `AES-256-GCM` + `RSA-4096 OAEP-SHA256`（`SSDIAG1`）加密信封，经 `MicroPow` 提交获取 `SS-XXXX-XXXX` 只写诊断短码并在本地 `%LOCALAPPDATA%\SteamSentinel\SentTickets\` 留档（无设备指纹、不落盘 IP）；Opt-in 匿名脉冲雷达默认严格关闭。
5. **Steam 账号四步保库存止损向导**：清毒处置后自动通过 `SteamAccountExposureAssessor` 只读脱敏解析 `loginusers.vdf`（仅留首尾掩码与 SteamID64 末 4 位，不触碰密码/Sentry/Token），在处置结果页呈现暴露等级与四步交互止损清单（核销异常 API Key / 手机端踢出其他设备 / 检查交易与市场挂单 / 改密与更新救援码）。
6. **纯 Win32 轻量主动托盘哨兵与右键沙箱预检**：所有主动开关默认严格关闭，按需在设置页开启；严格零驱动、零游戏注入、零打开游戏/`steam.exe` 进程内存且绝不后台自动删文件。覆盖 Steam 核心防篡改/Run/IFEO 咽喉监控、工坊与 Mod 增量落盘 `BelowNormal` 隔离微扫（向手动扫描自动让行）、无抢焦点 `GuardAlertWindow` 红色反诈预警卡、`--tray` / `--inspect` 单实例 IPC 路由、资源管理器右键「用 SteamSentinel 沙箱预检」（`HKCU`）及安装/卸载干净清理。
7. **0.5.1 扫描精准降噪、安全备份重建与 Schema v3 规则扩展**：规则载荷升级至 Schema v3（新增 `VerifiedSteamBinaryHashes` 与 `KnownLocalCaHints`，外层信封封顶 v2 保持与 `0.5.0` 客户端兼容）；增强 Steam 多渠道与已校验副 `.installed` 清单检索，为 `.crypt`/`.md5` 伴随旧组件与旧版 CEF 遗留文件提供默认不勾选、64 MiB 流式可回滚移除；新增辅助/有效签名备份 PE、第三方杀毒下仅防火墙关闭与空工坊目录降噪及物理 `Root` 未知自签根 CA 只读提示，并扩展零隐私排障元数据与待确认横幅三分支。
8. **0.5.2 PE 扩展名不符分级降噪、压缩包目标列展示优化与删档竞态修复**：`CONTENT-EXTENSION-MISMATCH` 将显式 PE 备份/禁用双后缀（如 `*.dll.old`/`.bak`/`.backup`/`.disabled`/`.failed`）与精确匹配的 Unity Burst `lib_burst_generated.data` 降级为 `Low (15)`（自动折叠进「信息与参考」），泛用 `.dat`/`.data`/`.bin` 降级为 `Medium (40)`（保留复核、不误弹增量红卡），欺骗性伪装与未签名单后缀备份保持 `High (65)`，不跳过任何实质检测；主/参考结果表「目标」列紧凑展示压缩包内部路径并在悬停时显示完整 `ContentPath`；`SecureFileLease.DisposeAsync` 增加有界 `DELETE_PENDING` 等待（默认 5 秒，超时仍 fail-closed），消除杀软短时只读扫描大文件导致的删档误报。全量自检门禁基线更新至 **4495** 项（其中依赖 `SeSecurityPrivilege`/管理员令牌的 Broker 套件需提权运行，完整 L2/L3 门禁在管理员终端或 CI Runner 下执行）。详见 [CHANGELOG](CHANGELOG.md)。

界面固定按高置信与安全边界判定哪些项可直接勾选清理，其余高风险但不能一键自动删除的线索留在主表（无勾选框）供人工核对或进一步检查，原始规则、分数与证据保留在导出报告及“详细信息”（默认折叠、按需点击展开）。详见 [CHANGELOG](CHANGELOG.md)。

`steam.cfg` 现在可精确清除启用的禁更或强制离线设置，包括 `BootStrapperInhibitV3`，保留其他设置、注释及文件编码。Steam 根目录的远程调试标记、已确认指向当前安装 Steam.exe 的 Run 命令和支持的快捷方式，可在预览确认后分别移除标记或仅去掉 `-cef-enable-debugging`。这些配置可能来自合法扩展，存在配置本身不证明恶意；不会按 `361` 等名字直接删除自启动项。

0.3.3 新增深空当铺 SteamAlert Mod 检测。完整扫描可识别已知下载器、常驻宿主及独立核心 DLL。新变体的托管代码行为和 Steam 界面脚本单独列出供复核。建议先检查两个 Mod 目录，再核对常驻文件、自启动项和受影响的 Steam 界面文件。[本轮发行说明](docs/RELEASE-0.3.3-preview.1.md)。

当前源码已接入 Steam 脚本修复。完全退出 Steam 后，在同一次处置预览中核对“修复 Steam 脚本”和相关恶意组件清理项。工具先处理相关组件，再备份原脚本，用等长空白清除完整确认的固定注入尾段，保留其余字节。逐项结果会显示修复及复验状态。其他本机脚本加载和未确认修改继续供人工复核。原文件中被覆盖的 source map 注释需要可验证的原始来源才能恢复。

0.3.2 允许符合现有证据要求的精确文件从任意普通本地目录进入预览，包括 Windows 或 Program Files 中通过保护检查的普通文件。列表提前区分待确认、敏感位置需核验和阻断；范围说明并入原确认窗口，新增独立授权弹窗为 0，每批原有最终确认继续保留。详见[本轮发行说明](docs/RELEASE-0.3.2-preview.1.md)。

0.3.1 的大规模诊断计数、批准预算同步和大型病例保存修复继续保留。病例以校验分片原子保存，兼容读取旧病例；回退至 0.3.0 前请导出完整记录包并保留整个病例目录。见[0.3.1 兼容说明](docs/RELEASE-0.3.1-preview.1.md)。

兼容修订 5 的启动机制继续保留，使用同一个完整安装包，由原生启动器先核验文件并检测实际宿主；只有确认已知 CET 初始化错误后，才尝试随包提供的兼容宿主。未知启动错误停止并保存本地报告，运行时错误也可取得报告路径，不自动上传。标准宿主保留 CET；兼容模式只关闭本程序宿主的该项保护，不修改系统安全设置。详见[启动兼容说明](docs/RELEASE-0.3.0-preview.5.md)。

公开检测版的发行附件提供 SteamAlert 样本和正常 Mod 对照的静态检测结果；本次本地预览的构建身份、自测及签名状态以随包记录为准。范围授权和大规模扫描的历史专项记录可在 [0.3.2 发行页](https://github.com/fenglinbei/SteamSentinel/releases/tag/v0.3.2-preview.1) 查看。

处置修订 4 的恢复逻辑继续保留：启动时核验旧操作；确认已结束后恢复新方案入口，旧未知结果保留，旧计划不重放。按钮不可用时提供“检查并继续／重新扫描／查看记录”，无需删除病例或手工改配置。详见[处置恢复说明](docs/REMEDIATION-RECOVERY-0.3.0.md)。

规则修正 3 的风险定性继续保留：通用词语共现仍是复核线索，不会自动变成已知恶意；保守模式继续拒绝据此清理。激进模式的手动选择有单独标记并保留原发现。`.node` 原生模块兼容、历史路径低风险观察及精确强证据按各自规则处理。见[误报修正说明](docs/FALSE-POSITIVE-CORRECTION-0.3.0.md)。

本包使用 `CN=fenglinbei` 自签名证书，没有公共受信任证书链或时间戳，Windows 仍可能提示发布者不受信任。身份以 `VERSION.txt`、`SIGNING.txt`、发行附件 `PUBLICATION-IDENTITY.json` 和 `RELEASE-METADATA.json` 为准。项目尚未完成外部安全审计；暂停项及已接受覆盖缺口见发布索引。

**当前暂停系统 AMSI 增强入口及实际调用**；缺少该增强项不会单独使基础扫描显示“扫描不完整”。历史报告保持原样，真正的读取、密码、格式或缺卷等检查缺口仍会显示。无需为基础扫描安装 Norton。

[English quick start](docs/QUICKSTART.en.md) covers installation, language selection, results, remediation, reports and rollback.

它的定位是：让不想临时安装 360、卡巴斯基等完整安全套件的用户，也能快速对当前电脑做一次 Steam 垂直场景检查和可回滚处置。启发式能力不会因为专业杀毒软件存在而关闭。独立强证据及激进模式新增的可疑文件候选均须由用户核对目标和影响；后者不会被重新标为已知恶意。

## 主要能力

“语言 / Language”支持自动 / 简体中文 / English，保存后**立即热切换生效（无需重启）**，并保留当前扫描结果与勾选状态。Markdown 报告和记录包可单独选择本次导出语言；同一报告对象的 JSON 不因显示语言变化。后台消息已接通可选的稳定消息 ID 和有界参数，来源原文与旧记录保留。中英文使用方法见 [语言设置与导出](docs/LANGUAGE-SETTINGS-0.3.0.md)；资源与双语安装器的早期实现记录见[联合验收记录](docs/JOINT-ACCEPTANCE-0.3.0.md)。

当前源码已接入第三批精确证书/代理动作、依赖阻断、持久病例与跨会话复验，见 [第三批交付说明](docs/EXACT-REMEDIATION-PHASE3.md)。其中精确证书／代理配置的真实样本与重启验收尚未完成，精确配置规则目录暂为空，当前不会仅凭 PAC 或证书名称开放自动修复。第二批的有界补查、离线宿主签名、组件关联及 MSI 静态规则见 [第二批交付说明](docs/RELATED-COMPONENTS-PHASE2.md)。

0.2.0 新增“容器检查”页，显示原始文件、MP4/PE 嵌入归档、成员和分卷的父链、五阶段状态及实际生效预算，可补查原件、明确补卷目录或主动选择恢复输出。普通报告导出只包含元数据。该专项不代表第三批真实修复、MSI/CAB 全部格式或干净 Windows 10/11 安装验收已经完成；历史需求与验收矩阵见 [0.2.0 规划](docs/ARCHIVE-SUPPORT-0.2.0.md)。

0.1.19 保持 0.1.18 的整体设计、原有圆角和小窗口布局，修复表格密度、对齐、留白及按钮对比度，并在同版本内明确扫描结论与补查提示，见 [修复范围说明](docs/COVERAGE-0.1.19.md)。

已实现本地全 AppID 工坊发现，范围见 [COVERAGE-0.1.14.md](docs/COVERAGE-0.1.14.md)，分批处置、4 GiB 核验额度和原范围复查见 [COVERAGE-0.1.16.md](docs/COVERAGE-0.1.16.md)，0.1.17 的安全与发布工程边界见 [COVERAGE-0.1.17.md](docs/COVERAGE-0.1.17.md)，后续事项见 [ROADMAP.md](docs/ROADMAP.md)。图标来源与重建方式见 [ICONS.md](docs/ICONS.md)。

- 只读检查进程、Run/RunOnce、计划任务、服务、Windows 安全设置、hosts、代理状态及 Steam 客户端完整性风险点。
- 自动发现全部本地 Steam 库中的数字 AppID 工坊项目，支持指定游戏范围，单独适配 Wallpaper 元数据、鸭科夫 MOD、VPet 的 `mod`、常见 Mods/BepInEx/plugins 和 Steam 插件目录。VPet 的 `info.lps` 名称和声明编号仅作展示，不能替代实际目录归属。非工坊游戏私有 MOD 布局不保证全部自动发现。
- 安装包通过 Windows 只读数据库和 CAB 接口分析，LNK 仅读取二进制结构，不启动目标。未支持、损坏、外部分卷与超限内容明确列为未完整扫描。
- 按已知恶意文件身份关联进程模块、Run/RunOnce、任务和服务。可关闭加载恶意组件的正常游戏宿主，不隔离游戏主程序。间接脚本启动链仍供人工复核，不自动删入口。
- 针对本机已确认的恶意 steamprocess 插件，可手选移除精确 Defender/ASR 排除项和禁用关联放行规则，均有配置快照与回滚信息，不重置所有安全设置。
- 快速内容读取预算为 1 GiB，另为小型启动文件保留 128 MiB。完整内容扫描不设默认整轮哈希字节上限，仍有内存、文件数和解压安全限制，不等于无限全盘扫描。优先检查关联落点、插件与 MOD，覆盖记录按目录合并并提供补查方式。下载、桌面、临时目录和运行历史均须用户勾选。
- 按文件魔数识别真实格式，不依赖扩展名，可识别 PE 改名、MP4 尾随载荷和常见脚本。
- 对 ZIP、RAR、7z 使用有界分卷与成员完整性适配器，继续检查 MP4 尾随和 PE/RAR SFX 中的归档；tar、gzip、bzip2、xz、zstd 等单流格式可受限展开，但尚无独立完整性验证时明确保留为部分完成。
- 完整/自定义容器默认单成员 8 GiB、逻辑展开 32 GiB、工作预算 64 GiB、深度 12、临时峰值 16 GiB。读取、解码、原生预留、密码尝试、临时空间和时间分别计账；大文件哈希完成不等于默认 32 MiB 字符串检查额度内的内容检查完成。AMSI 增强当前暂停，不调用，也不产生其覆盖缺口或额度提示。
- 遇到加密压缩包时由界面询问密码，可选择当前层、当前外层文件及嵌套包、本次扫描全部包三个复用范围。单密码成功解密后复用；也可明确提供最多 16 个有序候选，按所选范围依次尝试，候选不等同于已验证正确。密码不破解、不保存、不写入日志，也不通过命令行传递。用户跳过时明确标记为“扫描不完整”。
- 密码窗口会沿用本次选择并说明失败原因，相同内容跳过后不反复询问，扫描结束可点击“重试未解密内容”补充密码。重试只扫描相关外层文件，不代替全机复扫。格式或校验失败保留缺口并继续后项；达到整轮资源或时间上限时停止并保留部分结果。
- 可选择本次跳过所有未能解密的加密包：先试适用密码，仍未解开则不再弹窗并记录未检查；新扫描不继承此选择。见 [密码交互说明](docs/PASSWORD-0.1.19.md)。
- 将内容扫描放在 Low Integrity 受限令牌的独立工作进程中，进程以挂起状态创建，先加入单进程 Windows Job Object，再开始读取不可信内容，安装器还会为该进程添加双向网络阻断规则。
- 管理员窗口也使用 Low 权限扫描组件，不以提权替代隔离。组件启动失败时显示阶段与可取得的退出码，已完成的系统检查仍可导出，未检查内容不会被当作安全。
- 所有处置先生成预览计划，再通过 UAC 管理员 Broker 执行。Broker 会绑定请求者 SID、短时计划 SHA-256、精确路径、文件哈希、目录指纹、注册表当前值和计划任务哈希。
- 文件隔离采用同一已锁定句柄完成哈希、复制、复核和源文件删除，避免在“检查路径”和“管理员操作路径”之间被替换。跨卷目录隔离会做源/副本双向指纹复核，再逐文件按句柄删除。
- 每个隔离事件保留原路径、哈希和动作清单，支持拒绝覆盖式回滚，永久删除不可回滚。
- 默认不上传文件、密码、Steam 账户信息或报告。
- 能识别本次真实样本的 `ServiceApp.exe`、`DesktopNotify.exe`、`notify_bridge.dll`、启动批处理、被改写 steamui chunk 与 `luminovastella.top`，并检查强制红信、游戏重定向、隐藏地址栏和 `steam.cfg` 成对禁更。
- 运行于任意 Steam 库的 Wallpaper Workshop 可执行文件都会进入进程哈希候选。同一路径存在多个进程时，处置计划会先终止全部 PID，再只隔离文件一次。

## 推荐运行方式

可在“代理与证书”页执行本机只读诊断，查看 8 个代理配置来源及当前用户／本机的物理 Root、CA 证书来源。结果会解释“待确认”“暂不支持”和“条件未满足”，不能选择处理的项目会保留原因和下一步；普通信息不计为未处理。诊断不连接外部地址、不修改配置，也不代表确认恶意或处理完成。范围和验证见 [第一批交付说明](docs/TRUST-PROXY-DIAGNOSTICS-PHASE1.md)。

1. 从[发行页](https://github.com/fenglinbei/SteamSentinel/releases)或随包目录取得完整安装包或便携包，并核对 `RELEASE-SHA256.txt` 清单及构建记录。覆盖升级前请先退出旧版主程序和管理员窗口，不要只替换单个 EXE 或混合不同版本的宿主，无需手动删除旧隔离记录。
2. 推荐使用安装器安装到受保护的 Program Files 目录。默认普通权限扫描，处置时自动请求 UAC，也可点击“管理员模式”打开独立提权窗口。
3. 首次使用先执行“快速扫描”，随后按需执行“完整扫描”。单独收到的 MP4、压缩包或安装包可用“扫描文件/目录”。
4. 检查结果顶部的状态栏与覆盖结论，确认已完成支持范围内检查且无未检查缺口；默认折叠的「信息与参考」收起了 hosts 已阻断、常规本地环回代理、格式差异等低噪信息，按需展开查看即可。
5. 主表内出现带勾选框的风险项可直接核对、勾选并点击「预览并处置」；无勾选框的异常线索则按详情或引导手工确认。预览窗会列出全部目标与影响，并通过 UAC 管理员确认后执行。
6. 涉及 Steam 配置或前端脚本时，先完整退出 Steam。预览中的配置修复和已确认脚本尾段修复会备份并验证结果；其他修改仍需进一步核对或通过 Steam 官方安装包恢复。仅重启 Steam 不保证所有 chunk 自动恢复。如果仍有可疑来源未处置，脚本修复成功也不代表不会再次被修改。
7. 隔离后重启并再次完整扫描。需要恢复时使用“隔离与回滚”，重新确认可信隔离清单中的目标；恢复拒绝覆盖现有文件，并核对副本、父目录身份和所需恢复信息。永久删除前应先保留取证副本。

解压完整便携 `win-x64.zip` 运行时，若随包的 `SHA256SUMS.txt` 与各核心组件校验通过（`Portable` 模式），同样支持扫描、导出报告、管理员隔离与隔离回滚，并会显示便携运行位置提醒；而直接在缺少清单或 ACL 不合规的目录运行时将降级为只读模式并关闭处置入口。安装到 `Program Files` 并通过完整组件 ACL 与哈希校验仍是最安全的推荐部署方式。

处置计划仍绑定发起扫描的 Windows 账户。使用管理员账户的普通权限窗口时，处置可直接请求 UAC。标准账户需要点击“打开管理员窗口”，在 Windows 提示中提供管理员凭据，然后在新窗口重新扫描并生成计划。原报告、选择和密码不跨账户传递，原窗口仍保留，取消 UAC 不会丢失结果。若使用另一账户，请确认新扫描包含原用户的 Steam 与工坊目录。没有管理员凭据时不能执行管理员隔离或隔离回滚，但仍可扫描、导出报告和主动恢复容器内容。

“安装检查未通过”与“普通权限窗口”是不同状态。前者不能靠提权绕过，请核对具体缺失或不安全的组件，用安装包修复后点击“重新检查”，该操作不会清空扫描结果。不要为此给普通用户添加安装目录写权限。

## 判定原则

- 已知恶意哈希命中属于高置信度确认，分数为 100。
- 单一扩展名或字符串线索不自动授权处置；激进模式允许用户明确选择具有精确目标身份的可疑文件，并保留“未确认恶意”标记。已分析的高置信组合特征和已复核可疑样本哈希按各自证据处理。
- 新增规则可确认宿主入口读取完整已知恶意 Core 资源，跟踪复制、程序集加载及入口调用；经独立核验的实体宿主在保守模式也可隔离，但不会把整个宿主冒称为已知哈希命中。归档成员可以报告该强证据；由于当前未实现这条规则的外层容器管理员复验，保守模式只复核，激进模式可由用户选择具备外层哈希且通过安全检查的实体归档。
- 压缩包命中不说明主机已经感染，成员内容哈希与外层隔离目标哈希分别记录，外层文件变动后必须重新扫描。
- 不承诺所有格式都能展开。MSI 使用 Windows 只读数据库与内嵌 CAB 接口检查；外部分卷、特殊压缩或不支持的复合内容会明确标记未完整，最终载荷未解开或分析不足时保留可疑结论，不冒充确认。
- Wallpaper Engine 内置 `defaultprojects` 不再按自带 EXE/JS 批量告警，应用程序壁纸的 EXE 也不会只凭类型判高危。
- 同名进程只有精确恶意哈希命中才可进入自动处置，仅名称相同一律人工复核。
- 未发现已知威胁不代表对未知恶意代码的绝对保证。
- 代理和证书只做观察或人工复核，本版本不会自动删除用户代理软件或证书。

## 处置边界

Broker 只接受 `%LOCALAPPDATA%\SteamSentinel\Plans` 下的短时 JSON 计划，计划文件名必须与计划 ID 一致，并通过命令行携带的 SHA-256 和请求者 SID 绑定。计划的路径校验、大小检查、哈希与反序列化均绑定到同一锁定句柄。结果只会以不覆盖方式新建在受保护的 `%PROGRAMDATA%\SteamSentinel\Results`，结果路径已存在或无法安全新建时，主程序不会读取该文件。可执行动作包括：终止精确进程、隔离文件/目录、移除已知恶意持久化项、移除已知恶意 Defender 排除项、恢复安全控制、添加精确程序防火墙规则、阻断内置 C2 域名、回滚和删除隔离事件。

0.3.2 的扩展文件范围只授权本次确认清单中的精确文件，不覆盖整个目录或后续计划。WRP 和系统关键文件、工具自身与状态目录、重解析或网络/设备路径、多个硬链接以及不能完整恢复的特殊数据流和元数据仍会阻断。管理员执行端独立核对文件哈希、文件和父目录身份及恢复条件；旧报告、旧病例或计划中的请求标记不会自动获得授权。尚未实现自动系统修复或离线处置队列。

处置成功只说明本次计划中的精确目标已被处理，不构成“整台电脑无毒”证明。工具会直接处理已知恶意项，也允许用户处置已复核的启发式项，条件允许时，仍建议再用保持更新的专业安全软件做全盘复核。

当前没有 Broker 可独立验证、不可伪造的复扫证明，因此界面的 `Complete` / Full clean 策略不是永久删除的授权边界。Broker 会拒绝删除任何仍含活动记录的隔离事件，包括旧版本创建的事件；只允许清理经过完整结构与路径核验、且所有记录都已标记 `RolledBack` 的空事件。不要为了删除样本而执行回滚；仍需处置的隔离内容应继续保留为证据并等待后续安全删除机制。

## 数据位置

- 用户计划、报告与 Low Integrity 临时区：`%LOCALAPPDATA%\SteamSentinel`、`%USERPROFILE%\AppData\LocalLow\SteamSentinel`
- 管理员隔离区：`%PROGRAMDATA%\SteamSentinel\Quarantine`
- 管理员结果区：`%PROGRAMDATA%\SteamSentinel\Results`
- 规则：编译进程序集的 `default-rules.json`，当前规则版本 `2026.12.13.1`

## 从源码构建

需要仓库 `global.json` 精确指定的 .NET SDK 10.0.400、Windows 10 SDK 19041 或更高版本。生成安装包还需要 Inno Setup 6。依赖锁文件属于源码的一部分；CI 和发布脚本都使用 locked mode，不能静默改写依赖解析结果。

```powershell
dotnet restore .\SteamSentinel.slnx --locked-mode -r win-x64 --source https://api.nuget.org/v3/index.json
dotnet build .\SteamSentinel.slnx -c Release --no-restore
$results = Join-Path $env:TEMP 'SteamSentinel-selftest-results.json'
dotnet run --project .\SteamSentinel.SelfTest\SteamSentinel.SelfTest.csproj -c Release --no-build -- --results $results
Get-Content -LiteralPath $results -Raw
```

在干净工作树上生成明确标记的预览包（默认写到仓库外的 `previews`，绝不覆盖已有目录）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\build-release.ps1 -Mode Preview -SkipInstaller
```

只有预览构建可以显式使用 `-AllowDirtyPreview`；此时脚本先拒绝不在源码白名单内的未跟踪文件，再用临时 Git 索引固化快照，文件名与 `BuildIdentity` 同时包含 `dirty` 和源码树 ID。源码包始终由 `git archive` 从该快照生成，不复制忽略文件或任意工作树内容。正式 `-Mode Release` 还要求工作树干净、`HEAD` 精确位于并验证签名的当前版本 `v<版本号>` 注解标签，以及公开受信证书和 HTTPS RFC 3161 时间戳；详情见 [SIGNING.md](docs/SIGNING.md)。

## 审查入口

- [0.3.3 深空当铺 Mod 检测与处置](docs/RELEASE-0.3.3-preview.1.md) / [English release notes](docs/RELEASE-0.3.3-preview.1.en.md)
- [0.3.2 精确文件范围与确认](docs/RELEASE-0.3.2-preview.1.md) / [English release notes](docs/RELEASE-0.3.2-preview.1.en.md)
- [0.3.1 大规模扫描与病例保存修复](docs/RELEASE-0.3.1-preview.1.md) / [English release notes](docs/RELEASE-0.3.1-preview.1.en.md)

- [0.3.0 兼容修订 5：下载身份与验收边界](docs/RELEASE-0.3.0-preview.5.md) / [English release notes](docs/RELEASE-0.3.0-preview.5.en.md)
- [处置修订 4 与更早验收索引](docs/RELEASE-0.3.0.md)
- [威胁模型](docs/THREAT-MODEL.md)
- [测试证据](docs/TEST-EVIDENCE.md)
- [0.2.0 容器实现与支持边界](docs/ARCHIVE-IMPLEMENTATION-0.2.0.md)
- [本地样本覆盖与限制](docs/SAMPLE-COVERAGE-0.1.5.md)
- [0.1.6 密码交互回归](docs/PASSWORD-REGRESSION-0.1.6.md)
- [0.1.7 安装权限与提权回归](docs/INSTALLATION-REGRESSION-0.1.7.md)
- [0.1.8 管理员扫描启动修复与验证](docs/WORKER-STARTUP-0.1.8.md)
- [签名构建与信任说明](docs/SIGNING.md)
- [发布前清单](docs/RELEASE-CHECKLIST.md)
- [第三方声明](THIRD-PARTY-NOTICES.md)
- [许可证状态](LICENSE-STATUS.md)

## 许可证

本项目由 fenglinbei 按 [Apache License 2.0](LICENSE) 授权，SPDX 标识符为 `Apache-2.0`。版权与归属信息见 [NOTICE](NOTICE)，SharpCompress 与其他第三方组件的独立许可证见 [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)。

### 扫描限制设置

新增“较低／低／中／高／极高／自定义”六项选择，中档保留原默认。大小、递归深度、时间、读取量、内存与临时磁盘等预算可由用户调整，快速与完整／自选模式分别保存，手动补查使用当前设置。每项说明过高或过低的影响，详细数值见 [扫描设置说明](docs/SCAN-SETTINGS.md)。

0.3.0 在扫描前评估资源，遇到可调整的限制时可选择“保持限制”“停止扫描”或“提高并继续”。窗口显示建议额度及风险，默认只用于本次扫描；明确勾选后才保存供以后使用。资源不足或无法确认时不能直接批准。扫描性能可选自动、低占用或高性能，在资源允许的普通文本/脚本上使用最多 2、1 或 4 路；复杂容器仍按原有顺序处理。参见 [资源授权与性能实现](docs/ADAPTIVE-SCAN-0.3.0.md)。
