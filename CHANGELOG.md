# Changelog

## [0.5.5] - 2026-12-24

- **修复进程/文件/自启目标对账键错配导致的“部分纳入”误报（`RemediationBatchPlanner.RequiredActionKeys`）**：
  - 按 `RemediationPlanBuilder.BuildAsync` 的真实动作结构规范化必需动作键：`QuarantineFile`、`RepairSteamConfiguration`、`AddProgramFirewallBlock`、`RemoveScheduledTask` 与 `RemoveDefenderExclusion` 清空 `ProcessId`/注册表字段，`QuarantineDirectory` 统一去除末尾路径分隔符，`RestoreSecurityControls` 固定 `Target = "Windows Security"`，`RemoveRegistryValue` 保留四元组并清空 `ProcessId`；
  - 全局共享 `BlockKnownDomains` 动作仅归属于显式 `hosts` 目标自身（`Category == Network`、`IsHostsTarget(Target)` 或仅含 `BlockKnownDomains`），不再挂载在进程/文件/自启发现下误报“部分纳入”或因 `hosts` 失败连坐已清除的主体目标。
- **将 `hosts` 域名屏蔽纳入尽力而为辅助防护（`RemediationBatchPlanner.ExecuteAsync` / `RemediationDependencies`）**：
  - 批次存在核心动作且全部核心动作执行并核验通过时，仅 `AddProgramFirewallBlock` 或 `BlockKnownDomains` 失败/复验未过不再中止后续批次（独立 `hosts` 目标仍诚实展示自身失败原因）；仅含 `BlockKnownDomains` 的批次或任意核心动作失败时仍严格中止后续批次；
  - `RemediationDependencies.Build` 排除 `BlockKnownDomains` 隐式阻断同组 `QuarantineFile`。
- **增强 `hosts` 写入/回滚韧性与双语拒绝访问提示（`BrokerEngine` / `PresentationMessages*.resx`）**：
  - 新增 `BrokerEngine.BlockDomainsInHostsFileAsync` 与 `AppendHostsBlockAsync`：写前与回滚前自动检测并临时清除 `FileAttributes.ReadOnly`（`finally` 中尽力恢复）；`RemoveHostsMarkerAsync` 在文件不含 `BEGIN` marker 时直接跳过避免无效撞锁；
  - 重解析点校验保持置于异常捕获之前，避免逃逸尝试伪装成安全软件锁定；遇系统/安全软件/加速器引发的 `UnauthorizedAccessException` 时保留异常类型与内部异常，并输出双语大白话提示 `Backend.Broker.BrokerEngine.BlockDomainsAsync.AccessDenied`。
- **中央版本升级至 `0.5.5` 与回归自检**：
  - 同步 `Directory.Build.props`、各清单文件、`installer/SteamSentinel.iss`、`CloudTelemetryClient` 与 `V0117ReleaseTests` 至 `0.5.5`；
  - 新增 `V055HostsAndActionKey` 沙箱回归套件（零触碰真实系统 `hosts`，16 项断言），覆盖对账键规范化、辅助防护解耦、只读属性恢复、Deny Write ACL 双语拒绝提示与目录交接点拒绝；全量提权自检门禁基线由 `4618` 上调至 **4634** 项。

## [0.5.4] - 2026-12-24

- **`SSSMPL1` 端到端加密样本信封与安全采集（`SampleUploadModels` / `SampleEnvelopeCrypto` / `ClosureSampleCollector`）**：
  - 新增 `SSSMPL1\0` 二进制混合加密信封（Big-Endian 头、RSA-4096 OAEP-SHA256 封装随机 DEK、AES-256-GCM 绑定 `AAD=[0..44+W)||[60+W..64+W)`、`Brotli` Optimal 压缩、`16 MiB` 封包上限、`32 MiB` 单次有界解压防炸弹与敏感缓冲 `ZeroMemory` 清零），复用内置诊断接收公钥证书固定指纹；
  - `ClosureSampleCollector` 仅放行 `ClosureBlockReason.UnknownPayload` 且位于快照合格集合内的本地安全文件（单文件 `<= 16 MiB`、最多 5 个、总原始字节 `<= 24 MiB`），采用原生 `CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` 同句柄核验 `FILE_TYPE_DISK`、非重解析点/非目录、`GetFinalPathNameByHandleW` 与祖先重解析点，遇共享冲突时有界回退并二次重读比对 SHA-256 防撕裂；内存构建无压缩 ZIP（仅含 `manifest.json` 与 `files/NN.bin`），未知 `cs_*` 与原始路径/用户名/SteamID/邮箱零泄露，全跳过异常绑定双语资源 `V054.Sample.AllSkipped`。
- **2A 独立开关极简全选/单删 UI 与 L1+L2 降级重试（`CloudTelemetryClient` / `ClosureTriageCard` / `DiagnosticTicketDialog` / `MainWindow.ClosureTriage`）**：
  - `ClosureTriageCard` 与 `DiagnosticTicketDialog` 新增默认关闭、独立于识别码开关的疑似阻塞样本上传开关（仅存在合格项时可见，四状态入口强制复位；勾选即全选、可逐项移除、删空自动复位、再勾恢复全选，零 L3 离线导包/保存本地/打开位置按钮）；
  - `CloudTelemetryClient.UploadClosureSamplesAsync` 支持离线拒发（弹窗同步自动禁用开关并提示 `V054.Sample.OfflineBlocked`）、`240s` 双语超时、`404` 区分 `ticket_not_found` 与 `RouteUnavailable`、`201` 后本地脱敏 `.sample.json` 留档失败容错不推翻成功回执；L2 失败保留 `LastReceipt` 诊断码并支持仅补传样本重试，遇 `409` 进入已绑定终态且隐藏重试按钮（修复 `SetUiBusy(false)` 重置禁用态）。
- **`CloudHub` `/v1/samples` 服务端通道、7 天短留存与管理员安全取样（`cloud/SteamSentinel.CloudHub` / `scripts/fetch-sample.ps1`）**：
  - Kestrel 全局维持 `1 MiB` 上限，仅 `POST /v1/samples` 放宽至 `16 MiB` 并钳制 `MemoryStream` 初始预分配至 `64 KiB`；校验单值头、`X-SS-Ticket-Code`（64 字符上限后交 `IsValidTicketCode`）、MicroPow、工单存在性（`404`）、唯一绑定（`409`）、独立 IP 哈希限流（`3/h`）与 `512 MiB` 总容量熔断（`507`），原子落盘成功后才扣减配额；`RetentionCleanupService` 自动清理超过 7 天的 `*.sssmpl` 与陈旧 `.tmp-*`；管理员回环 `/admin/v1/samples*` 公网屏蔽并返回 `404`；
  - Nginx 配置补充 `/v1/samples`（`17m`、`limit_conn_status 429`、`error_log /dev/null`）并将 `/v1/tickets` 改用 `error_log /dev/null;` 消除含 IP 告警及 HTTP/2 并发内存放大；
  - 新增 `scripts/fetch-sample.ps1`（严格 `127.0.0.1` 回环、`Get-Command` 绝对路径、`CreateNoWindow`、`curl` 慢速保护、`chcp 65001` stdin UTF-8 BOM 剥离），默认仅打印二次脱敏清单，严禁裸写明文恶意文件，仅显式 `-ExportEncryptedArchivePath` 导出并回读验真 `SSARCH1` 加密归档且强制归档后才允许 `-DeleteAfterFetch`。
- **文案同步与全量自检门禁更新**：
  - 更新主窗口页脚 `Ui.Xaml.MainWindow.123` 与 `docs/THREAT-MODEL.md` 口径为“默认不上传数据 / 默认不上传样本”，新增 28 组成对 `V054.Sample.*` 中英双语资源键（4234 对零新增错误）；
  - 升级中央版本至 `0.5.4`，新增 `V054SampleCore` 与 `V054SampleUiAndClient` 自检套件，全量提权自检门禁基线由 `4570` 更新至 **4618** 项（通过两轮异构交叉安全复审并双 `SIGN-OFF: YES`）。

## [0.5.3] - 2026-12-23

- **规则库升级至 `2026.12.23.1`（覆盖 `DeskMateHost v2.6.73` 新样本与 `RESIDENT` 角色映射）**：
  - 在 `SteamSentinel.Core/Rules/default-rules.json` 新增 `STEAMALERT-RESIDENT-20261213`（`DeskMateResident.exe`，SHA-256 `11A80486...`）与 `STEAMALERT-CORE-20261213`（`SteamAlertCore.dll`，SHA-256 `A574F8D2...`）精确恶意哈希规则；
  - 新增声明式家族 `STEAMALERT-DESKMATE-20261213`（含 `%LOCALAPPDATA%\DeskMate`、`%APPDATA%\DeskMate` 驻留目录模板与 `STEAMALERT-RESIDENT-20261213 -> RESIDENT` 角色映射），补齐对应中英双语资源。
- **处置前闭合预检与单卡片极简排障（`ClosurePreflightEvaluator` / `ClosureTriageCard` / `MainWindow.Remediation`）**：
  - 将原生闭合失败细分为可处理状态，在处置前通过单卡片引导用户完成阻断处理与受限文件定位；
  - 新增 `PendingClosureWaitStore` 实现跨重启等待续传（纯语法校验、128 KiB 读取上限、损坏状态容错与安全清理）。
- **闭合与复活阻断安全强化（`BrokerSteamAlertClosure` / `BrokerSteamAlertWatchdog` / `BrokerBoundActions` / `ShortcutInspector` / `TelemetrySanitizer`）**：
  - 修复 `duringExecution` 阶段同哈希复活场景阻断漏洞，新增看门狗前驱闭合异常 `WatchdogPredecessorClosureException` 整批熔断，并完善 `systray.exe` 权限分流与移除不安全回退兜底；
  - 完善 `.lnk` 快捷方式 `VolumeID` / `ConsoleDataBlock` / `TrackerDataBlock` / `ConsoleFE` / `IconEnvironment` 全尺寸规范校验；
  - 增强 `TelemetrySanitizer` 对带空格/句末标点 `cs_*` 路径与通用邮箱模式的脱敏；
  - 新增仅离线聚类用途的 `ManagedCodeFingerprint` 基础设施（零生产处置调用）。
- **中央版本升级至 `0.5.3` 与全量自检门禁更新**：
  - 同步 `Directory.Build.props`、各清单文件、`installer/SteamSentinel.iss`、`CloudTelemetryClient` 与 `V0117ReleaseTests` 至 `0.5.3`；
  - 新增 `V053` 全套回归断言（57 项），全量提权自检门禁基线由 `4513` 更新至 **4570** 项。

## [0.5.2] - 2026-12-19

- **PE 扩展名不符（`CONTENT-EXTENSION-MISMATCH`）按伪装意图精细分级降噪（`FileTypeDetector` / `ContentScanner.Containers`）**：
  - `FileTypeDetector` 新增 `ExtractLeafFileName`、`IsExplicitPeBackupOrDisabledFile`、`IsKnownGameEnginePeDataFile` 与 `IsGenericBinaryDataExtension` 辅助识别方法；
  - 显式保留 PE 扩展名的备份或禁用双后缀文件（如 `*.dll.old`、`*.dll.bak`、`*.dll.backup`、`*.dll.disabled`、`*.dll.failed` 及对应 `*.exe.*`，严格排除 `.dll.old` 裸名与 `photo.jpg.old` 等欺骗性双后缀）以及精确匹配的 Unity Burst 编译产物 `lib_burst_generated.data`（严禁放宽为通配 `*.data`）降级为 `Low (15)`，在无实质告警共存时自动折叠至「信息与参考」；
  - 泛用二进制数据扩展名（`.dat`/`.data`/`.bin`）降级为 `Medium (40)`（需要复核），保留在主表供人工核对，且不再触发主动增量监控的 `High` 级红色预警卡；
  - 欺骗性媒体/文档/文本/网页/压缩包伪装 PE（`.jpg`/`.png`/`.mp4`/`.txt`/`.pdf`/`.json`/`.zip` 等）、`photo.jpg.old` 及未签名/嵌套单后缀备份（`.bak`/`.old`）继续保持 `High (65)`；顶层物理单后缀 `.bak`/`.old` 仍须句柄绑定离线 Authenticode 校验有效才降为 `Low (15)`；
  - 本次分级仅调整格式提示自身的展示等级，**绝不跳过** SHA-256 哈希、字符串特征、AMSI、内嵌载荷还原等任何实质检测（同包若存在精确恶意哈希仍直接报 `Critical` 且可处置）。
- **主表与参考表「目标」列紧凑展示压缩包内部路径（`FindingItemViewModel` / `MainWindow.xaml`）**：
  - 保持 `Finding.Target` / `FindingItemViewModel.Target` 原始宿主路径语义不变，新增 `FormatCompactTargetDisplay` 与 `TargetToolTip`：`TargetDisplay` 在存在压缩包成员路径（`"!/"`）时于宿主路径后追加缩略的内部路径（超过两段目录时显示为 `…/<文件名>`，支持多层嵌套 `→` 连接），悬停 `ToolTip` 保留完整 `ContentPath`，消除同包多条目在表格中刷成完全重复路径的观感噪音。
- **修复第三方杀软实时扫描大文件引发的 `SecureFileLease.DisposeAsync` 删档误报竞态（`SecureFileLease`）**：
  - `SecureFileLease.DisposeAsync` 对已提交的句柄绑定 `DeleteOnClose` 删除标记增加有界递增退避等待（`DeleteVerificationTimeoutMs`，默认 `5000 ms`），避免杀软实时防护短时持有只读句柄导致 NTFS 处于 `DELETE_PENDING` 时误抛 `IOException`；超时后仍严格 fail-closed 抛异常，绝不按路径补删或放宽 ACL。
- **自检基线更新**：
  - 在 `V051DetectorsNoise`、`V051UiAndVerdict` 与 `V030FileLeaseTests` 中补充 10 项回归断言（含同包精确恶意哈希不跳过实质检测校验、压缩包目标列紧凑格式验证、以及短暂/持久只读句柄下的 `DELETE_PENDING` 等待与 fail-closed 超时验证），并在 `SteamAlertEmbeddedEvidenceTests`、`SteamAlertClosureTests`、`RemediationFailureDetailsTests` 与 `V050Phase2TelemetryTests` 中补充 18 项 `SS-CN4K-24HJ` 回归断言，全量自检门禁基线由 `4485` 更新至 **4513** 项。
- **修复新驻留目录内嵌宿主（如 `%LOCALAPPDATA%\WceStudents\`）处置策略死锁并细分闭合诊断子码（`SteamAlertInstallation` / `RelatedArtifactRelations` / `RelatedArtifactScanner` / `RelatedArtifactExpansion` / `BrokerBoundActions` / `BrokerSteamAlertClosure`）**：
  - 新增 `SteamAlertInstallation.IsEmbeddedBoundTargetPath`，统一规划侧与 Broker 侧边界：凡通过字节级静态证明且位于非系统/非敏感安全用户目录的 `.exe` 宿主，均可自动清理直接绑定的 `HKCU\Run` 与自身进程，同时严格保持 `Windows` / `Program Files`、`HKLM`、`RunOnce`、shell 包装命令、服务/计划任务/`StopHostProcess` 与回滚路径篡改的全部拒绝护栏；
  - 对齐 `BrokerSteamAlertClosure` 与执行层权限口径，支持独立非固定目录内嵌宿主运行时闭合校验，并为 16 类闭合拦截图景附加 `[{diagnosticCode}]` 诊断子码。
- **独立落盘 Core 双因子静态证明与声明式家族目录接入（`SteamAlertEmbeddedEvidence` / `ContentScanner.Containers` / `BrokerEmbeddedContentEvidence` / `default-rules.json`）**：
  - 新增 `InspectStandaloneCore` 与规则 `STEAMALERT-CORE-VERIFIED`（仅授权独立字节复核后的 `QuarantineFile`，不授予 Run/进程绑定权限），补齐中英双语资源；
  - `default-rules.json`（保持 Schema v3 / 版本 `2026.12.13.1`）新增声明式家族条目 `STEAMALERT-WCESTUDENTS` 覆盖 `%LOCALAPPDATA%\WceStudents`。
- **清理准备备注误标并完善未执行批次与工单排障上下文（`RemediationBatchPlanner` / `MainWindow.Remediation` / `MainWindow.CloudSync` / `TelemetrySanitizer`）**：
  - 将正常完成的 `ScanSteamUiAsync.15` 统计移出 `CoverageNotes`，并在 `RemediationBatchPlanner` 实现 `preparationNotes` 目标精准归属，消除笛卡尔积扩散；
  - `MainWindow` 在全部计划未实际开始（`NotStarted`）时跳过内容复查以保留原始完整扫描报告，并在构建诊断工单时优先携带 `_caseScan`；`TelemetrySanitizer` 新增导出动作级 `contentEvidenceRuleId`。

## [0.5.1] - 2026-12-17

- **中央版本升级至 `0.5.1` 与 Schema v3 规则架构（`RuleModels` / `RuleLoader` / `RulePackageManager` / `default-rules.json` / `publish-rules.ps1` / `new-rule-package.ps1`）**：
  - `Directory.Build.props`、4 个清单文件（`SteamSentinel.App` / `SteamSentinel.Broker` / `SteamSentinel.SelfTest` / `native/SteamSentinel.WorkerHost.manifest`）、`installer/SteamSentinel.iss`、`CloudTelemetryClient` 回退版本与 `V0117ReleaseTests` 统一升级至 `0.5.1`；
  - 规则包载荷新增 **Schema v3**（仅 `0.5.1+` 引擎解析），引入 `VerifiedSteamBinaryHashes`（官方验证 Steam 二进制哈希白名单）与 `KnownLocalCaHints`（常见本地自签 CA 提示列表）；内置 `default-rules.json` 升级至 `schemaVersion = "3"`（基线规则版本保持 `2026.12.13.1`，既有恶意规则不变，预置 `10` 条常见本地 CA 提示、`verifiedSteamBinaryHashes` 保持为空）；
  - 严格保持与 `0.5.0` 客户端的 **向下兼容**：外层签名信封封顶 `schemaVersion = min(SchemaVersion, 2)`，`manifest.sjson` 保持内外层 Schema v2；`SchemaVersion < 3` 的规则包严禁携带 v3 字段（对称 fail-closed 拒收）；`0.5.1` 加载 v1/v2 规则包合并时保留内置 v3 条目（遵守 `RevokedRuleIds`，有效架构版本取 `max`）；严格校验 ID 唯一性/撤回冲突、恶意哈希冲突、非法/通配符/`steam.exe` 路径与过泛 CA 主题子串；`scripts/publish-rules.ps1` 与 `scripts/new-rule-package.ps1` 支持 `-SchemaVersion 3`（要求 `MinimumEngineVersion >= 0.5.1`），线上仍支持发布 `-SchemaVersion 2` 以保障 `0.5.0` 正常热更新。
- **Steam 清单选择增强与可重建旧版二进制安全备份修复（`SteamPackageCatalog` / `SteamConfigurationRepair` / `SteamConfigurationRepairTarget` / `BrokerSteamConfigurationRepair`）**：
  - `SteamPackageCatalog` 增强多渠道清单选择与已校验副 `.installed` 索引检索（`HasVerifiedInstalledIndex` / `TryGetAnyInstalledEntry`，仅收录 `sha1Verified == true` 的副清单），并新增 `.crypt`/`.md5` 官方伴随文件校验（经 `RelatedArtifactReader.Open` 禁重解析点并二次 `ValidatePath`，核验长度与 IEEE CRC32）及旧版 CEF 目录识别；
  - 新增两种 `SteamConfigurationRepair` 可逆移除类型（单文件流式上限 **64 MiB**）：`CryptCompanionBinary`（带有官方已校验 `.crypt`/`.md5` 伴随文件的 Steam 根目录可重建二进制，移除后 Steam 按需重建）与 `LegacyCefBinary`（不在当前激活清单及已校验 `.installed` 索引中的旧版 CEF 目录遗留二进制），二者在界面均默认**不勾选**（`Medium`、非已知恶意，需人工勾选确认）；
  - `BrokerSteamConfigurationRepair` 坚持 fail-closed：在 `SecureFileLease.OpenWithSecurity` 与 `BrokerDirectoryLease.OpenParent` 锁句柄上独立重验 SHA-256、NTFS 文件身份（`ReadLinkCount == 1`、`EnsureOnlyDefaultStream`）与签名 `!= Valid`（`VerifyRemovableBinaryEligibility`），独立重加载清单核验 `.crypt`/`.md5` 并排除 `steam.exe`；`RestoreSteamMarkerAsync` 支持 64 MiB 流式 SHA-256 复核并拒绝覆盖已改动目标。
- **Steam 扫描精准降噪、主动哨兵对齐与未知自签根 CA 只读提示（`SteamSecurityScanner` / `SteamChokepointWatcher` / `TrustProxyCorrelator`）**：
  - `STEAM-UNLISTED-UNSIGNED-BINARY` 接入规则包 `VerifiedSteamBinaryHashes` 与已校验副 `.installed` 放行，细化离线验签不可用（`Unavailable`）与签名损坏/不受信任（`Untrusted`）双语标题及处置说明；符合条件的 `.crypt`/`.md5` 伴随组件与旧版 CEF 遗留文件降级为 `Medium` 并提供手动勾选可逆移除（超 64 MiB 仍按高风险只读上报）；
  - `ScanSteamUiAsync` 为单信号异常提供更准确的双语标题与恢复官方原版指引；`steam.cfg` 仅导出安全配置键名（不含值）；
  - `SteamChokepointWatcher` 同步接入白名单、副 `.installed` 及 `.crypt`/`.md5` / 旧版 CEF 静默逻辑，减少托盘红卡误报，同时确保确诊恶意（命中已知规则或内嵌核心证据）永不跳过告警；
  - `TrustProxyCorrelator` 新增 `CERTIFICATE-UNKNOWN-ROOT-CA`（`Information` 级、`CanRemediate = false`、纯只读 `ReviewOnly`，绝无删除动作）：仅扫描物理注册表 `Root`（`CERT_STORE_PROV_SYSTEM_REGISTRY_W`）中的自签 CA，排除既有重点复核名（不误伤 `mitmproxy` 与 Steam 相关域名）、未撤回 `KnownLocalCaHints` 及公共根 CA 名称片段（单词边界匹配）。
- **多检测器误报降噪与 WinTrust 原始状态透传（`AuthenticodeVerifier` / `FileTypeDetector` / `ContentScanner` / `SystemScanner` / `ScanCoordinator`）**：
  - `SignatureResult` 新增 `RawWinTrustStatus`（`WhenWritingNull`），在 `InterpretOfflineResult` 全部分支透传原始 WinTrust 状态码；
  - `FileTypeDetector` 新增 `IsCommonAuxiliaryPeExtension` 与 `IsBackupPeExtension`：`CONTENT-EXTENSION-MISMATCH` 将 `.asi`/`.ocx`/`.ax`/`.drv`/`.flt`/`.m3d` 常见辅助 PE 以及持有句柄绑定有效 Authenticode 签名的顶层本地 `.bak`/`.old` PE 降级为 `Low`（15 分）；
  - `SECURITY-CONTROLS-DISABLED` 在检测到已启用第三方杀毒软件且仅 Windows 防火墙部分配置文件关闭时降级为 `Medium`（45 分）并展示专属双语提示；
  - `WORKSHOP-PROJECT-METADATA` 在确认 Wallpaper Engine 项目目录安全为空（退订残留）时降级为 `Information`（5 分）。
- **零隐私诊断元数据扩展与严格脱敏（`ScanModels` / `TelemetrySanitizer`）**：
  - `Finding` 新增零隐私排障元数据字段（`WhenWritingNull`）：`FileSize`、`FileLastWriteTimeUtc`、`PeFileVersion`、`PeProductName`、`PeCompanyName`、`SignatureStatusName`、`WinTrustErrorHex` 与 `ConfigKeyNames`（`steam.cfg` 仅含键名，绝不包含配置值）；
  - `TelemetrySanitizer` 对 `PeFileVersion` / `PeProductName` / `PeCompanyName` 剥离控制字符、经 `SanitizeText` 擦除路径/用户/主机/SID/密钥并安全截断至 128 字符；对 `SignatureStatusName`、`WinTrustErrorHex`、`ConfigKeyNames`（去重上限 64）及证书 `StoreLocation` / `StoreName` 执行严格正则白名单校验。
- **双语资源、优先级折叠与结果横幅细分（`PresentationMessages` / `FindingPriorityPresentation` / `FindingHandlingPresentation` / `MainWindow` / `RemediationPreviewWindow` / `BrokerConfirmationWindow`）**：
  - 新增 26 对 `V051.*` 中英双语资源键（占位符完全对齐），并在处置预览窗与 Broker 最终确认窗补齐 `CryptCompanionBinary` / `LegacyCefBinary` 专属动作描述；
  - `FindingPriorityPresentation` 将 `Low` 级 `CONTENT-EXTENSION-MISMATCH`（需描述消息合法）及无网络/证书/代理告警共存时的 `Information` 级 `CERTIFICATE-UNKNOWN-ROOT-CA` 自动折叠至「信息与参考」；
  - `MainWindow` 将待确认结果横幅细分为代理/证书/Steam 配置、Steam 目录/待确认文件（`V051.Verdict.ReviewSteamFiles`）与混合待确认（`V051.Verdict.ReviewMixed`）三分支，并在普通权限扫描遇到 `System32\Tasks` 覆盖缺口时提示切换管理员窗口重扫（`V051.Coverage.AdminTasksHint`）；
  - 新增 6 个 `V051*` 自检套件（`V051RulesSchema`、`V051UiAndVerdict`、`V051SteamScanner`、`V051CatalogAndRepair`、`V051DetectorsNoise`、`V051TelemetryMetadata`，共新增 `136` 项），全量自检门禁基线由 `4343` 更新至 **4479** 项。

## [0.5.0] - 2026-12-16

- **中央版本升级至 `0.5.0` 与 Schema v2 规则引擎（`RuleModels` / `RuleLoader` / `RulePackageManager` / `BrokerEngine`）**：
  - `Directory.Build.props`、4 个清单文件与 `installer/SteamSentinel.iss` 统一升级至 `0.5.0`，`scripts/build-release.ps1` `Assert-PreviewSourcePathAllowed` 白名单放行 `.xaml`、`.cer` 与 `cloud/SteamSentinel.CloudHub/`；
  - 支持规则包 `SchemaVersion` 1/2 向后兼容、`RevokedRuleIds` 墓碑撤回（禁止撤回内置关键自保护规则与隐式删改）、`DeclarativeFamilyDefinition` 声明式家族目录模板（仅允许 `%LOCALAPPDATA%` / `%APPDATA%` / `%PROGRAMDATA%` 非空安全子目录，接入 `SteamAlertInstallation` 与 `BrokerSteamAlertClosure`）、以及 `RemoteUpdateManifest` RSA-PSS/SHA-256 在线更新清单验签与 `scripts/new-rule-package.ps1` v2 导出；
  - `RulePackageManager.LoadActive` 同时核验 `%PROGRAMDATA%\SteamSentinel\Rules\active.rules.json` 与 `%LOCALAPPDATA%\SteamSentinel\Rules\active.rules.json` 取已验签最高版本；新增 `IRuleWatermarkStore`（默认读写 `HKLM\SOFTWARE\SteamSentinel\Rules` `MinRuleVersion`）并在规则版本回退时注入双语降级警告；安装器与 `BrokerEngine` (`PromoteRulePackage`) 支持受保护机器规则目录初始化与提权原子同步。
- **检测纵深扩展与 Steam 账号暴露面评估（`SteamSecurityScanner` / `BoundedPayloadUnpacker` / `SystemScanner` / `SteamAccountExposureAssessor`）**：
  - 基于 `SteamPackageCatalog` 在敏感 Steam 目录检查清单外且缺少有效受信任 Authenticode 签名的顶层 `.dll` / `.drv` / `.asi` / `.exe`，生成 `STEAM-UNLISTED-UNSIGNED-BINARY`（命中已知恶意哈希或内嵌核心证据时升级为 `Critical` + `CanRemediate`，放行官方清单与 `millennium` 等合法组件）；
  - 新增纯内存有界静态载荷还原器 `BoundedPayloadUnpacker`（16 MiB 上限、嵌套深度 `<= 3`），支持 `GZip` / `Deflate` / `Costura.Fody` 解压、`.cctor`/静态初始化方法 `AES-CBC` / `AES-ECB` PKCS7 静态解密与 PowerShell `-enc` / `FromBase64String` 静态展开，接入 `ManagedSteamAlertInspector` 与 `SteamAlertEmbeddedEvidence`；
  - `SystemScanner.ScanStartupFoldersAsync` 覆盖开始菜单 `Startup` / `CommonStartup` 目录（通过 `ShortcutInspector` 只读解析 `.lnk`、脚本与 PE 载荷并绑定精确哈希与 `QuarantineFile` 隔离目标）；
  - 新增 `SteamAccountExposureAssessor` 只读安全解析 `loginusers.vdf`（非重解析点且 `<= 1 MiB`），提取首尾脱敏掩码与 `SteamID64` 末 4 位（不读存密码、Sentry、Token 或明文 ID），输出 `None` / `Low` / `Elevated` / `Critical` 风险等级与四步止损清单。
- **隐私净化遥测、混合加密与阿里云 CloudHub 闭环（`TelemetrySanitizer` / `DiagnosticEnvelopeCrypto` / `MicroPow` / `SteamSentinel.CloudHub`）**：
  - `TelemetrySanitizer` 彻底擦除 Windows 用户名、计算机名、`loginusers.vdf` 账号信息与明文 SID（单次打包随机 128-bit 盐 `HMAC-SHA256` 映射为 `SID#1(RID:...)`），将非工坊个人目录下的普通文件替换为 `[USER_FILE_#n].ext`，保留公开工坊路径与恶意证据，并经多级瘦身与 `Brotli` 压缩控制在 `<= 512 KiB`；
  - `DiagnosticEnvelopeCrypto` 内置 RSA-4096 纯公钥证书 `diagnostic-upload.cer`（固定指纹防篡改，绝不打包私钥）执行 `Brotli` + `AES-256-GCM` + `RSA-OAEP-SHA256` 封装（`SSDIAG1` 信封），配合 18-bit SHA-256 `MicroPow` 防刷；
  - 新增独立无第三方依赖的 `cloud/SteamSentinel.CloudHub` 服务端（已部署于 `https://sentinel.yoxu.me`）及 `scripts/publish-rules.ps1`、`scripts/fetch-ticket.ps1` 运维工具：提供签名规则/清单分发（`ETag`/`304`）、18-bit PoW + 内存随机盐 IP 限流的只写工单接口（`SS-XXXX-XXXX`，14 天自动清理）、严格白名单校验的 Opt-in 匿名脉冲接口（30 天清理）及仅限本机回环的 `/admin/v1/*` 管理接口（公网返回 `404`）。
- **客户端联网服务、透明引导 UI 与四步保库存止损向导（`NetworkSettingsStore` / `OnlineUpdateService` / `CloudTelemetryClient` / `MainWindow` / `LanguageSettingsView`）**：
  - 新增 `NetworkSettingsStore`（默认推荐 `AutoRulesAndNotifyApp`，`OptInAnonymousPulse` 严格默认 `false`）、`OnlineUpdateService`（离线零请求、RSA-PSS 清单与 `.srules` SHA-256 校验热更新、`DownloadVerifiedInstallerAsync` 强制 SHA-256 与离线 Authenticode 双校验）及 `CloudTelemetryClient`（脱敏明文预览、加密工单上传并本地归档至 `SentTickets\<Code>.json`、静默 Opt-in 脉冲）；
  - 新增首次启动透明联网引导弹窗 `NetworkOnboardingDialog`（自动化与测试构造下严格静默隔离）、`LanguageSettingsView` 扩展「规则库与联网隐私设置」卡片（规则版本/来源/降级警告、检查更新与导入 `.srules`）、主窗口 `AppUpdateBanner` 升级提示条与 `DiagnosticTicketDialog` 一键诊断短码弹窗，以及 `BatchResultsTab` 中紧凑可折叠的 `AccountStopLossCard` Steam 账号四步止损向导（在 `784x460` 100%/150%/200% DPI 中英双语下零裁切、零遮挡）；
- **免打开发布页自签名证书钉扎直下与静默覆盖启动（`AuthenticodeVerifier` / `OnlineUpdateService` / `MainWindow.CloudSync` / `CloudHub` Nginx / `publish-rules.ps1` / `Test-Local.ps1`）**：
  - `AuthenticodeVerifier.VerifyOffline` 在 `WTD_STATEACTION_CLOSE` 前直接经 `WTHelperProvDataFromStateData -> WTHelperGetProvSignerFromChain -> WTHelperGetProvCertFromChain` 从绑定 `StateData` 提取叶证书 `SignerSubject` 与 `SignerThumbprint`（零路径重开 TOCTOU），仅 `0x800B0109`（`CERT_E_UNTRUSTEDROOT`）保持 `Untrusted` 并置 `IsUntrustedRootOnly = true`；
  - `OnlineUpdateService.DownloadVerifiedInstallerAsync` 在 `manifest.sjson` RSA-PSS 验签与全文件 `SHA-256` 精确匹配后，按内置 `RulePackageManager.SigningKeyId`（`pinnedInstallerThumbprint`）钉扎放行仅缺本地信任根的自签官方安装包（单镜像 0 字节/截断自动清理并回退后续镜像），严拒 `0x800B0111`、`0x80096010`、指纹不符与无签名文件并物理删除临时文件；
  - 主窗口确认升级后使用 `/SP- /SILENT /CLOSEAPPLICATIONS /NORESTART`（`UseShellExecute = true`）拉起已验签安装包并调用 `RequestExplicitExit()` + `Shutdown()` 优雅退场；新增阿里云 Nginx `/v1/updates/installers/` 限速直链模板（`nginx-steamsentinel-rate-limit.conf` 与 `nginx-sentinel.yoxu.me.conf`）、`publish-rules.ps1 -UploadInstaller` 与 `Test-Local.ps1 -Tier L2` 管理员权限预检（含 `-AllowNonElevated` 显式开关）。
- **Phase 4 纯 Win32 托盘轻量主动哨兵、单实例 IPC 与右键沙箱预检（`TraySentinelHost` / `GuardAlertWindow` / `SteamChokepointWatcher` / `WorkshopIncrementalWatcher` / `SingleInstanceIpc` / `ShellIntegrationService` / `SteamSentinel.iss`）**：
  - 严格零驱动、零游戏注入、零打开游戏/`steam.exe` 进程内存、零后台自动删文件/隔离：`GuardSettingsStore` 全部主动开关默认关闭，支持在 `LanguageSettingsView`「主动守护与右键预检」卡片随语言实时热切换并持久化；
  - 新增纯 Win32 `Shell_NotifyIconW` 托盘宿主 `TraySentinelHost`（严禁 `UseWindowsForms`，支持 `TaskbarCreated` 重注册、嵌入图标 `DestroyIcon` 配对释放及双击唤起/托盘菜单）与右下角无抢焦点（`ShowActivated = false`）红色反诈预警卡 `GuardAlertWindow`，点击「立即查看并处置」后定位并置顶相关风险项引导人工核对确认；
  - `SteamChokepointWatcher` 监控 `steam.cfg`、`.cef-enable-remote-debugging`、Steam 敏感目录顶层 PE、`steamui`/`clientui` 脚本与只读 `Run`/`IFEO` 注册表基线（对合法 `HKCU\...\Run\SteamSentinelTray` 强制核验发布者指纹、绑定句柄的 `ProductName` 与恶意哈希复核；在 `millennium` 存在时先执行 `SteamAlertEmbeddedEvidence.Inspect` 并拒绝重解析点豁免），自动静默放行官方 `.installed` 清单与可信签名组件；
  - `WorkshopIncrementalWatcher` 异步采样工坊/Mod 新下载落盘（忽略 `.tmp`/`.part`/`downloading` 与重解析点，支持 `watcher.Error` 指数退避重建与 64 项去重队列），通过 `BelowNormal` 受限 `ArchiveWorkerClient` 串行微扫并向主窗口 `_busy` 自动让行（`ShouldYield`）；
  - 新增 `--tray` 与 `--inspect "<path>"` CLI 路由及当前登录用户 SID 独占 `NamedPipeServerStream` 单实例 `SingleInstanceIpc` 转发、`ShellIntegrationService`（`HKCU` 开机自启与资源管理器右键「用 SteamSentinel 沙箱预检」）及 Inno Setup 可选任务与 `CurUninstallStepChanged` 无条件卸载清理；
- **`v0.5.0-preview.2` 覆盖提示、构建夹具清理与诊断脱敏体验优化**：
  - `StatusModels` / `CoveragePresentation` / `StatusMessages` 为 `CONTAINER-UNKNOWN-RANGE` 新增独立原因码 `coverage.unknown_container_range`（「存在未识别的附加字节范围」），不再混用「读取受限或其他检查范围说明」造成权限误解（保持 `CanFullScan = false`）；
  - `scripts/Test-UnifiedStartup.ps1` 与 `scripts/build-release.ps1` 在全部用例通过后自动清理 `startup-fixtures-*` 测试夹具（保留 `-KeepFixtures` 排障开关），防止模拟篡改桩文件遗留在输出目录；
  - `TelemetrySanitizer` 与 `MainWindow.ReadRecentErrorLogs` 自动将非系统/非 Steam 自定义扫描根目录登记为 `%USERROOT_n%`、对非系统路径的非 ASCII/中文目录段执行确定性 `[USER_DIR_#n]` 匿名化（保留公开工坊、系统目录与已知恶意文件名），并在诊断单及本地日志读取阶段过滤超 30 天及跨主次版本旧错误日志；
  - 全量自检门禁基线更新至 **4343** 项（注：遵循项目方式 B 门禁边界，非提权 Medium-IL 终端下 `SteamFullRecoveryBroker`、`P2BSteamRecovery` 与 `BrokerScopeDiagnostics` 3 个依赖 `SeSecurityPrivilege`/管理员权限的既有套件呈固定 `5 fail / 1 skip`，其余全量套件与 Phase 1~4 新增测试全部 0 失败通过，完整提权 L2/L3 门禁由管理员权限或 CI Runner 执行）。

## [0.4.7] - 2026-12-13

- **规则集升级至 `2026.12.13.1`（新增 2026-12-13 `DeskMateHost` `watchdog.ps1` 新变体检测）**：
  - 新增 `STEAMALERT-WATCHDOG-20261213`（含 UTF-8 BOM）与 `STEAMALERT-WATCHDOG-20261213-NOBOM`（无 BOM）精确哈希规则及 `WatchdogRole` 看门狗家族角色映射；
  - 新增 `STEAMRED-STR-DESKMATE-MUTEX`（`Global\DeskMateHostWatch`）与 `STEAMRED-STR-DESKMATE-RESIDENT`（`DeskMateResident.exe`）启发式特征字符串规则。
- **安装器父目录权限兼容与受保护目录原子初始化（`PayloadMaintenance` / `SteamSentinel.iss`）**：
  - 新增 `InspectParentAcl` 对 `{app}` 父目录仅执行句柄锁定、防重解析点及 `NullDacl`（fail-closed）校验，将弱权限/非白名单所有者警告记入日志而不阻断安装；
  - 新增 `PrepareInstallDir` 模式与 `CreateProtectedInstallDirectory`，于 `ssInstall` 文件解包前使用断开继承的 `SDDL`（`D:P`）原子创建受保护 `{app}` 目录并回读校验，细化 `VerifyAcl` 诊断输出。
- **自适应扫描累计预算阶梯扩增与默认节点上限对齐（`ScanResourcePlanner` / `ContainerScanModels` / `ScanLimitSettings`）**：
  - 修复整轮累计预算（`MaximumContentBytes`、`MaximumExpandedBytes`、`MaximumWorkBytes`）申请未传 `known: false` 导致的 1 MiB 逐次提额问题，强制按至少 `1.5×` 阶梯扩增避免耗尽 64 次决策上限；
  - 将 `ContainerLimits.MaximumNodes` 默认上限由 `20,000` 调整为 `250,000`，匹配 `MaximumFiles`（`200,000`）遍历上限。
- **同轮扫描顶层优先文件去重（`ContentScanner`）**：
  - 按当前 `ScanReport` 实例记录已完整检查的顶层文件路径，在所属父目录枚举时自动跳过，消除同一轮扫描中的重复发现与重复节点。
- **修复普通权限下「一键修复 Steam（保留游戏）」启动官方安装器报 Win32 740 错误（`SteamOfficialInstallerService`）**：
  - 新增 `BuildInstallerStartInfo` 与 `StartInstallerProcessWithElevationFallback`，非提权进程直接使用 `runas` 触发 UAC 启动安装器，已提权进程遇 `Win32(740)` 自动回退 `runas`，用户取消 UAC（`Win32(1223)`）转为 `OperationCanceledException`。
- **修复 150% DPI 小窗口下处置结果页首行显示裁切（`MainWindow.xaml`）**：
  - 微调 `BatchResultsTab` 竖向边距使 `784x460`（150% DPI）下首行完整可见。
- **重编译内嵌核心宿主（`STEAMALERT-EMBEDDED-CORE-HOST`）全链路闭合（`BrokerSteamAlertClosure` / `BrokerSteamAlertWatchdog` / `SteamAlertInstallation`）**：
  - 新增 `SteamAlertInstallation.IsInstalledResidentPayloadPath`，覆盖驻留目录顶层 `.exe` / `.exe.bak` / `.exe.old` / `.new.exe` 与更新器 `cache\new.exe`（`IsInstalledResidentPath` 仍仅限 `.exe`，供 Run 键与进程绑定使用）；
  - Broker 闭合校验对声明内嵌证据的隔离目标、驻留目录恢复路径及 `Windows\Caches\cs_*` PE 候选在 Broker 内独立执行 `SteamAlertEmbeddedEvidence.Inspect` 复核，未通过复核的未知驻留文件严格阻断（fail-closed），普通 `cs_*` 缓存仍静默跳过；
  - 内嵌 `.exe` 宿主纳入活动进程、`Run\SecurityHealthHost` 自启动覆盖与看门狗复活观察，待执行 `StopProcess` 按精确路径与哈希匹配。
- **重编译 `.exe.bak` 回滚副本联动展开与依赖链排序（`RelatedArtifactExpansion` / `RemediationDependencies` / `RemediationBatchPlanner`）**：
  - 经独立内嵌证据复核的 `DeskMateResident.exe.bak` 等改名宿主自动纳入家族预览，不再报告 `SteamAlert.Watchdog.ScriptUnconfirmed`；
  - 内嵌证据隔离动作并入 `verified-family:SteamAlert` 同批同链，按看门狗/持久化/进程终止先于载荷隔离排序。
- **默认勾选策略扩展（`FindingItemViewModel.ShouldDefaultSelect`）**：
  - 在自动可处置范围内默认勾选已知恶意、内嵌核心宿主/更新交接、持久化与进程项及高危 Steam 配置修复项；`HEUR-*` 启发式文件、中危 Steam 项、参考项、用户手选风险及需确认/需核验范围保持不勾选，全量自检门禁基线更新至 **4125** 项。

## [0.4.6] - 2026-12-04

- **支持 NTFS 资源属性 SACL ACE（`RA` / `AceType = 18`）完整隔离与回滚（`BrokerFileMetadata`）**：
  - 将 `SecurityInformation` 扩展包含 `ATTRIBUTE_SECURITY_INFORMATION (0x20)`，并在 `ReadSecurityDescriptor` 白名单中放行 `SYSTEM_RESOURCE_ATTRIBUTE_ACE_TYPE (18)`，解决自定义目录中携带系统资源属性（如 `S:AI(RA;;;;;WD;("IMAGELOAD",TU,0x0,1))`）的文件被执行前预检误拒的问题；
  - 同步升级 `Apply` 与 `RestoreAutoInheritedAcl`：当原始 `SACL` 包含资源属性 ACE 时，在 `SetFileSecurity` 与 `SetSecurityInfo` 阶段一并传递 `0x20` 并完成严格往返核验；
  - 新增 `ScopeResourceAttributeRoundtripAsync`（同时覆盖常规与 `D:AI + S:AI` 自动继承共存场景）回归测试。
- **细化元数据不兼容诊断信息（`BrokerScopeText`）**：
  - 新增 `Scope.UnsupportedMetadata.Attributes`、`ExtendedAttributes`、`AlternateStream` 与 `SystemAclAce` 双语诊断资源，在拒杀无法恢复的文件时直接汇报具体不支持的文件属性掩码、EA 字节数、未知 ADS 流名或 `AceType` 编号。
- **修复批次执行前失败（`NotStarted`）错误展示与重复文案问题（`RemediationBatchPlanner` / `MainWindow`）**：
  - 修复 `RemediationBatchPlanner.RefreshOutcomes` 在目标因前置准备/校验失败处于 `NotExecuted` 时仅展示通用中断提示、隐藏 `run.Errors` 真实异常且导致同一句 `BatchIncomplete` 重复显示两遍的问题；
  - 优化 `RemediationTargetOutcome.Reason` 主次文案去重逻辑及 `MainWindow.FormatIncompleteTargetDetails` 弹窗级错误提取，新增中英文及旧记录回归测试，全量自检门禁基线更新至 **4103** 项。

## [0.4.5] - 2026-12-04

- **规则集升级至 `2026.12.03.1`（新增 2026-12-03 RimWorld 创意工坊 `3849926760` 投毒变种检测与处置规则）**：
  - 覆盖 `DuskHaven.dll`、`ApplicationFrameHost_1.9.93.exe` 与 `SteamAlertCore.dll v1.9.93` 等投毒变种组件。
- **跨版本内嵌已知恶意家族组件双因子静态证明（`SteamAlertEmbeddedEvidence`）**：
  - 新增跨版本内嵌已知恶意家族组件的双因子静态证明，解决载荷高频重编译后降级为只读提示而无法直接清理的问题。
- **补齐断网复活缓存发现、联动展开与 Broker 闭合校验**：
  - 完整覆盖 `%LOCALAPPDATA%\Microsoft\Windows\Caches\cs_*` 断网复活缓存的扫描发现、联动展开及 Broker 闭合校验链路。
- **扩展托管深层行为链检测（`ManagedSteamAlertInspector`）**：
  - 新增支持 RimWorld `Verse.Mod` 基类与 Win32 P/Invoke 下载驻留行为链检测，全量自检门禁基线更新至 **4098** 项。

## 0.4.4 修复非自动继承目录隔离校验误报与处置失败详情展示 — 自签名预发布 - 2026-12-04

- **修复非自动继承（非 `AI`）传统 ACL 文件隔离安全校验误报（`BrokerFileMetadata`）**：
  - 修复高层 `advapi32!GetSecurityInfo` 受线程 `SeSecurityPrivilege` 开关状态影响而对无 `AI` 标志的传统 ACL 文件动态合成 `ID` / `S:P` 标记、进而导致确认前准备阶段与执行前复验/删除后复验/回滚校验之间出现「安全描述 SHA-256 不一致」拒绝隔离样本的跨阶段漂移 Bug；
  - 将 `BrokerFileMetadata.ReadSecurityDescriptor` 升级为通过 `ntdll!NtQuerySecurityObject` 直读文件句柄真实的磁盘安全描述符，并在 `Capture` 中将 `SeSecurityPrivilege` 收敛至仅打开 SACL 句柄，消除隔离、删除后复验、回滚及 Steam 配置回滚全链路的同类风险；
  - 新增 `ScopeDiagnosticLegacyAclPrivilegeConsistencyAsync` 端到端回归测试，在无 `AI` 且含空 SACL 的传统 ACL 夹具上完整覆盖准备、隔离、删除复验与回滚全过程。
- **修复「处置结果」页失败原因不可见/默认选中被跳过项的问题**：
  - 保持「处置结果」表格既有 2 行紧凑行高不变，新增支持双击数据行直接打开「完整记录」弹窗；
  - 处置未全部完成时自动弹出的详情窗口现在按「失败源头优先」顺序直接列出未完成目标的完整路径、状态与具体失败原因；
  - 进入「处置结果」或点「查看详细记录」时默认优先定位首个 `Failed` 失败源头目标（而非被前置跳过的从属目标），并优化 `Ui.BatchOutcome.WarningDetail` 双语指引，自检门禁基线更新至 **4075** 项。

## 0.4.3 DeskMateHost 新变种查杀与 IFEO 映像劫持修复 — 自签名预发布 - 2026-12-01

- **规则集升级至 `2026.12.01.1`**：
  - 新增 8 条精确 SHA-256 恶意规则：`DeskMateResident.exe` 驻留宿主、`SteamAlertCore.dll`（v1.9.66，XOR 还原后载荷）、`DeskMateHost\watchdog.ps1`（含/无 UTF-8 BOM 双变体），以及内嵌辅助组件 `steamwrap.exe`、`LnkSetup.exe`、`SA_Setup.exe`、`SteamIfeoLoader.exe`；同步新增 C2 域名 `dfdsfsdfsd.top` 与 `dash.dfdsfsdfsd.top`，并补齐中英双语显示资源。
- **托管内嵌核心静态证明与深层行为检测升级（`SteamAlertEmbeddedEvidence` / `ManagedSteamAlertInspector`）**：
  - 支持从入口类型静态构造函数 `.cctor` 解析经 `RuntimeHelpers.InitializeArray`（`FieldRVA`）初始化的只读字节密钥，静态归约原位循环 XOR 解密基本块，并追踪受控 `File.WriteAllBytes` → `Assembly.LoadFrom`（含无害同类辅助调用与异常回退）数据流，即使外层壳重编译换哈希仍可实锤归因并联动清除自启动项与进程；
  - 深层行为检查器同步支持 `Assembly.LoadFrom` 与 `.cctor` `FieldRVA` 密钥静态异或还原后的 PE 检出。
- **`DeskMateHost` 家族目录、守护脚本、交接脚本与 Broker 闭包贯通**：
  - 全链路扩展 `%LOCALAPPDATA%\DeskMateHost` 目录、`watchdog.ps1`、`%TEMP%\dm_*.tmp` 候选载荷发现、Loopback 归因及 Broker 守护闭包，保留 `steamwrap.exe` 交由 Steam 官方分包原位恢复，不误删正版客户端路径；
  - `SteamAlertUpdateHandoff` 在保留旧版 23 行 `tasklist` 模板的同时，支持新版 19 行 `taskkill /IM "<TargetExe>" /F >nul 2>&1` + `<TargetStem>.new.exe` 更新交接脚本模板。
- **新增 `steam.exe` IFEO `Debugger` 映像劫持检测与可逆修复（`STEAM-IFEO-DEBUGGER-HIJACK`）**：
  - 扫描 `HKLM` 64/32 位视图下 `Image File Execution Options\steam.exe\Debugger`，自动将指向的本地劫持程序纳入候选扫描范围；
  - Broker 严格限定目标范围，在持久化原始快照后事务删除 `Debugger` 值，支持复核验证与不覆盖外部新值的可逆回滚。
- **扫描结果处置状态与同物理目标联动展示优化（纯展示层升级，零放宽执行权限）**：
  - 同物理文件或压缩包已有可勾选修复项时，同一目标上的不可勾选伴随证据行自动呈现温和灰蓝色的「随压缩包一并处理 / 随同文件一并处理 / 随同文件一并修复」联动说明（并在悬停提示与导出报告中保留原始单条原因），同时主表默认将可勾选修复项置顶排在只读项之前；当外层路径被范围策略阻断时绝不误标联动覆盖；
  - 彻底修正高危/专属指引/信息级观察项误套“未确认为病毒，普通软件或游戏 Mod 常见，一般无需处理”兜底文案的问题：独立压缩包内确认恶意载荷明确提示「需手动清理」与勿解压删除建议，自带结构化指引（如 `STEAM-CLIENT-BINARY-MISSING`）直接展示专属修复指引，说明/日志文档（`Information` 级）归入「信息提示」，托管行为/家族特征/窃密目录/客户端篡改/启动项关联线索分别提供准确通俗的大白话双语说明，自检门禁基线更新至 **4069** 项。

## 0.4.2 Steam 全链路安全自动恢复（三层体系） — 自签名预发布 - 2026-11-27

- **Tier 1 官方分包清单与离线/按需 CDN 校验引擎（`SteamPackageCatalog` / `SteamPackageArchive`）**：
  - 严格解析 `steam_client_win64.manifest` / `win32` / `publicbeta` 节点清单，并完成 `.installed` 文件自带 `SHA1` 尾标自校验；
  - 支持从 `.zip` 与 Steam `.zip.vz`（`VZ` 头 + LZMA + CRC32 + `vz` 尾）流式提取单个官方原始文件并校验 SHA-256；当本机缺失对应分包且准备期允许补拉（`allowPackageDownload: true`）时，仅针对目标分包通过 HTTPS 从官方 CDN 按需下载并验签；提取后的 `.js`/`.html`/`.css` 须零 UI 篡改信号，`.exe`/`.dll` 须通过离线 Valve Authenticode 签名校验。
- **Tier 2 无缝退场、原位覆盖还原与回滚保护（`SteamProcessController` / Broker / UI）**：
  - 移除界面执行处置前对运行中 Steam 的硬阻塞弹窗；当目标涉及 Steam 配置/UI/程序时，在预览确认窗自动提示将在确认后安全退出相关 Steam 进程；
  - `SteamProcessController` 严格限定仅关停属于当前修复目标 `SteamLayout` 目录且经 `steam.exe` 验签关联的子树进程（支持优雅退出与受限强杀兜底），绝不误伤无关实例或当前进程自身；
  - Broker 原位还原（`PackageRestore`）先完成备份至隔离区并绑定档案 SHA-256 身份，回滚支持安全还原且保留失败自恢复状态；若断网无法获取官方分包，优雅保留既有 `UiFile` 隔离并提示转为 Tier 3 官方兜底。
- **Tier 3 Valve 官方安装器兜底与安全降权自检拉起（`SteamOfficialInstallerService`）**：
  - 结果操作栏按需呈现「一键修复 Steam（保留游戏）」与「打开 Steam 自动补全」入口（默认折叠，严格保持 `784x460` 最小窗口及中英文热切换下 `ResultButtons` 与文字零遮挡、零截断）；
  - 官方安装器兜底仅接受 Valve 官方 HTTPS CDN 源，全程持有独占读锁校验 `Valve Corp.` Authenticode 签名及内嵌时间戳证书，退场 Steam 后执行静默覆盖安装（保留用户 `steamapps` 游戏库）并自动复扫刷新；
  - 自检拉起在管理员高权限状态下优先通过交互式 Shell 令牌降权以普通权限启动已验签正版 `steam.exe`，找不到可用普通令牌时明确拒绝高权限拉起；
  - 新增四步可视化修复进度舞台（`RepairStepperPanel`）、`SteamOfficialInstallerService` 安装包字节级与阶段细粒度进度上报、`BatchOutcomeBanner` 处置结果汇总横幅与全链路大白话双语文案重构。
  - 新增 `SteamPackageEngine`、`SteamInstallerAndProcess`、`SteamFullRecoveryBroker` 与 `SteamFullRecoveryUi` 回归套件，自检门禁基线更新至 **4005** 项。

## 0.4.1 扫描精准降噪与列表展示优化 — 自签名预发布 - 2026-11-27

- **精准降噪减少无效“需要复核”**：
  - 修复带合法离线 Authenticode 数字签名的原生 PE 二进制（如 `msedge.dll`）误触 `HEUR-SCRIPT-TOKEN-COOCCURRENCE`（发现需复核的脚本相关字符串）的问题；未签名或签名损坏的 PE 以及脚本流继续保留该复核检测，强启发式（如 `HEUR-STEAM-UI-PATCHER`）、已知恶意哈希与域名规则对全部 PE 保持完整生效；
  - 对 Valve 官方最新正式版（`1794536281`）、Public Beta 版（`1795567705`）及本机 Steam 全套前端资产进行真实引擎对照实测，全部 0 误报，证实正版最新版 `sp.js` 不会触发误报；
  - 将不含禁更或控制项的普通 `steam.cfg` 存在提示（`STEAM-CFG-PRESENT`）归入「信息与参考」默认折叠组；
  - 优化容器覆盖缺口阻塞粒度：`FindingCategory.Coverage` 缺口仅精确阻塞其自身指向的目标路径，不再因大压缩包外层或兄弟成员触及容量上限而连坐包内已完成格式识别的良性成员继续留在主表。
- **主表列宽与测试稳定性优化**：
  - 将风险列表「严重度」列宽扩至 `114px`、「分类」列宽扩至 `98px`，确保最小窗口 `784x460` 与中英文界面下「低风险提示 / Low-risk notice」「Steam 客户端 / Steam client」完整显示不出现省略号；
  - 将并发敏感套件 `V030AdaptiveScan` 标为独占串行执行，自检门禁基线更新至 **3885** 项。

## 0.4.0 界面焕新、语言热切换与精准三层分层 — 自签名预发布 - 2026-11-22

- **极简现代界面与扫描动效**：移除顶部厚重深黑蓝大横幅，升级为纯白单层导航顶栏与页内语义状态卡片；为顶部活动条增加大号百分比靛蓝胶囊，并在空态扫描时于结果区居中呈现纯矢量雷达脉冲环 + 实时圆弧百分比（28px）与流光扫描舞台；精简诊断/状态文案，“详细信息”默认折叠收起，不再扫完自动弹出占屏。
- **语言设置真热切换**：在“语言 / Language”保存切换后，无需重启即可同步刷新主窗口、已打开提示与列表内容，保留当前勾选状态。
- **三层智能分层与消除“有结果却点不了处理”**：
  - 下线前端「保守 / 激进模式」切换开关（防止用户误选全部清理启发式项），修复 `RemediationModePolicy.CanRequestQuarantine` 放行 Information 级的漏洞，后端与 Broker 保持对历史病例的只读兼容；
  - 补全三条高置信真威胁的直接可处置链路：命中强结构指纹且具备安全外层哈希的 `VPET-FAMILY-STRUCTURE`、评分 ≥ 80 且通过防重定向哈希验证的 `STRUCT-RANDOM-PYTHON-STEALER-HOST`（`WindowsUpdatem.exe` 文件级隔离）、以及命中已知恶意哈希并验证 Win32 服务契约的 `PERSISTENCE-SERVICE-KNOWN` 服务禁用；
  - 不可选行隐藏灰色假勾选框；「信息与参考」默认折叠区扩展收纳 hosts 已阻断防护（`NETWORK-C2-BLOCKED`）、无异常信号安装包、`STEAM-MOD-MILLENNIUM`、纯文档字符串、`WORKSHOP-PROJECT-METADATA` 及无关联异常的纯本地环回代理（PAC 脚本代理与远端代理继续严格保留在主表供人工核实，覆盖率缺口永不折叠）；
  - 完整便携目录（经 `SHA256SUMS.txt` 校验）支持扫描、管理员处置与复核，并附便携位置提示。
- **工程与测试体系升级**：整合 `Test-Local.ps1` 三档本地门禁（L1/L2/L3）、并发 CI 与确定性时钟加速，自检基线扩展至 **3874** 项。

## 0.3.6 preview.3 守护链与处置复验 — 自签名预发布 - 2026-11-17

- 整合守护链清理、防火墙复验、失败记录和扫描覆盖提示修正；旧标签与原始测试记录保留。
- 跨会话慢复验回归保留 runner 耗时、状态和失败诊断，继续使用相同的 15 秒预算与成功断言。
- 最终回归与发行身份以附件记录为准，见[中文发行说明](docs/RELEASE-0.3.6-preview.3.md) / [English](docs/RELEASE-0.3.6-preview.3.en.md)。

## 0.3.6 preview.2 处置复验与失败记录修正 — 自签名预发布 - 2026-11-17

- 防火墙只读复验缩小查询范围并使用独立的 15 秒上限；普通动作和第二轮整体预算保持原上限。全部条件验证与依赖阻断继续保留。
- 处置结果显示首轮错误，完整记录包含目标、前置动作、两轮复验与运行级错误。所选扫描目录全部被跳过时明确提示未执行内容检查。
- 固定快捷方式回归夹具，消除本机与 CI 两项计数差异。整合原有守护链清理与结果页分组，见[中文发行说明](docs/RELEASE-0.3.6-preview.2.md) / [English](docs/RELEASE-0.3.6-preview.2.en.md)。

## 0.3.6 守护链清理与结果页升级 — 自签名预发布 - 2026-11-17

- 规则 `2026.11.17.1` 覆盖新 SteamAlert 主程序、内嵌 Core 与有／无 BOM 的守护、更新、启动脚本；将已核验的 PowerShell／CMD 实例、自启动和更新副本纳入同一次清理预览。
- 管理员执行端绑定脚本字节、完整命令、PID 与创建时间，按依赖顺序处理并在每步前复查。新增实例或更新链变化会阻断后续动作，系统解释器和无关正常脚本保持不变。
- 结果页区分重点项与参考信息，单纯格式差异默认折叠，分数移到详情，全选不包含折叠参考项。整合此前本地预览的脚本修复、保守／激进模式与 Steam 配置修复。
- 具体行为、验证范围和签名边界见[中文发行说明](docs/RELEASE-0.3.6-preview.1.md)与[English](docs/RELEASE-0.3.6-preview.1.en.md)。最终构建和测试计数以本次发行附件为准。

## 0.3.4 Steam 脚本修复 — 本地预览 - 2026-11-11

- 完全退出 Steam 后，处置预览自动包含已确认的 SteamAlert 脚本注入修复。先清除相关下载器、驻留进程和自启动项，再备份并移除固定注入尾段。被覆盖的源码映射注释无法从修改后的文件重建，其余字节保持一致。
- 管理员执行端独立核对文件与父目录身份、修复前后哈希和清理依赖。原件备份与写入状态持久保存，写入失败自动恢复。回滚核验当前版本，支持中断重试并识别 Steam 后续更新。
- 大批量脚本分批处理，前批清理未完成时停止后续修复。双语预览、逐项结果和自动复扫显示脚本修复状态。

## 0.3.3 深空当铺 SteamAlert Mod 检测 — 自签名预发布 - 2026-11-10

- 规则 `2026.11.10.1` 新增下载器、常驻宿主和核心 DLL 的 SHA-256。完整扫描会核对已安装的 Mod 与常驻文件，按文件列出处置预览。
- 托管代码行为和 Steam 界面加载本地脚本的迹象可单独复核。原始 RAR 离线扫描覆盖 30 个文件成员，两个下载器副本及一个宿主均命中。扫描与恢复步骤见[中文发行说明](docs/RELEASE-0.3.3-preview.1.md)和[英文发行说明](docs/RELEASE-0.3.3-preview.1.en.md)。

## 0.3.1 大规模扫描与病例保存修复 — 自签名预发布 - 2026-11-09

- 发布标签 `v0.3.1-preview.1`，产品版本提升至 `0.3.1`，规则版本仍为 `2026.09.28.1`。完整来源、验收和升级兼容性见[发行说明](docs/RELEASE-0.3.1-preview.1.md)。
- 接收结果时只统计当前诊断快照，修复大量正常文件触发显示消息总量超限；初始和批准后的文本预算同步到接收端，发送前计入最终诊断。
- 大病例使用有界分片、长度和 SHA-256 校验与原子清单，保存、读取、更新和导出保留完整报告。兼容读取旧病例，保存时迁移；0.3.0 不支持新存储格式，回退前应导出完整记录包。
- 新增十万级分片和病例回归，以及使用最终受限 Worker 的大规模无害文件实扫验收。具体测试计数与身份以发行附件为准，不沿用旧构建的安装、感染和硬件验收结论。

## 0.3.0 兼容修订 5 — 自签名预发布 - 2026-10-02

- 发布标签 `v0.3.0-preview.5`，产品版本 `0.3.0`、规则版本 `2026.09.28.1` 保持不变。来源、最终哈希及验收边界见[本轮发行说明](docs/RELEASE-0.3.0-preview.5.md)与发行附件。
- 统一原生启动器先核验完整负载，再检测实际 App、Worker 和提权后的 Broker 宿主。只有已知 CET 错误与对应退出码同时成立且尚未就绪时，才允许一次兼容尝试；未知错误、超时、完整性失败及业务退出均不会触发重复处置。
- 标准与兼容宿主共用同一套 DLL 和 .NET 10.0.12；保留 Low Integrity、Job Object、Broker UAC 和安装完整性边界。安装器对两种 Worker 宿主及旧名别名分别设置入/出站阻断，共六条，并核验精确路径与规则条件。
- 原生启动失败和托管未知错误生成有界本地报告，界面提供可取得的报告路径；常见凭据与用户目录信息脱敏，不自动上传报告。修复长元数据路径导致包核验误报缺失的问题。
- 本地准备基线：完整原生 2,710 项、统一启动 30 项、防火墙契约 22 项、安装维护 56 项和机器状态 43 项，均零失败、零跳过。发行从干净提交重建，最终实际计数与构建身份以附件为准；本地 dirty 包不替代发行身份。受影响的旧 Win10 CET 硬件及最终包安装、升级、卸载尚未复测，历史实机结果仍绑定原构建。

## 0.3.0 处置修订 4 — 自签名预发布 - 2026-09-29

- 发布标签 `v0.3.0-preview.4`，产品版本 `0.3.0`、规则版本 `2026.09.28.1` 不变。精确发行身份与验收见[发布索引](docs/RELEASE-0.3.0.md)。
- 自动核验已结束的历史操作，保存结果后恢复新的处置入口，修复“可全选但预览并处置不可点”。未开始动作的预检查拒绝与真正的未知执行结果分开记录。
- 不可用原因直接展示在按钮附近，提供检查、原范围重扫或查看记录；状态/原因与中英文文字分离。旧未知结果保留，旧计划不重放，旧扫描不能用于新处置。
- 增加保存失败、受保护结果身份、通道占用、跨病例重试及双语小窗口回归；修复 WPF 测试隐式启动真实窗口的问题。
- 本地修复基线完整原生 2,615 项、安装维护 56 项、状态 43 项全部通过；发行从干净源码重建并重跑必需门槛。Windows 10/11 安装 GUI、真实感染恢复和物理跨屏不记作本修订重测。

## 0.3.0 规则修正 3 — 自签名预发布 - 2026-09-28

- 已于 2026-09-28 公开发布 [v0.3.0-preview.3](https://github.com/fenglinbei/SteamSentinel/releases/tag/v0.3.0-preview.3)，产品版本保持 `0.3.0`，规则版本更新为 `2026.09.28.1`。产品及安装器从干净提交 `67e507b744a88e072707ae3c6d2ebdf34f3e7429` 完整重编译，构建身份为 `0.3.0+67e507b744a88e072707ae3c6d2ebdf34f3e7429.preview`；没有沿用修订 2 的旧程序二进制。
- 通用下载、执行及验证码等词语共现改为 Medium/40、仅供复核，不再据此隔离文件或把加载它的进程放大为高风险。MSI 静态声明、快捷方式和运行历史中的同类弱证据同步收紧。
- `.node` 原生模块与 PE 格式兼容，仍检查内容及哈希；仅匹配历史落地路径改为 Low/20 路径观察，不据文件名或目录名判断恶意。
- 保留精确恶意哈希、专用强组合、VPet 家族和独立配置规则。旧报告不重写；界面选择、关联补查及新处置方案拒绝退役弱规则，独立重新确认的恶意哈希仍可处置。请升级后重新扫描原范围。
- 增加固定词、编码和解码窗口位置的有界证据，避免复制邻近原文；同步中英文说明、误报反例与强规则保留测试。CI 旧中文文本断言固定使用显式显示语言，实机并发断言遵守 CPU 容量，同时保留 2／4／8 逻辑 CPU 对应 1／2／4 路的规划验证。
- 新原生完整自测 2,469 项、同提交 Windows CI 2,469 项、安装维护 56 项、状态迁移 43 项分别通过，均零失败、零跳过，不跨运行相加。载荷清单 535 项，二进制 ZIP 536 个文件（含清单），源码 ZIP 410 个文件。安装器 SHA-256：`33AE8B1B9A1C5C2E8B82F92210686FE9E525BF59415C89FD03F53E5C1DEA140B`。
- 正式签名 Core 的历史 JSON 回放确认三报告／三项旧弱规则全部不可处置，独立配置项保留 1/1，三份原 ZIP 均未改写。该回放不读取报告中的目标文件，不证明原 DLL 安全，也不代表管理员 Broker 独立恶意性核验。
- 最终包 Windows 10／11 验收、静态语料及重启结果：**两机各通过 164 项误报专项，完成升级、同版重装、535 项载荷核验、中英文启动探针、原三项扫描／导出与独立双语取消补验，以及一次重启复核；三份原始 ZIP 静态扫描保留 15 条预期强规则，覆盖为 Complete／Partial／Complete**。本轮原 Windows 10／11 普通用户助手只通过 3/4：过时 Stage 显示文字未触发取消，保留原失败；独立稳定 ID 取消补验中英文均通过并另列，不能将原助手改记为 4/4。详细分层见[发布索引](docs/RELEASE-0.3.0.md)。
- 修正范围、重新扫描及管理员处置边界见 [中文说明](docs/FALSE-POSITIVE-CORRECTION-0.3.0.md) / [English](docs/FALSE-POSITIVE-CORRECTION-0.3.0.en.md)。自签名 Pre-release、暂停项及早期感染恢复证据的原候选身份继续保留。

## 0.3.0 自签名预发布版 — 安装修订 2 - 2026-09-28

- 已发布 [v0.3.0-preview.2](https://github.com/fenglinbei/SteamSentinel/releases/tag/v0.3.0-preview.2)，产品版本保持 `0.3.0`。本修订身份与证据保留在原发行附件；最新状态见 [发布状态与验收索引](docs/RELEASE-0.3.0.md)。这是自签名 GitHub Pre-release，没有公共受信任证书链或时间戳。
- 修复 `ADMINI~1` 等合法 Windows 短名称触发安装预检 `Code=UnsafePath; Path=; Mode=Preflight`：通过实际句柄逐级解析并固定父目录，保留重解析跳转、硬链接及不可信写权限拒绝条件；失败日志补充路径用途、阶段、输入和实际路径。
- 补齐早期 0.3.0 的 `Assets\App.ico`、`Assets\App.png` 精确旧文件迁移，只有大小和 SHA-256 同时匹配已验真原件才退役。修改过或未知文件继续保留并阻止升级。
- 七个产品二进制与 preview.1 完全一致，未重编译产品代码；安装器重新编译并签名。新增验收为源码维护 56 项、状态迁移 43 项，Windows 10／11 各 56 项维护专项，以及最终包的短路径升级、普通路径重装、531 个载荷文件核验、普通用户扫描／导出／取消和重启后复核，均通过。
- 2,358 项产品完整回归保留为同二进制基线，本修订未重跑；早期 GUI、样本、感染与恢复证据保留各自原候选身份。本机实际旧安装仅执行只读预检，没有自动升级；虚拟机旧布局夹具不等同于完整早期构建重装。
- 本次标签源码快照为 `5878b6139caaf7cab90c647eb92c9c5d8a6febc6`；400 个源码文件按 Git 行尾规范化与源码包一致。产品仍保留原 dirty Preview 构建身份。安装器 SHA-256 为 `0A3DC1284BFC029E454316B89DC08A9216CBAF8411E3608C5EE85A51C9BFD2D7`。

### 0.3.0 首次自签名预发布（preview.1）

- 已冻结候选09经自签名发布为 `v0.3.0-preview.1`，七个自有程序、安装器与卸载器完成签名核验；签名后 Windows 10／11 安装升级、文件及记录保留、普通用户扫描／导出／取消和重启复核通过。完整记录见 [preview.1 发行页](https://github.com/fenglinbei/SteamSentinel/releases/tag/v0.3.0-preview.1)。
- 产品能力包括 SmartPet、天籁之音与刮刮乐变体检测、ZIP 中文成员修复、中英文界面及导出、资源额度授权、有界文本／脚本并行、小窗口布局和精确处置预览。基础扫描不调用 AMSI，其缺席不单独产生覆盖缺口；实际读取、解密、格式和资源缺口继续保留。
- 保留范围：不承诺 ISO／DVD 扫描；跨物理显示器测试暂停；旧版有条件迁移说明未目视检查；天籁两段未解释依赖尾部保留 Partial；不声明整机无感染或已测得并行加速倍数。

### 0.3.0 开发历史（2026-09-21 至 2026-09-27）

以下条目保留各阶段当时状态与测试计数。旧文档中的“待验收”“未制作安装包”和 AMSI Partial 不代表当前发布状态，也不将旧感染恢复结果改称最终包完整复测。

- 2026-09-27 当时发布准备：基础扫描不调用 AMSI，缺少该增强项不再把基础扫描显示为“不完整”；真实文件、容器或资源限制仍按稳定原因码报告。后台结构化消息、中英文界面与安装器已接入；当时最终候选的实际升级和界面验收仍需完成。
- 安装升级增加来源核验与精确旧文件退役；仅对两套已验真 0.2.0 来源留下的固定、无数据状态目录自动收紧写权限，使用受保护的进度记录处理安装中断。已有数据或未知权限保留并给出中英文原因。完整规则与边界见 `docs/INSTALLER-UPGRADE-0.3.0.md`；不代表所有未知旧构建均可自动升级。

- 2026-09-26 扫描资源与性能：扫描前预检，额度受限时显示资源估算和风险，由用户选择保持、停止或提高后续扫；默认只影响本次，明确勾选才保存。新增可选资源审计，沿用稳定状态/原因码与双语资源分离。普通文本与脚本支持受整轮预算约束的 1/2/4 路并行，优化节点索引、路径查询、上下文复用和内存回收。见 `docs/ADAPTIVE-SCAN-0.3.0.md`；版本号、安装和升级身份保持不变，未冻结新安装包。

- 2026-09-23 DPI 修复：按实际表格视口、行高和物理像素分配选项/证据面板空间，修复小窗口结果行裁切，保留内部滚动与操作按钮；声明 Per-Monitor V2 DPI 感知。校正分数缩放下的留白/居中判据并增加真实裁切反向检查。完整原生回归 2,240 项通过，中英文 100%–200% 五档布局共 3,840 项通过；1,210 张截图完成内容及尺寸校验。详见 `docs/DPI-LAYOUT-0.3.0.md`；Windows 10、多显示器与最终候选安装后的验收仍待完成。

- 第 6 步语言与导出：已按用户批准的规则加入自动 / 简体中文 / English，按用户保存、下次启动生效；管理员窗口继承当前实际显示语言。Markdown / 记录包可选择本次语言，JSON 不增加显示语言字段，原始证据保留并标注来源。再增 20 组资源，累计 1,249 组；中英文 WPF 各 350 项、资源回归 356 项、语言专项 97 项通过。见 `docs/LANGUAGE-SETTINGS-0.3.0.md`；后台剩余消息、安装器及联合验收待完成。

- 第 6 步界面资源批次：新增 494 组主窗口、弹窗、辅助功能及交互提示资源，当时合计 1,229 组；修正英文表头、页签和小窗口按钮长度，保留原始证据与机器判断。该批次中文 / 英文真实 WPF 各 338 项通过，资源及受影响回归 356 项通过。后续语言入口接入结果见上一条及 `docs/LOCALIZATION-UI-0.3.0.md`。

- 第 6 步共用资源：补齐 668 组中英文风险、容器、AMSI、处置验证、诊断、扫描预算和报告资源，连同状态资源共 735 组；支持隔离的指定语言渲染，原始证据与 JSON 机器值保留。资源及受影响专项 356 项通过；语言设置、完整英文 UI、后台旧说明接入和安装器仍在后续阶段。见 `docs/LOCALIZATION-RESOURCES-0.3.0.md`。

- 第 6 步状态基础：新增独立的扫描执行状态、处置目标状态和稳定原因码，替换中文取消判断、结果计数、覆盖原因分类及诊断名称判断。通过共享中英文资源生成显示文字，旧 JSON 原文保留且缺失状态保持未知；完整英文界面与安装流程尚未完成。详见 `docs/STATUS-AND-REASON-CODES.md`。

- 第 3 步加入 VPet 新变体的 12 个核心组件、三个原始恶意包和 19 个新增域名，规则版本 `2026.09.20.1`；按 AppID `1920960` 发现本地 `mod` 与工坊，元数据仅用于展示。
- 统一 ZIP 校验器和解压器的 UTF-8、Unicode Path 与固定 CP437 名称策略，保留元数据冲突、内容 CRC 和路径边界检查。刮刮乐补齐此前遗漏的三个中文成员。
- AMSI 增加阶段、HRESULT、架构和完整性级别诊断，附官方正常插件固定复现；兼容性根因尚待解决，扫描失败继续显示 Partial。
- 第 4 步加入受限 PE 数据区还原、托管外壳 IL 结构与同 MOD 组件关系。六个派生哈希与独立证据一致；仅验证通过的家族尾部取消未知范围缺口，天籁之音另外两个依赖的未知尾部继续保留 Partial。
- Steam 检查增加 HTML/CSS 及 PX 属性提供脚本与客服路由的逐文件关联，保存锁定快照哈希；日期/远程门槛只作静态观察。三个新规则均仅供复核，不扩大自动处置资格。
- 修复只读恶意源建立隔离副本后无法删除原文件的问题：只在已取得写属性权限的同一验证句柄上使用忽略只读标志，保留映像占用检查及原 ACL/属性，不按路径重开。完整回归 1,940 项通过；三个断网感染克隆已通过精确隔离、固定同版本 Steam 恢复、系统重启与官方 Steam/VPet 再启动，证据已封存。详见 `docs/VARIANT-0.3.0-STEP5.md`；安装器、界面、产品宿主关联及自动恢复尚未全部验收。
- 46 项静态回归及 128 项新增专项通过，包含时间戳变更、重打包、损坏尾部、官方正常插件和两种门槛值的 UI 模板。宿主 AMSI 的 Norton 提供程序与原 VM 的 Defender 环境差异已记录，兼容性仍未解决。英文及联合发布仍在后续阶段；未制作安装包。见 `docs/VARIANT-0.3.0-STEP4.md`。

## 0.2.0 Preview - 2026-09-06

- 2026-09-07 更新：新增“较低／低／中／高／极高／自定义”扫描预算预设，中档保留原默认。开放 32 项大小、递归深度、读取、解压、时间、内存、临时磁盘与报告预算；按快速和完整／自选模式保存，手动补查使用当前设置。正文检查与资源验证不再夹回旧固定上界，每项说明调高／调低后果，报告记录实际预算。详见 `docs/SCAN-SETTINGS.md`。
- 新增逐层容器记录，分别呈现格式识别、目录、解密、完整性和内容检查；保留外层目标与哈希、内层路径、父层相对范围、卷清单和失败原因。新增“容器检查”页、缺卷补充目录、局部重试与独立恢复导出。
- 在锁定的 SharpCompress 0.50.4 上增加受控 RAR、ZIP 与 7z 二进制切分适配；支持嵌套兄弟分卷、MP4 尾随已验证 ZIP/RAR 范围、RAR SFX 静态配置及改名归档。RAR 加密、固实跨卷与密码长度兼容路径增加独立完整性核验，受支持的具体形式见 `docs/ARCHIVE-IMPLEMENTATION-0.2.0.md`。
- 范围流、解码、临时空间及重试改用统一 64 位预算；完整/自定义模式默认单成员 8 GiB、逻辑展开 32 GiB、读取与解码工作量 64 GiB、深度 12、临时峰值 16 GiB。失败不退还实际消耗，原生接口不可测的读取/解码另行保守预留；MSI/CAB 保留自身更小限制。Worker 保持 Low Integrity、1 GiB Job 和独立超时取消边界。
- 深层 PE 使用同一锁定文件身份进行离线 Authenticode 检查，区分有效、未取得文件签名、摘要不匹配、不受信任和无法完成。修复 WinTrust 接收异步句柄时误报摘要不匹配的问题。签名观察不直接授权处置，也不代表内容安全。
- 正常报告只导出元数据；用户主动恢复时，内容以 `.scan` 名称及证据清单写入独立目录，使用持续持有的目录和文件句柄防止路径替换。未执行 SFX、安装命令或提取成员，密码不进入日志、报告或命令行。
- 同时包含此前已完成的代理/证书只读诊断、关联组件分析、精确变更和病例复验框架。真实恶意配置规则、原生变更/恢复与重启、干净 Windows 10/11 安装矩阵仍是独立验收门槛。此包通过可追溯 Preview 流程交付，不声明正式公开发行验收完成。

## 0.1.19 - 2026-09-05

- 同版本密码交互修复：保留单密码与三种作用域，增加有序多密码候选及本次跳过所有未能解密的加密包；适用密码仍会尝试，未解密内容保留未检查记录。密码输入及重试预算继续受限，密码不进入日志、报告或命令行。详见 `docs/PASSWORD-0.1.19.md`。
- 密码输入框右侧增加显示/隐藏眼睛按钮，默认遮蔽；隐藏时清空明文框，候选列表始终遮蔽，提交、跳过与关闭均清理输入并恢复隐藏。
- 补齐目录加密在首个条目前的密码解码预算，每轮最多 512 次带密码尝试；失败历史使用有界的本轮带密钥指纹，避免批量失败密码重复解码。达到上限明确保留检查缺口。
- 同版本缺陷修复：扫描摘要区分部分检查、全部完成和未执行检查，明确补查建议；统一“检查范围说明”等文案，严重度不再等同于已确认病毒，密码提示明确仅在本次扫描中暂存。版本号、界面设计、扫描规则与处置权限不变。
- UI 视觉协调：统一表格单元格模板，使留白和垂直居中实际生效；单行最小高度从 40 调整为 32，长文本仍按需要换行并保留全文阅读。
- 风险、覆盖和隔离表的短字段、数字、日期与复选框按语义居中，说明和路径保持左对齐；修复覆盖页默认文字样式与自定义样式混用造成的错位。
- 保持 0.1.18 的页签、输入框、展开控件及原有圆角，不引入整套新主题；仅加强可用按钮的描边对比，禁用态使用独立灰色。
- 处置预览移除重复的单元格内留白；禁用表格 Delete 删除记录，避免浏览时从界面移走风险项。密码与长文本窗口保持 0.1.18 原设计。
- 新增低风险与覆盖记录的实际界面回归，并继续验证原小窗口、长文本、选择、滚动与只读安全边界。

## 0.1.18 - 2026-09-05

- UI 专项修复：移除主页面嵌套的整页滚动与固定最小内容高度，压缩顶栏，扫描入口、导出和当前页操作固定可见；小窗口自动收紧间距并折叠可选详情。
- 风险、覆盖、处置结果和隔离列表使用明确最小列宽与弹性列；长标题和路径提供摘要、悬停全文及可展开详情。预览移除导致列宽二次收缩的视觉分组，保留原动作顺序、批次与关联目标。
- 处置预览固定确认和执行区，完整计划说明独立页签；密码窗口固定继续/跳过入口，三种复用范围默认可见，补充说明局部展开。
- 新增真实 WPF 布局回归与独立 `--layout-ui` 入口：先显示空表再动态填充 92 条长路径记录，验证选中/滚动/调整尺寸，以及活动状态、覆盖与结果页、隔离列表和两个弹窗。
- 本版仅调整界面呈现与测试，不改变扫描规则、处置计划、权限门禁和密码复用语义。验证范围和边界见 `docs/COVERAGE-0.1.18.md`。

## 0.1.17 - 2026-09-05

- 修正 Quick 大文件、损坏魔数归档、排除路径及 Steam UI 截断枚举的覆盖状态；多根共享展开预算，错误密码只回滚逻辑计数，实际读取与元数据尝试始终有整轮上限，目录成员同样计入限额。
- PE 识别核验 DOS 偏移与 PE 签名，正常 Office/ZIP 容器不再仅因扩展名误报；增加域名边界、UTF-16BE 和内置规则结构校验。
- Broker 通过 HKLM 64 位受保护索引绑定事件身份与清单哈希，元数据按请求者 SID 只读、载荷仅管理员/SYSTEM 可读写；一次性 PlanId 结果通道与全局副作用锁防重放和并发。旧未索引事件不自动信任，未确认成功的动作不回滚，目录回滚暂时关闭。
- 受限 Worker 只继承协议句柄；父进程持有独立工作区并清理嵌套展开内容，支持取消控制消息与超时退出。修复进度节流丢弃快速阶段切换的问题。
- 附加检查失败保留既有发现；界面异常后进入只读恢复状态；管理员等待有界且超时不强杀处置进程。报告原子导出并记录构建身份，低分辨率窗口提供滚动访问和必要的辅助功能标签。
- 统一 `VersionPrefix`、程序集/文件版本和 `BuildIdentity` 来源；报告与发布证据记录完整提交、源码树和构建 ID，避免同版本二进制无法追溯。
- 固定 .NET SDK 10.0.400 与 NuGet 锁文件，新增 Windows CI：显式运行完整 SelfTest、保存机器可读结果，并强制 `passed >= 477`、`failed = 0`、`skipped = 0` 及版本身份一致。
- 发布流程拆分为 Preview 与 Release。产物先在同一输出根的唯一暂存目录完整构建与核验，再原子移动；已有同名目录一律拒绝覆盖。源码包改由 `git archive` 从实际构建快照生成，不再复制整个工作树。
- 正式发布要求干净工作树、`HEAD` 精确位于经过验证的 `v0.1.17` 签名注解标签，并使用公开受信的代码签名证书和 HTTPS RFC 3161 时间戳；缺少任一条件都会中止。预览包在文件名和清单中明确标识 `preview` / `dirty` 与签名状态。
- 安装器最低版本与应用目标统一为 Windows 10 2004（build 19041），文档按 `docs\` 原结构安装，并清理 0.1.17 前遗留在安装根目录的已知文档副本。
- 在 Broker 尚无可验证复扫证明链时，永久删除 fail closed：任何仍含活动记录的隔离事件（包括旧事件）都拒绝删除，只清理结构、路径均通过核验且所有记录已回滚的空事件；界面 Full clean 状态不作为授权证明。

## 0.1.16 - 2026-09-05

- 核验总读取额度提高到 4 GiB，保留 256 MiB 单文件限制和执行前独立身份校验。同批重复发现复用受只读锁保护的身份，批次完成、失败或取消后释放，不跨阶段缓存。
- 全选后按文件和依赖关系准备、预览并依次执行批次，每批仍不超过 64 个动作。共享宿主、入口和文件保持同组，单组超限明确列为未处理，身份变化、失败、取消授权或结果不确定时暂停后续批次。
- 新增逐项目标对账，展示未纳入原因、实际成功、失败和待核对结果，未纳入全部文件时不会只执行域名阻断后显示成功。
- 保留原始扫描范围与设置，处置后分别进行原内容范围复查和系统/Steam 复查，不再用系统配置提示替代原目录结果。原范围复查保留安全限额，2 分钟超时或取消后可手动复扫。
- 完整记录包保存原始选择、所有批次计划与结果，以及两种复查，不含样本或密码。详见 docs/COVERAGE-0.1.16.md。

## 0.1.15 - 2026-09-05

- 修复处置后复查在后台线程创建进度回调并直接更新 WPF 控件导致的闪退，扫描与补查统一使用显式窗口 Dispatcher，结束后的迟到更新会丢弃，密集更新合并交付。
- 新增固定忙碌状态栏，生成方案、等待确认、处置验证、复查、查询及导出分别说明阶段，展示旋转图标、流动条与本阶段已用时间，不伪造完成百分比，尊重系统减少动画设置。
- 将方案构建、管理员组件等待和报告导出中的耗时工作放在后台，处置开始后阻止直接关闭窗口，只读检查可取消后关闭。
- 增加有界本地错误日志和真实 WPF 消息循环回归，涵盖旧错误重现、后台进度、动画实际推进、回调失效、复查异常及取消。详见 docs/COVERAGE-0.1.15.md。

## 0.1.14 - 2026-09-04

- 重复覆盖记录按原因与补查根目录合并，保留准确累计次数和有限示例，修复大量长路径导致报告文本达到上限的问题。
- 完整内容扫描不再使用默认整轮 8 GiB 哈希额度，已识别关联落点优先检查，仍保留内存、文件数、解压与嵌套安全限制。
- 修复关联任务 XML 被 Windows 目录过滤误跳过、关联读取预算与其他系统扫描混用的问题。
- 处置前重新核对关联目标，必要时由受限扫描组件补查实际文件，按已核实的文件身份关联启动项、进程与隔离动作，保留启发式及独立管理员校验。
- 增加只读文件占用诊断、处置后两轮定向验证与系统/Steam 复查，区分动作执行和复查状态，不再复用处置前旧报告直接重试。
- 增加“进一步检查”、按关联目标分组的方案预览和不含样本的完整处置记录包。详细范围与验收见 docs/COVERAGE-0.1.14.md。

## 0.1.13 - 2026-09-04

- 文本特征改为分块分析与跨块信号累积，保留 UTF-8、UTF-16LE、家族组合特征和脚本启发式，AMSI 避免重复复制整个文件。
- 扫描结果在外层文件完成哈希绑定后分批交回，不再等待整轮结束后序列化巨大报告，JSON 导出也改为流式脱敏。
- 释放父压缩包解码器后再扫描内层，目录文件采用小批排序，结果量和内存接近安全上限时明确停止并保留已交回结果。
- 失败、异常退出和取消保留部分内容结果、最后路径、实际内部阶段、扫描设置和组件内存诊断，不再将内部失败统一标成等待组件退出。
- 保持 Low Integrity、1 GiB Job 限制、密码复用和原有处置校验，不改变已确认规则库。详见 docs/COVERAGE-0.1.13.md。

## 0.1.12 - 2026-09-04

- 分离扫描完成、风险发现和覆盖说明，覆盖记录不计入风险数量与最高严重度。
- 快速扫描优先启动型内容，正常 MP4 改为真实格式与顶层结构检查，保留尾随载荷与伪装检测，为小型启动文件预留独立哈希预算。
- 新增未检查内容分类与“使用完整内容扫描以覆盖此项”补查入口，说明加密、权限与安全上限不会自动解决。
- 常用操作保持可见，范围与高级选项折叠展示，保留真正读取失败、取消与组件故障的诊断信息。
- 详见 docs/COVERAGE-0.1.12.md。

## 0.1.11 - 2026-09-04

- 扩展至本地全部 Steam 工坊 AppID，加入首批游戏 MOD、Steam 插件和关联落点检查。
- 根据实际文件身份关联恶意组件与启动/运行证据，保留两个工具的查杀与只读分工。
- 新增内容范围、覆盖缺口和隐私说明，沿用正常 GUI 文案、图标与签名流程。
- 详细实现、静态回归与待实机验收事项见 docs/COVERAGE-0.1.11.md。

## 0.1.10 - 2026-09-04

- 新增蓝色盾牌与修复扳手应用图标，接入程序、扫描和处置组件、窗口页头、安装器及卸载显示，提供多尺寸 ICO 和原始透明 PNG。
- 提供图标来源、生成提示词与 ICO 重建脚本，保留已验收的文案、检测与处置行为，不扩大当前扫描范围。
- 记录下一阶段全部本地 Steam 创意工坊覆盖规划，从 Wallpaper Engine 单 App ID 扩展到多库、所有 App ID，详见 `docs/ROADMAP.md`。

## 0.1.9 - 2026-09-04

- 在边界与安全页面补充开源仓库、Apache License 2.0、fenglinbei 版权和第三方声明入口，保留当前扫描与处置文案，不增加测试标语。
- 构建脚本支持显式选择代码签名证书，签署自有 EXE/DLL、安装器和卸载器，再生成组件清单及发布哈希。第三方运行时原有签名不变。
- 同时附带公开证书和签名说明，不包含私钥，不自动导入证书信任。自签名构建不等于获得公开信任或 SmartScreen 信誉。
- 保留已验收 0.1.8 的管理员 Low Worker 启动修复，本版不改变检测规则和处置安全边界。

## 0.1.8 - 2026-09-04

- 修复管理员窗口启动受限扫描组件时的 `0xC0000142`：新建 Low 令牌的默认对象权限和所有者按当前用户配置，不再继承仅管理员可写的默认对象权限。不修改调用方令牌或既有目录权限。
- 保留原生进程句柄，稳定取得快速退出进程的十六进制退出码。启动失败、握手超时、非 Low 握手、异常退出及取消均有清理路径，错误输出有界保留并持续排空。
- 内容扫描失败时保留已完成的系统与 Steam 检查和报告导出，明确标记扫描不完整，不能当作完整干净复扫。错误说明区分启动阶段，不再一律提示是组件被安全软件删除。
- 不降低 Low Integrity、单进程 Job、安装权限、Broker 计划绑定或处置门槛。规则版本保持 2026.09.04.1，应用内仅显示版本号 0.1.8。
- 本机真实管理员启动已完成 Low 握手和无害文本/ZIP 扫描。测试范围不包含恶意样本执行、安装升级或隔离恢复闭环，详情见 `docs/WORKER-STARTUP-0.1.8.md`。

## 0.1.7 - 2026-09-04

- 修复安装 ACL 将 FullControl、Modify 组合值当成写权限掩码的问题，读取和执行不再误触发门禁，真实写入、删除、修改权限和取得所有权仍会拦截。
- 检查有效 ACE，正确处理仅继承规则、通用权限和 NULL DACL，覆盖自定义用户及组的写入授权。完整性校验覆盖清单中的文件及托管运行组件，清单本身和子目录也检查权限。
- 新增“打开管理员窗口”和“重新检查”，区分安装安全状态与当前权限。扫描默认无需提权，管理员账户的处置仍可自动请求 UAC，标准账户通过新窗口重新扫描后处置。
- UAC 取消、拒绝或启动失败时保留原窗口与报告，新窗口不接受旧报告、密码或处置计划，不放宽 Broker 的 SID 与哈希绑定。
- 安装检查移至后台，较小窗口的发现列表与详情按比例分配空间，详情可滚动。应用内仅显示版本号 0.1.7。
- 本地自动回归 141 项通过，原有密码和坏包回归继续通过。修复代码在未提权令牌下通过本机既有 Program Files 安装的只读检查，真实 UAC、标准用户输入另一账户凭据及处置闭环仍待安装验收。

## 0.1.6 - 2026-09-04

- 修复已成功验证的密码因其他条目超过限制而未进入复用缓存，普通成员读完、加密内容未验证、ZIP 校验失败时仍不缓存。
- 同一次扫描沿用上次选择的密码作用域，弹窗区分首次需要密码、已保存密码失败、刚输入密码失败和重复输入，长路径详情可展开。
- 按内容 SHA-256 合并已跳过或达到输入上限的加密内容，不在不同外层包里反复询问，相同内容仍保留覆盖缺口。之后新增的成功密码仍可自动尝试。
- 新增“重试未解密内容”，只重新扫描相关外层文件，清空旧会话密码并明确新结果不代表全机复扫。
- 对已识别的 ZIP、RAR、7z 使用对应解包器，保留密码错误信息，修复 AES ZIP 错密码变成未知格式异常的问题，坏包和不支持的归档只影响当前内容，不中止其他文件。
- 新增 ZIP AES、传统 ZIP 加密、RAR、7z 的独立测试及工作进程端到端回归，共 86 项通过。真实 25 文件目录的已知威胁数和可选处置数与 0.1.5 基线逐项一致。
- 规则版本保持 2026.09.04.1，未改变隔离权限边界和资源上限，未解密的内容仍不是安全结论。

## 0.1.5 - 2026-09-04

- 按成员内容增加恶意插件、客服篡改 DLL、加密凭据载荷及已复核可疑安装包规则，不将通用依赖、音效素材和分析文档一概判为病毒。
- 增加 UTF-8/UTF-16 组合特征识别，高置信度启发式发现可手动隔离，默认不勾选。
- 密码支持当前层、当前外层文件的嵌套内容、本次扫描全部压缩包三个作用域，仅缓存已成功解密的密码，有限重试且不重复发布失败尝试的结果。
- MP4 尾随归档进入受限递归检查，未展开的 MSI/复合文档明确标记覆盖缺口。
- 命中成员路径/哈希与外层隔离目标哈希分开记录，处置计划拒绝扫描后变化的文件，多成员命中仅隔离一次外层文件。
- 修复临时扩展名引起的误报、无文件名 GZip 路径误报、安全软件处理组件后错误提示不准确的问题，临时文件不再使用可执行扩展名。
- 应用内仅显示版本号，移除发行标语和开发待办，密码窗口支持滚动及较小窗口。
- 本地静态语料回归及无害自动化回归详见测试证据，未完成 Authenticode 签名与外部安全审计，仍按群内受控发布使用。

## 0.1.4 group preview - 2026-09-04

- 保留启发式发现的手动隔离能力，已知恶意项仍默认预选，启发式项默认不选。
- 新增 Program Files 安装器。便携运行可扫描和导出报告，管理员处置仅在 ACL 与三组件哈希校验通过后开放。
- ArchiveWorker 改为 Low Integrity 受限令牌，以挂起状态创建并在加入单进程 Job Object 后恢复，增加安全握手、精简环境变量和安装器网络阻断。
- Broker 绑定请求者 SID、计划 ID 与计划 SHA-256，计划校验与读取使用同一锁定句柄，结果只以不覆盖方式写入受保护固定目录，并增加管理员窗口二次确认。
- 文件隔离改为句柄绑定的“最终路径确认—哈希—复制—副本复核—原件删除”，目录隔离增加快照与指纹复核。
- Run/RunOnce 处置绑定注册表视图与扫描时值，计划任务改为精确名称与 XML 哈希匹配。
- Steam 前端处置前提示完整退出客户端，隔离异常前端/禁更配置后给出官方组件补全步骤。
- Steam 退出门禁只匹配 `steam.exe` 与 `steamwebhelper.exe`，不再误判 SteamSentinel 自身。
- 自动回归增加到 42 项。

当前版本仍未完成 Authenticode 签名、AppContainer 最小文件授权、外部安全审计和 Windows 多版本矩阵测试，仅用于群内受控测试。
