#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$Repo = 'fenglinbei/SteamSentinel',
    [string]$SshTarget = 'aliyun',
    [string]$RemoteLogGlob = '/var/log/steamsentinel/updates-stats.log*',
    [ValidateRange(0, 365)][int]$Days = 30,
    [switch]$SkipGitHub,
    [switch]$SkipDomestic,
    [string]$OutputJsonPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-ProcessUtf8 {
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [Parameter(Mandatory = $true)][string]$Arguments,
        [string]$StandardInputText = ''
    )

    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FileName
    $psi.Arguments = $Arguments
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = ($StandardInputText.Length -gt 0)
    $psi.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    $psi.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)

    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    try {
        if (-not $proc.Start()) {
            throw "无法启动进程：$FileName $Arguments"
        }
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        if ($psi.RedirectStandardInput) {
            $inputBytes = [Text.UTF8Encoding]::new($false).GetBytes($StandardInputText)
            $proc.StandardInput.BaseStream.Write($inputBytes, 0, $inputBytes.Length)
            $proc.StandardInput.BaseStream.Flush()
            $proc.StandardInput.Close()
        }
        $proc.WaitForExit()
        $stdout = $stdoutTask.Result
        $stderr = $stderrTask.Result
        if ($proc.ExitCode -ne 0) {
            throw "命令执行失败（exit=$($proc.ExitCode)）：$FileName $Arguments`n$stderr"
        }
        return $stdout
    }
    finally {
        $proc.Dispose()
    }
}

function Format-ByteSize {
    param([Parameter(Mandatory = $true)][double]$Bytes)
    if ($Bytes -ge 1073741824.0) {
        return ('{0:N2} GB' -f ($Bytes / 1073741824.0))
    }
    if ($Bytes -ge 1048576.0) {
        return ('{0:N2} MB' -f ($Bytes / 1048576.0))
    }
    if ($Bytes -ge 1024.0) {
        return ('{0:N1} KB' -f ($Bytes / 1024.0))
    }
    return ('{0:N0} B' -f $Bytes)
}

function Format-PadRight {
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter(Mandatory = $true)][int]$Width
    )
    if ($Text.Length -ge $Width) {
        return $Text
    }
    return $Text + (' ' * ($Width - $Text.Length))
}

function Format-PadLeft {
    param(
        [Parameter(Mandatory = $true)][string]$Text,
        [Parameter(Mandatory = $true)][int]$Width
    )
    if ($Text.Length -ge $Width) {
        return $Text
    }
    return (' ' * ($Width - $Text.Length)) + $Text
}

function Get-GitHubReleaseStats {
    param([Parameter(Mandatory = $true)][string]$Repository)

    if ($Repository -notmatch '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$') {
        throw "仓库名称格式无效：$Repository"
    }

    $rawJson = Invoke-ProcessUtf8 -FileName 'gh' -Arguments "api `"repos/$Repository/releases?per_page=100`" --paginate --slurp"
    $pages = $rawJson | ConvertFrom-Json

    $allReleases = [System.Collections.Generic.List[object]]::new()
    foreach ($page in @($pages)) {
        foreach ($rel in @($page)) {
            if ($null -ne $rel) {
                $allReleases.Add($rel)
            }
        }
    }

    $sortedReleases = @($allReleases | Sort-Object -Property {
        if ($null -ne $_.PSObject.Properties['published_at'] -and -not [string]::IsNullOrWhiteSpace([string]$_.published_at)) {
            [DateTimeOffset]::Parse([string]$_.published_at)
        } elseif ($null -ne $_.PSObject.Properties['created_at'] -and -not [string]::IsNullOrWhiteSpace([string]$_.created_at)) {
            [DateTimeOffset]::Parse([string]$_.created_at)
        } else {
            [DateTimeOffset]::MinValue
        }
    } -Descending)

    $rows = [System.Collections.Generic.List[object]]::new()
    [long]$totalSetup = 0
    [long]$totalPortable = 0
    [long]$totalOnlineSetup = 0
    [long]$totalAllAssets = 0

    foreach ($rel in $sortedReleases) {
        [long]$setupCount = 0
        [long]$portableCount = 0
        [long]$onlineSetupCount = 0
        [long]$otherCount = 0

        foreach ($asset in @($rel.assets)) {
            if ($null -eq $asset) { continue }
            $name = [string]$asset.name
            $cnt = [long]$asset.download_count
            if ($name -ceq 'SteamSentinel-OnlineSetup.exe') {
                $onlineSetupCount += $cnt
            } elseif ($name.EndsWith('-setup.exe', [StringComparison]::OrdinalIgnoreCase)) {
                $setupCount += $cnt
            } elseif ($name.EndsWith('-win-x64.zip', [StringComparison]::OrdinalIgnoreCase)) {
                $portableCount += $cnt
            } else {
                $otherCount += $cnt
            }
        }

        $relTotal = $setupCount + $portableCount + $onlineSetupCount
        $totalSetup += $setupCount
        $totalPortable += $portableCount
        $totalOnlineSetup += $onlineSetupCount
        $totalAllAssets += $relTotal

        $pubRaw = if ($null -ne $rel.PSObject.Properties['published_at'] -and -not [string]::IsNullOrWhiteSpace([string]$rel.published_at)) {
            [string]$rel.published_at
        } else {
            [string]$rel.created_at
        }
        $pubDate = ''
        if (-not [string]::IsNullOrWhiteSpace($pubRaw)) {
            $pubDate = [DateTimeOffset]::Parse($pubRaw).ToOffset([TimeSpan]::FromHours(8)).ToString('yyyy-MM-dd')
        }

        $rows.Add([pscustomobject][ordered]@{
            tag = [string]$rel.tag_name
            publishedDateCst = $pubDate
            prerelease = [bool]$rel.prerelease
            setupDownloads = $setupCount
            portableDownloads = $portableCount
            onlineSetupDownloads = $onlineSetupCount
            otherAssetDownloads = $otherCount
            packageTotal = $relTotal
        })
    }

    return [pscustomobject][ordered]@{
        repository = $Repository
        releaseCount = $rows.Count
        totalSetupDownloads = $totalSetup
        totalPortableDownloads = $totalPortable
        totalOnlineSetupDownloads = $totalOnlineSetup
        totalPackageDownloads = $totalAllAssets
        releases = @($rows.ToArray())
    }
}

function Get-DomesticLogStats {
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [Parameter(Mandatory = $true)][string]$LogGlob,
        [Parameter(Mandatory = $true)][int]$WindowDays
    )

    if ($TargetHost -notmatch '^[A-Za-z0-9._@-]+$') {
        throw "SSH 主机别名格式无效：$TargetHost"
    }
    if ($LogGlob -notmatch '^/[A-Za-z0-9._/*-]+$') {
        throw "远端日志路径通配符包含不安全字符：$LogGlob"
    }

    $pythonScript = @'
import datetime
import glob
import gzip
import json
import os
import sys

days = int(sys.argv[1])
log_glob = sys.argv[2]
installer_dir = '/var/lib/steamsentinel-cloudhub/installers'
fallback_min_complete = 10 * 1024 * 1024  # 10 MiB fallback when file is archived

installer_sizes = {}
if os.path.isdir(installer_dir):
    for entry in os.listdir(installer_dir):
        full = os.path.join(installer_dir, entry)
        if os.path.isfile(full):
            try:
                installer_sizes[entry] = os.path.getsize(full)
            except OSError:
                pass

now_utc = datetime.datetime.now(datetime.timezone.utc)
cutoff_utc = None
if days > 0:
    cutoff_utc = now_utc - datetime.timedelta(days=days)
cst_tz = datetime.timezone(datetime.timedelta(hours=8))

paths = sorted(glob.glob(log_glob))
def parse_ts(text):
    if not text:
        return None
    if text.endswith('Z'):
        text = text[:-1] + '+00:00'
    try:
        dt = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.astimezone(datetime.timezone.utc)

def classify_ua(ua):
    ua_str = str(ua or '')
    if ua_str.startswith('SteamSentinel-OnlineSetup/'):
        return 'OnlineSetup'
    return 'AppOTA/Other'

def ua_prefix(ua):
    ua_str = str(ua or '').strip()
    if not ua_str:
        return '(empty)'
    head = ua_str.split(' ', 1)[0]
    if len(head) > 40:
        head = head[:40]
    return head

def open_log(path):
    if path.endswith('.gz'):
        return gzip.open(path, 'rt', encoding='utf-8', errors='replace')
    return open(path, 'rt', encoding='utf-8', errors='replace')

total_lines = 0
parsed_events = 0
malformed_lines = 0
min_ts = None
max_ts = None
total_bytes_all = 0

manifest_requests = 0
manifest_200 = 0
manifest_online_setup = 0
manifest_other = 0
manifest_bytes = 0

rules_200 = 0
rules_bytes = 0

installers = {}
daily = {}
ua_counts = {}

def ensure_daily(day_key):
    if day_key not in daily:
        daily[day_key] = {
            'dateCst': day_key,
            'onlineSetupChecks': 0,
            'manifestTotal': 0,
            'installerComplete': 0,
            'bytesTotal': 0,
        }
    return daily[day_key]

for path in paths:
    if not os.path.isfile(path):
        continue
    try:
        with open_log(path) as f:
            for raw in f:
                line = raw.strip()
                if not line:
                    continue
                total_lines += 1
                try:
                    ev = json.loads(line)
                except ValueError:
                    malformed_lines += 1
                    continue
                ts = parse_ts(ev.get('ts', ''))
                if ts is None:
                    malformed_lines += 1
                    continue
                if cutoff_utc is not None and ts < cutoff_utc:
                    continue
                parsed_events += 1
                if min_ts is None or ts < min_ts:
                    min_ts = ts
                if max_ts is None or ts > max_ts:
                    max_ts = ts

                uri = str(ev.get('uri', ''))
                status = int(ev.get('status', 0) or 0)
                sent = int(ev.get('bytes', 0) or 0)
                ua = str(ev.get('ua', '') or '')
                client = classify_ua(ua)
                pref = ua_prefix(ua)
                ua_counts[pref] = ua_counts.get(pref, 0) + 1

                total_bytes_all += sent
                day_key = ts.astimezone(cst_tz).strftime('%Y-%m-%d')
                day_row = ensure_daily(day_key)
                day_row['bytesTotal'] += sent

                if uri == '/v1/updates/manifest.sjson':
                    manifest_requests += 1
                    manifest_bytes += sent
                    day_row['manifestTotal'] += 1
                    if status == 200:
                        manifest_200 += 1
                    if client == 'OnlineSetup':
                        manifest_online_setup += 1
                        day_row['onlineSetupChecks'] += 1
                    else:
                        manifest_other += 1
                elif uri.startswith('/v1/updates/rules/'):
                    rules_bytes += sent
                    if status == 200:
                        rules_200 += 1
                elif uri.startswith('/v1/updates/installers/'):
                    name = uri[len('/v1/updates/installers/'):]
                    if name not in installers:
                        installers[name] = {
                            'fileName': name,
                            'knownFileBytes': installer_sizes.get(name, 0),
                            'attempts': 0,
                            'complete': 0,
                            'completeOnlineSetup': 0,
                            'completeOther': 0,
                            'abortedOrPartial': 0,
                            'rateLimited503': 0,
                            'bytesSent': 0,
                        }
                    item = installers[name]
                    item['attempts'] += 1
                    item['bytesSent'] += sent
                    if status == 503:
                        item['rateLimited503'] += 1
                    expected = installer_sizes.get(name, 0)
                    threshold = int(expected * 0.99) if expected > 0 else fallback_min_complete
                    if status == 200 and sent >= threshold:
                        item['complete'] += 1
                        day_row['installerComplete'] += 1
                        if client == 'OnlineSetup':
                            item['completeOnlineSetup'] += 1
                        else:
                            item['completeOther'] += 1
                    elif status == 499 or (status == 200 and sent < threshold):
                        item['abortedOrPartial'] += 1
    except OSError:
        continue

installer_list = sorted(installers.values(), key=lambda x: (-x['bytesSent'], x['fileName']))
daily_list = [daily[k] for k in sorted(daily.keys(), reverse=True)]
top_ua = [{'uaPrefix': k, 'count': v} for k, v in sorted(ua_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]]

installer_complete_total = sum(x['complete'] for x in installer_list)
installer_online_setup_total = sum(x['completeOnlineSetup'] for x in installer_list)
installer_other_total = sum(x['completeOther'] for x in installer_list)
installer_bytes_total = sum(x['bytesSent'] for x in installer_list)
installer_attempts_total = sum(x['attempts'] for x in installer_list)
installer_aborted_total = sum(x['abortedOrPartial'] for x in installer_list)
installer_503_total = sum(x['rateLimited503'] for x in installer_list)

result = {
    'logFilesScanned': len(paths),
    'totalLinesRead': total_lines,
    'matchedEvents': parsed_events,
    'malformedLines': malformed_lines,
    'windowDays': days,
    'firstEventCst': min_ts.astimezone(cst_tz).strftime('%Y-%m-%d %H:%M:%S') if min_ts else '',
    'lastEventCst': max_ts.astimezone(cst_tz).strftime('%Y-%m-%d %H:%M:%S') if max_ts else '',
    'totalBytesSent': total_bytes_all,
    'manifest': {
        'requests': manifest_requests,
        'status200': manifest_200,
        'onlineSetupChecks': manifest_online_setup,
        'otherChecks': manifest_other,
        'bytesSent': manifest_bytes,
    },
    'rules': {
        'status200': rules_200,
        'bytesSent': rules_bytes,
    },
    'installers': {
        'attempts': installer_attempts_total,
        'complete': installer_complete_total,
        'completeOnlineSetup': installer_online_setup_total,
        'completeOther': installer_other_total,
        'abortedOrPartial': installer_aborted_total,
        'rateLimited503': installer_503_total,
        'bytesSent': installer_bytes_total,
        'byFile': installer_list,
    },
    'dailyTrendCst': daily_list,
    'topUserAgents': top_ua,
}
print(json.dumps(result, ensure_ascii=False))
'@

    $pythonScript = $pythonScript -replace "`r`n", "`n"
    $remoteCmd = "python3 - $WindowDays '$LogGlob'"
    $rawOut = Invoke-ProcessUtf8 -FileName 'ssh' -Arguments "-o ConnectTimeout=10 $TargetHost `"$remoteCmd`"" -StandardInputText $pythonScript
    return ($rawOut | ConvertFrom-Json)
}

if ($SkipGitHub -and $SkipDomestic) {
    throw '不能同时指定 -SkipGitHub 和 -SkipDomestic。'
}

$githubStats = $null
$domesticStats = $null

if (-not $SkipGitHub) {
    $githubStats = Get-GitHubReleaseStats -Repository $Repo
}
if (-not $SkipDomestic) {
    $domesticStats = Get-DomesticLogStats -TargetHost $SshTarget -LogGlob $RemoteLogGlob -WindowDays $Days
}

Write-Host ''
Write-Host '================ SteamSentinel 下载与回退流量统计 ================' -ForegroundColor Cyan

if ($null -ne $githubStats) {
    Write-Host ''
    Write-Host ("[1] GitHub Release 历史累计下载（{0}，共 {1} 个版本）" -f $githubStats.repository, $githubStats.releaseCount) -ForegroundColor Yellow
    $hdr = (Format-PadRight '版本 Tag' 22) + ' ' +
           (Format-PadRight '发布日期' 12) + ' ' +
           (Format-PadLeft '安装包' 8) + ' ' +
           (Format-PadLeft '便携版' 8) + ' ' +
           (Format-PadLeft '在线器' 8) + ' ' +
           (Format-PadLeft '合计' 8)
    Write-Host $hdr
    Write-Host ('-' * $hdr.Length)
    foreach ($r in @($githubStats.releases)) {
        $line = (Format-PadRight ([string]$r.tag) 22) + ' ' +
                (Format-PadRight ([string]$r.publishedDateCst) 12) + ' ' +
                (Format-PadLeft ([string]$r.setupDownloads) 8) + ' ' +
                (Format-PadLeft ([string]$r.portableDownloads) 8) + ' ' +
                (Format-PadLeft ([string]$r.onlineSetupDownloads) 8) + ' ' +
                (Format-PadLeft ([string]$r.packageTotal) 8)
        Write-Host $line
    }
    Write-Host ('-' * $hdr.Length)
    $totLine = (Format-PadRight '合计' 35) + ' ' +
               (Format-PadLeft ([string]$githubStats.totalSetupDownloads) 8) + ' ' +
               (Format-PadLeft ([string]$githubStats.totalPortableDownloads) 8) + ' ' +
               (Format-PadLeft ([string]$githubStats.totalOnlineSetupDownloads) 8) + ' ' +
               (Format-PadLeft ([string]$githubStats.totalPackageDownloads) 8)
    Write-Host $totLine -ForegroundColor Green
}

if ($null -ne $domesticStats) {
    $windowLabel = if ($Days -eq 0) { '全部留存日志' } else { "近 $Days 天" }
    Write-Host ''
    Write-Host ("[2] 国内源 sentinel.yoxu.me 零 IP 统计（{0}，扫描 {1} 个日志文件，命中 {2} 条）" -f $windowLabel, $domesticStats.logFilesScanned, $domesticStats.matchedEvents) -ForegroundColor Yellow
    if (-not [string]::IsNullOrWhiteSpace([string]$domesticStats.firstEventCst)) {
        Write-Host ("    日志时间范围（UTC+8）：{0} ~ {1}" -f $domesticStats.firstEventCst, $domesticStats.lastEventCst)
    } else {
        Write-Host '    日志时间范围：暂无命中记录（零 IP 日志刚启用或窗口内无请求）'
    }
    Write-Host ("    清单拉取：总计 {0} 次（200={1}，OnlineSetup={2}，主程序/其他={3}，流量 {4}）" -f
        $domesticStats.manifest.requests,
        $domesticStats.manifest.status200,
        $domesticStats.manifest.onlineSetupChecks,
        $domesticStats.manifest.otherChecks,
        (Format-ByteSize ([double]$domesticStats.manifest.bytesSent)))
    Write-Host ("    规则热更：200={0} 次（流量 {1}）" -f
        $domesticStats.rules.status200,
        (Format-ByteSize ([double]$domesticStats.rules.bytesSent)))
    Write-Host ("    国内安装包：发起 {0} 次，完整 {1} 次（OnlineSetup回退={2}，主程序/其他={3}），中断/部分={4}，限流503={5}，实际出网 {6}" -f
        $domesticStats.installers.attempts,
        $domesticStats.installers.complete,
        $domesticStats.installers.completeOnlineSetup,
        $domesticStats.installers.completeOther,
        $domesticStats.installers.abortedOrPartial,
        $domesticStats.installers.rateLimited503,
        (Format-ByteSize ([double]$domesticStats.installers.bytesSent)))
    Write-Host ("    国内更新总出网流量：{0}" -f (Format-ByteSize ([double]$domesticStats.totalBytesSent))) -ForegroundColor Green

    $files = @($domesticStats.installers.byFile)
    if ($files.Count -gt 0) {
        Write-Host ''
        Write-Host '    [按安装包明细]'
        $fHdr = '    ' + (Format-PadRight '文件名' 48) + ' ' +
                (Format-PadLeft '发起' 6) + ' ' +
                (Format-PadLeft '完整' 6) + ' ' +
                (Format-PadLeft '在线器' 6) + ' ' +
                (Format-PadLeft '中断' 6) + ' ' +
                (Format-PadLeft '出网流量' 12)
        Write-Host $fHdr
        Write-Host ('    ' + ('-' * ($fHdr.Length - 4)))
        foreach ($f in $files) {
            Write-Host ('    ' +
                (Format-PadRight ([string]$f.fileName) 48) + ' ' +
                (Format-PadLeft ([string]$f.attempts) 6) + ' ' +
                (Format-PadLeft ([string]$f.complete) 6) + ' ' +
                (Format-PadLeft ([string]$f.completeOnlineSetup) 6) + ' ' +
                (Format-PadLeft ([string]$f.abortedOrPartial) 6) + ' ' +
                (Format-PadLeft (Format-ByteSize ([double]$f.bytesSent)) 12))
        }
    }

    $daysList = @($domesticStats.dailyTrendCst)
    if ($daysList.Count -gt 0) {
        Write-Host ''
        Write-Host '    [每日趋势（UTC+8，最近 14 天）]'
        $dHdr = '    ' + (Format-PadRight '日期' 12) + ' ' +
                (Format-PadLeft '在线器检查' 10) + ' ' +
                (Format-PadLeft '清单总次' 10) + ' ' +
                (Format-PadLeft '国内完整包' 10) + ' ' +
                (Format-PadLeft '国内出网流量' 12)
        Write-Host $dHdr
        Write-Host ('    ' + ('-' * ($dHdr.Length - 4)))
        foreach ($d in @($daysList | Select-Object -First 14)) {
            Write-Host ('    ' +
                (Format-PadRight ([string]$d.dateCst) 12) + ' ' +
                (Format-PadLeft ([string]$d.onlineSetupChecks) 10) + ' ' +
                (Format-PadLeft ([string]$d.manifestTotal) 10) + ' ' +
                (Format-PadLeft ([string]$d.installerComplete) 10) + ' ' +
                (Format-PadLeft (Format-ByteSize ([double]$d.bytesTotal)) 12))
        }
    }
}

Write-Host ''
Write-Host '[3] 合并总览' -ForegroundColor Yellow
if ($null -ne $githubStats -and $null -ne $domesticStats) {
    $ghSetup = [long]$githubStats.totalSetupDownloads
    $cnComplete = [long]$domesticStats.installers.complete
    $approxTotal = $ghSetup + $cnComplete
    $cnRatio = if ($approxTotal -gt 0) { '{0:P1}' -f ([double]$cnComplete / [double]$approxTotal) } else { 'N/A' }
    Write-Host ("    GitHub 安装包（*-setup.exe）累计：{0}" -f $ghSetup)
    Write-Host ("    GitHub 在线引导安装器累计：{0}" -f $githubStats.totalOnlineSetupDownloads)
    Write-Host ("    国内源完整安装包下载（窗口内）：{0}" -f $cnComplete)
    Write-Host ("    近似总安装器下载次数：{0}（国内占比 {1}）" -f $approxTotal, $cnRatio) -ForegroundColor Green
    Write-Host ("    国内更新与回退总出网流量（窗口内）：{0}" -f (Format-ByteSize ([double]$domesticStats.totalBytesSent))) -ForegroundColor Green
} elseif ($null -ne $githubStats) {
    Write-Host ("    GitHub 全部主包累计下载：{0}（安装包={1}，便携版={2}，在线引导器={3}）" -f
        $githubStats.totalPackageDownloads,
        $githubStats.totalSetupDownloads,
        $githubStats.totalPortableDownloads,
        $githubStats.totalOnlineSetupDownloads) -ForegroundColor Green
} elseif ($null -ne $domesticStats) {
    Write-Host ("    国内源完整安装包下载（窗口内）：{0}，总出网流量：{1}" -f
        $domesticStats.installers.complete,
        (Format-ByteSize ([double]$domesticStats.totalBytesSent))) -ForegroundColor Green
}
Write-Host '    说明：GitHub 为全历史累计；国内日志自零 IP 日志启用日起算且不记录任何 IP；低速熔断切源时同一安装可能同时计入 GitHub 与国内各 1 次。'
Write-Host '==================================================================' -ForegroundColor Cyan

if (-not [string]::IsNullOrWhiteSpace($OutputJsonPath)) {
    $fullOut = [IO.Path]::GetFullPath($OutputJsonPath)
    $parentOut = Split-Path -Parent $fullOut
    if (-not [string]::IsNullOrWhiteSpace($parentOut)) {
        New-Item -ItemType Directory -Path $parentOut -Force | Out-Null
    }
    $combined = [ordered]@{
        schema = 'SteamSentinel.DownloadStats/1'
        generatedAtUtc = [DateTimeOffset]::UtcNow.ToString('o')
        windowDays = $Days
        github = $githubStats
        domestic = $domesticStats
    }
    [IO.File]::WriteAllText($fullOut, ($combined | ConvertTo-Json -Depth 10), [Text.UTF8Encoding]::new($false))
    Write-Host "已导出 JSON：$fullOut"
}
