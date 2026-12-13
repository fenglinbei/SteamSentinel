#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$TicketCode = '',
    [switch]$DeleteAfterFetch,
    [switch]$PulseSummary,
    [ValidateRange(1, 30)][int]$Days = 7,
    [string]$CertificateThumbprint = '',
    [string]$DiagnosticCertPath = '',
    [string]$OutputJsonPath = '',
    [string]$SshTarget = 'aliyun',
    [string]$AdminBaseUrl = 'http://127.0.0.1:19520/admin/v1',
    [string]$EnvelopePath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-LocalAdminBaseUrl {
    param([Parameter(Mandatory = $true)][string]$Url)

    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or
        $uri.Scheme -ne [Uri]::UriSchemeHttp -or
        ($uri.Host -ne '127.0.0.1' -and $uri.Host -ne 'localhost' -and $uri.Host -ne '[::1]')) {
        throw "管理员接口地址仅允许本机回环 HTTP（如 http://127.0.0.1:19520/admin/v1）：$Url"
    }
}

function Invoke-RemoteAdminCurl {
    param(
        [Parameter(Mandatory = $true)][string]$SshHost,
        [Parameter(Mandatory = $true)][string]$Method,
        [Parameter(Mandatory = $true)][string]$Url
    )

    Assert-LocalAdminBaseUrl -Url $Url
    $remoteCmd = if ($Method -eq 'GET') {
        "curl -fsS '$Url'"
    }
    elseif ($Method -eq 'DELETE') {
        "curl -fsS -X DELETE '$Url'"
    }
    else {
        throw "不支持的 HTTP 方法：$Method"
    }

    $output = & ssh $SshHost $remoteCmd
    if ($LASTEXITCODE -ne 0) {
        throw "远端管理员请求失败（exit=$LASTEXITCODE）：$Method $Url"
    }
    return ($output -join "`n")
}

function Invoke-Net10Decryptor {
    param(
        [Parameter(Mandatory = $true)][string]$EnvelopeJson,
        [Parameter(Mandatory = $true)][string]$Thumbprint
    )

    $toolDir = Join-Path $env:LOCALAPPDATA 'SteamSentinel\Tools\TicketDecryptor'
    $nugetConfigPath = Join-Path $toolDir 'nuget.config'
    $csprojPath = Join-Path $toolDir 'TicketDecryptor.csproj'
    $programPath = Join-Path $toolDir 'Program.cs'
    $dllPath = Join-Path $toolDir 'bin\Release\net10.0\TicketDecryptor.dll'

    $nugetConfigContent = @'
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
  </packageSources>
</configuration>
'@

    $csprojContent = @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <RestorePackagesWithLockFile>false</RestorePackagesWithLockFile>
  </PropertyGroup>
</Project>
'@

    $programContent = @'
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

if (args.Length < 1)
{
    Console.Error.WriteLine("Missing certificate thumbprint argument.");
    return 2;
}

string thumbprint = args[0].Trim().ToUpperInvariant();
using MemoryStream rawIn = new();
Console.OpenStandardInput().CopyTo(rawIn);
ReadOnlySpan<byte> rawBytes = rawIn.ToArray();
if (rawBytes.Length >= 3 && rawBytes[0] == 0xEF && rawBytes[1] == 0xBB && rawBytes[2] == 0xBF)
{
    rawBytes = rawBytes[3..];
}
using JsonDocument doc = JsonDocument.Parse(rawBytes.ToArray());
JsonElement root = doc.RootElement;

string magic = root.GetProperty("magic").GetString() ?? string.Empty;
string keyId = root.GetProperty("keyId").GetString() ?? string.Empty;
if (!string.Equals(magic, "SSDIAG1", StringComparison.Ordinal))
{
    Console.Error.WriteLine($"Unsupported magic: {magic}");
    return 3;
}
if (!string.Equals(keyId, thumbprint, StringComparison.OrdinalIgnoreCase))
{
    Console.Error.WriteLine($"Certificate thumbprint mismatch: envelope={keyId}, expected={thumbprint}");
    return 4;
}

byte[] wrappedKey = Convert.FromBase64String(root.GetProperty("wrappedKeyBase64").GetString() ?? string.Empty);
byte[] nonce = Convert.FromBase64String(root.GetProperty("nonceBase64").GetString() ?? string.Empty);
byte[] tag = Convert.FromBase64String(root.GetProperty("tagBase64").GetString() ?? string.Empty);
byte[] ciphertext = Convert.FromBase64String(root.GetProperty("ciphertextBase64").GetString() ?? string.Empty);

using X509Store store = new(StoreName.My, StoreLocation.CurrentUser);
store.Open(OpenFlags.ReadOnly);
X509Certificate2Collection matches = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false);
if (matches.Count == 0)
{
    Console.Error.WriteLine($"Certificate not found in Cert:\\CurrentUser\\My\\{thumbprint}");
    return 5;
}

using X509Certificate2 cert = matches[0];
using RSA? rsa = cert.GetRSAPrivateKey();
if (rsa is null)
{
    Console.Error.WriteLine("Certificate has no accessible RSA private key.");
    return 6;
}

byte[] aesKey = rsa.Decrypt(wrappedKey, RSAEncryptionPadding.OaepSHA256);
byte[] compressed = new byte[ciphertext.Length];
try
{
    using AesGcm aesGcm = new(aesKey, 16);
    aesGcm.Decrypt(nonce, ciphertext, tag, compressed);
}
finally
{
    CryptographicOperations.ZeroMemory(aesKey);
}

using MemoryStream inputStream = new(compressed);
using BrotliStream brotli = new(inputStream, CompressionMode.Decompress);
using MemoryStream outputStream = new();
brotli.CopyTo(outputStream);
Console.OutputEncoding = Encoding.UTF8;
Console.Out.Write(Encoding.UTF8.GetString(outputStream.ToArray()));
return 0;
'@

    [IO.Directory]::CreateDirectory($toolDir) | Out-Null
    $needsRebuild = (-not (Test-Path -LiteralPath $dllPath -PathType Leaf)) -or
        (-not (Test-Path -LiteralPath $nugetConfigPath -PathType Leaf)) -or
        (-not (Test-Path -LiteralPath $csprojPath -PathType Leaf)) -or
        (-not (Test-Path -LiteralPath $programPath -PathType Leaf)) -or
        ((Get-Content -LiteralPath $programPath -Raw -Encoding UTF8) -cne $programContent)

    if ($needsRebuild) {
        [IO.File]::WriteAllText($nugetConfigPath, $nugetConfigContent, [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($csprojPath, $csprojContent, [Text.UTF8Encoding]::new($false))
        [IO.File]::WriteAllText($programPath, $programContent, [Text.UTF8Encoding]::new($false))
        $buildOut = & dotnet build $csprojPath -c Release 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "构建本地 .NET 10 解密辅助工具失败：`n$($buildOut -join "`n")"
        }
    }

    $psi = [Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = 'dotnet'
    $psi.Arguments = "`"$dllPath`" $Thumbprint"
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [Text.UTF8Encoding]::new($false)
    $psi.StandardErrorEncoding = [Text.UTF8Encoding]::new($false)

    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    try {
        if (-not $proc.Start()) {
            throw '无法启动本地解密进程。'
        }
        $rawBytes = [Text.UTF8Encoding]::new($false).GetBytes($EnvelopeJson)
        $proc.StandardInput.BaseStream.Write($rawBytes, 0, $rawBytes.Length)
        $proc.StandardInput.BaseStream.Flush()
        $proc.StandardInput.Close()

        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $stdout = $proc.StandardOutput.ReadToEnd()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $proc.WaitForExit()
        if ($proc.ExitCode -ne 0) {
            throw "解密诊断信封失败（exit=$($proc.ExitCode)）：$stderr"
        }
        return $stdout
    }
    finally {
        $proc.Dispose()
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$normalizedAdminBase = $AdminBaseUrl.Trim().TrimEnd('/')
Assert-LocalAdminBaseUrl -Url $normalizedAdminBase

if ($PulseSummary) {
    $summaryRaw = Invoke-RemoteAdminCurl -SshHost $SshTarget -Method 'GET' -Url "$normalizedAdminBase/pulse/summary?days=$Days"
    $summary = $summaryRaw | ConvertFrom-Json

    if (-not [string]::IsNullOrWhiteSpace($OutputJsonPath)) {
        $resolvedOut = [IO.Path]::GetFullPath($OutputJsonPath)
        $parentOut = Split-Path -Parent $resolvedOut
        if (-not [string]::IsNullOrWhiteSpace($parentOut)) {
            [IO.Directory]::CreateDirectory($parentOut) | Out-Null
        }
        [IO.File]::WriteAllText($resolvedOut, (($summary | ConvertTo-Json -Depth 12) + "`r`n"), [Text.UTF8Encoding]::new($false))
    }

    Write-Host "=== SteamSentinel 匿名脉冲汇总（最近 $($summary.days) 天：$($summary.fromDateUtc) ~ $($summary.toDateUtc)）===" -ForegroundColor Cyan
    Write-Host "总事件数: $($summary.totalEvents) | 失败计数: $($summary.failureCount) | 创意工坊启发式: $($summary.workshopHeuristicCount)"

    $reasons = @($summary.failureReasonCounts)
    if ($reasons.Count -gt 0) {
        Write-Host "`n[Failure 枚举码分布]" -ForegroundColor Yellow
        $reasons | Format-Table reasonCode, count -AutoSize | Out-String | Write-Host
    }

    $workshop = @($summary.workshopHeuristicTop)
    if ($workshop.Count -gt 0) {
        Write-Host "[WorkshopHeuristic 频次排行]" -ForegroundColor Yellow
        $workshop | Select-Object workshopAppId, workshopItemId, fileSha256, count, @{ Name = 'ruleIds'; Expression = { ($_.ruleIds -join ',') } } | Format-Table -AutoSize | Out-String | Write-Host
    }

    return $summary
}

if ([string]::IsNullOrWhiteSpace($TicketCode) -and [string]::IsNullOrWhiteSpace($EnvelopePath)) {
    throw '请提供工单短码（如 -TicketCode SS-XXXX-XXXX），或指定 -PulseSummary。'
}

$normalizedCode = ''
if (-not [string]::IsNullOrWhiteSpace($TicketCode)) {
    $normalizedCode = $TicketCode.Trim().ToUpperInvariant()
    if ($normalizedCode -notmatch '^SS-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}$') {
        throw "工单短码格式无效（应为 SS-XXXX-XXXX）：$TicketCode"
    }
}

if ([string]::IsNullOrWhiteSpace($CertificateThumbprint)) {
    $certFile = if ([string]::IsNullOrWhiteSpace($DiagnosticCertPath)) {
        Join-Path $repoRoot 'SteamSentinel.Core\Telemetry\diagnostic-upload.cer'
    }
    else {
        $DiagnosticCertPath
    }
    if (-not (Test-Path -LiteralPath $certFile -PathType Leaf)) {
        throw "未找到诊断上传公钥证书，且未指定 -CertificateThumbprint：$certFile"
    }
    $pubCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($certFile)
    try {
        $CertificateThumbprint = $pubCert.Thumbprint
    }
    finally {
        $pubCert.Dispose()
    }
}
$CertificateThumbprint = ($CertificateThumbprint -replace '\s', '').ToUpperInvariant()
if ($CertificateThumbprint -notmatch '^[A-F0-9]{40}$') {
    throw "无效的证书指纹：$CertificateThumbprint"
}

$envelopeJson = if (-not [string]::IsNullOrWhiteSpace($EnvelopePath)) {
    Get-Content -LiteralPath $EnvelopePath -Raw -Encoding UTF8
}
else {
    Invoke-RemoteAdminCurl -SshHost $SshTarget -Method 'GET' -Url "$normalizedAdminBase/tickets/$normalizedCode"
}

$plaintextJson = Invoke-Net10Decryptor -EnvelopeJson $envelopeJson -Thumbprint $CertificateThumbprint
$decoded = $plaintextJson | ConvertFrom-Json

if (-not [string]::IsNullOrWhiteSpace($OutputJsonPath)) {
    $resolvedOut = [IO.Path]::GetFullPath($OutputJsonPath)
    $parentOut = Split-Path -Parent $resolvedOut
    if (-not [string]::IsNullOrWhiteSpace($parentOut)) {
        [IO.Directory]::CreateDirectory($parentOut) | Out-Null
    }
    [IO.File]::WriteAllText($resolvedOut, $plaintextJson, [Text.UTF8Encoding]::new($false))
}

$deleted = $false
if ($DeleteAfterFetch -and [string]::IsNullOrWhiteSpace($EnvelopePath)) {
    $delResp = Invoke-RemoteAdminCurl -SshHost $SshTarget -Method 'DELETE' -Url "$normalizedAdminBase/tickets/$normalizedCode" | ConvertFrom-Json
    $deleted = [bool]$delResp.deleted
}

Write-Host "=== 诊断工单解密成功：$normalizedCode ===" -ForegroundColor Green
$summaryFields = [ordered]@{
    ticketCode = $normalizedCode
    keyId      = $CertificateThumbprint
    deleted    = $deleted
}
foreach ($propName in @('schemaVersion', 'appVersion', 'osBuild', 'createdAtUtc', 'slimmed', 'userNote', 'notes')) {
    if ($null -ne $decoded.PSObject.Properties[$propName]) {
        $summaryFields[$propName] = $decoded.$propName
    }
}
if ($null -ne $decoded.PSObject.Properties['findings'] -and $null -ne $decoded.findings) {
    $summaryFields['findingsCount'] = @($decoded.findings).Count
}
elseif ($null -ne $decoded.PSObject.Properties['report'] -and $null -ne $decoded.report -and
        $null -ne $decoded.report.PSObject.Properties['findings']) {
    $summaryFields['findingsCount'] = @($decoded.report.findings).Count
}
$summaryFields | Format-List | Out-String | Write-Host

[pscustomobject]@{
    ticketCode = $normalizedCode
    keyId      = $CertificateThumbprint
    deleted    = $deleted
    plaintext  = $plaintextJson
    payload    = $decoded
}
