#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$SigningThumbprint = '3395882D18D66EFA1545C1FE6DD867EB004176D1',
    [string]$OutputDirectory = '',
    [string]$SourceRoot = '',
    [string]$RulesPath = '',
    [ValidateSet(1, 2)][int]$SchemaVersion = 2,
    [string]$MinimumEngineVersion = '',
    [string]$LatestAppVersion = '',
    [string]$MinimumSupportedAppVersion = '',
    [string[]]$AppDownloadUrls = @('https://github.com/fenglinbei/SteamSentinel/releases/latest'),
    [string]$AppInstallerPath = '',
    [string]$AppInstallerSha256 = '0000000000000000000000000000000000000000000000000000000000000000',
    [string]$BaseUrl = 'https://sentinel.yoxu.me',
    [string]$ReleaseNotesZh = 'SteamSentinel 基线安全规则库更新。',
    [string]$ReleaseNotesEn = 'SteamSentinel baseline security rules update.',
    [int]$ValidDays = 180,
    [string[]]$RevokedRuleIds = @(),
    [string]$FamiliesJsonPath = '',
    [string]$SshTarget = 'aliyun',
    [string]$RemoteUpdatesDir = '/var/lib/steamsentinel-cloudhub/updates',
    [switch]$OutputOnly,
    [switch]$SkipRemoteVerify
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Convert-DisplayArgumentToCamelCase {
    param([Parameter(Mandatory = $true)]$Argument)

    $result = [ordered]@{
        originalText = [string]$Argument.OriginalText
    }
    if ($null -ne $Argument.PSObject.Properties['Message'] -and $null -ne $Argument.Message) {
        $result['message'] = Convert-DisplayMessageToCamelCase -Message $Argument.Message
    }
    elseif ($null -ne $Argument.PSObject.Properties['message'] -and $null -ne $Argument.message) {
        $result['message'] = Convert-DisplayMessageToCamelCase -Message $Argument.message
    }
    return $result
}

function Convert-DisplayMessageToCamelCase {
    param([Parameter(Mandatory = $true)]$Message)

    $messageId = if ($null -ne $Message.PSObject.Properties['MessageId']) {
        [string]$Message.MessageId
    }
    else {
        [string]$Message.messageId
    }

    $rawArgs = if ($null -ne $Message.PSObject.Properties['Arguments']) {
        @($Message.Arguments)
    }
    else {
        @($Message.arguments)
    }

    $normalizedArgs = @()
    foreach ($arg in $rawArgs) {
        if ($null -ne $arg) {
            $normalizedArgs += ,(Convert-DisplayArgumentToCamelCase -Argument $arg)
        }
    }

    return [ordered]@{
        messageId = $messageId
        arguments = [object[]]$normalizedArgs
    }
}

function Convert-HashRuleForPackage {
    param([Parameter(Mandatory = $true)]$Rule)

    $obj = [ordered]@{
        id       = [string]$Rule.id
        sha256   = [string]$Rule.sha256
        label    = [string]$Rule.label
        severity = [string]$Rule.severity
        malware  = [bool]$Rule.malware
    }
    if ($null -ne $Rule.PSObject.Properties['remediable']) {
        $obj['remediable'] = [bool]$Rule.remediable
    }
    if ($null -ne $Rule.PSObject.Properties['evidence'] -and $null -ne $Rule.evidence) {
        $obj['evidence'] = [string]$Rule.evidence
    }
    if ($null -ne $Rule.PSObject.Properties['labelMessage'] -and $null -ne $Rule.labelMessage) {
        $obj['labelMessage'] = Convert-DisplayMessageToCamelCase -Message $Rule.labelMessage
    }
    if ($null -ne $Rule.PSObject.Properties['evidenceMessage'] -and $null -ne $Rule.evidenceMessage) {
        $obj['evidenceMessage'] = Convert-DisplayMessageToCamelCase -Message $Rule.evidenceMessage
    }
    return $obj
}

function Convert-StringRuleForPackage {
    param([Parameter(Mandatory = $true)]$Rule)

    $obj = [ordered]@{
        id    = [string]$Rule.id
        value = [string]$Rule.value
        score = [int]$Rule.score
        label = [string]$Rule.label
    }
    if ($null -ne $Rule.PSObject.Properties['labelMessage'] -and $null -ne $Rule.labelMessage) {
        $obj['labelMessage'] = Convert-DisplayMessageToCamelCase -Message $Rule.labelMessage
    }
    return $obj
}

function New-SignedEnvelope {
    param(
        [Parameter(Mandatory = $true)]$PayloadObject,
        [Parameter(Mandatory = $true)][int]$EnvelopeSchemaVersion,
        [Parameter(Mandatory = $true)][string]$KeyId,
        [Parameter(Mandatory = $true)][System.Security.Cryptography.RSA]$RsaKey
    )

    $payloadJson = $PayloadObject | ConvertTo-Json -Depth 16 -Compress
    $payloadBytes = [Text.Encoding]::UTF8.GetBytes($payloadJson)
    $signature = $RsaKey.SignData(
        $payloadBytes,
        [Security.Cryptography.HashAlgorithmName]::SHA256,
        [Security.Cryptography.RSASignaturePadding]::Pss)

    $envelope = [ordered]@{
        schemaVersion   = $EnvelopeSchemaVersion
        keyId           = $KeyId
        payloadBase64   = [Convert]::ToBase64String($payloadBytes)
        signatureBase64 = [Convert]::ToBase64String($signature)
    }

    return ($envelope | ConvertTo-Json -Compress) + "`n"
}

if ([string]::IsNullOrWhiteSpace($SourceRoot)) {
    $SourceRoot = Split-Path -Parent $PSScriptRoot
}
if ($ValidDays -lt 1 -or $ValidDays -gt 365) {
    throw 'ValidDays 必须介于 1 到 365 之间。'
}

$SigningThumbprint = ($SigningThumbprint -replace '\s', '').ToUpperInvariant()
$managerSource = Get-Content -LiteralPath (Join-Path $SourceRoot 'SteamSentinel.Core\Rules\RulePackageManager.cs') -Raw -Encoding UTF8
if ($managerSource -notmatch 'SigningKeyId = "([A-F0-9]{40})";') {
    throw '未能在 RulePackageManager.cs 中找到内置 SigningKeyId。'
}
$expectedThumbprint = $Matches[1]
if ($SigningThumbprint -cne $expectedThumbprint) {
    throw "签名证书指纹 '$SigningThumbprint' 与客户端锁定公钥 '$expectedThumbprint' 不一致。"
}

$propsXml = [xml](Get-Content -LiteralPath (Join-Path $SourceRoot 'Directory.Build.props') -Raw -Encoding UTF8)
$productVersion = [string]$propsXml.Project.PropertyGroup.VersionPrefix
if ([string]::IsNullOrWhiteSpace($MinimumEngineVersion)) {
    $MinimumEngineVersion = $productVersion
}
if ([string]::IsNullOrWhiteSpace($LatestAppVersion)) {
    $LatestAppVersion = $productVersion
}
if ([string]::IsNullOrWhiteSpace($MinimumSupportedAppVersion)) {
    $MinimumSupportedAppVersion = $productVersion
}

if (-not [string]::IsNullOrWhiteSpace($AppInstallerPath)) {
    $AppInstallerSha256 = (Get-FileHash -LiteralPath $AppInstallerPath -Algorithm SHA256).Hash.ToUpperInvariant()
}
else {
    $AppInstallerSha256 = $AppInstallerSha256.Trim().ToUpperInvariant()
}
if ($AppInstallerSha256 -notmatch '^[A-F0-9]{64}$') {
    throw "AppInstallerSha256 必须为 64 位十六进制 SHA-256 字符串：$AppInstallerSha256"
}

$normalizedBaseUrl = $BaseUrl.Trim().TrimEnd('/')
if ($normalizedBaseUrl -notmatch '^https://') {
    throw "BaseUrl 必须为 HTTPS 地址：$BaseUrl"
}

$normalizedAppUrls = @($AppDownloadUrls | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })
if ($normalizedAppUrls.Count -lt 1 -or $normalizedAppUrls.Count -gt 8) {
    throw 'AppDownloadUrls 数量必须介于 1 到 8 个之间。'
}
foreach ($url in $normalizedAppUrls) {
    $parsedUri = $null
    if (-not [Uri]::TryCreate($url, [UriKind]::Absolute, [ref]$parsedUri) -or
        $parsedUri.Scheme -ne [Uri]::UriSchemeHttps -or
        -not [string]::IsNullOrEmpty($parsedUri.UserInfo) -or
        -not [string]::IsNullOrEmpty($parsedUri.Fragment)) {
        throw "非法应用下载地址（仅允许无 UserInfo 与无 Fragment 的 HTTPS URL）：$url"
    }
}

$certificate = Get-Item -LiteralPath ('Cert:\CurrentUser\My\' + $SigningThumbprint) -ErrorAction Stop
if (-not $certificate.HasPrivateKey -or
    $certificate.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow -or
    $certificate.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow) {
    throw 'Cert:\CurrentUser\My 中缺少有效的规则签名私钥证书。'
}

$resolvedRulesPath = if ([string]::IsNullOrWhiteSpace($RulesPath)) {
    Join-Path $SourceRoot 'SteamSentinel.Core\Rules\default-rules.json'
}
else {
    $RulesPath
}
$defaultRules = Get-Content -LiteralPath $resolvedRulesPath -Raw -Encoding UTF8 | ConvertFrom-Json
$ruleVersion = [string]$defaultRules.version
if ($ruleVersion -notmatch '^\d+\.\d+\.\d+\.\d+$') {
    throw "规则版本号必须为四段数字格式：$ruleVersion"
}

$nowUtc = [DateTimeOffset]::UtcNow
$rulePublishedAt = [DateTimeOffset]::Parse([string]$defaultRules.publishedAtUtc).ToUniversalTime()
$ruleExpiresAt = $rulePublishedAt.AddDays($ValidDays)
if ($ruleExpiresAt -le $nowUtc) {
    $rulePublishedAt = $nowUtc
    $ruleExpiresAt = $nowUtc.AddDays($ValidDays)
}

$baseRevoked = if ($null -ne $defaultRules.PSObject.Properties['revokedRuleIds'] -and $null -ne $defaultRules.revokedRuleIds) {
    @($defaultRules.revokedRuleIds | ForEach-Object { [string]$_ })
}
else {
    @()
}
$mergedRevoked = [System.Collections.Generic.List[string]]::new()
$revokedSeen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($id in ($baseRevoked + @($RevokedRuleIds))) {
    if (-not [string]::IsNullOrWhiteSpace($id) -and $revokedSeen.Add($id)) {
        $mergedRevoked.Add($id)
    }
}

$mergedFamilies = if (-not [string]::IsNullOrWhiteSpace($FamiliesJsonPath)) {
    @((Get-Content -LiteralPath $FamiliesJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json))
}
elseif ($null -ne $defaultRules.PSObject.Properties['families'] -and $null -ne $defaultRules.families) {
    @($defaultRules.families)
}
else {
    @()
}

if ($SchemaVersion -eq 1 -and ($mergedRevoked.Count -gt 0 -or $mergedFamilies.Count -gt 0)) {
    throw 'RevokedRuleIds 与 Families 仅支持 SchemaVersion = 2。'
}

$normalizedHashes = @($defaultRules.knownHashes | ForEach-Object { Convert-HashRuleForPackage -Rule $_ })
$normalizedStrings = @($defaultRules.suspiciousStrings | ForEach-Object { Convert-StringRuleForPackage -Rule $_ })

$rulePayload = [ordered]@{
    schemaVersion        = $SchemaVersion
    product              = 'SteamSentinel'
    version              = $ruleVersion
    publishedAtUtc       = $rulePublishedAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
    expiresAtUtc         = $ruleExpiresAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
    minimumEngineVersion = $MinimumEngineVersion
    knownHashes          = [object[]]$normalizedHashes
    knownDomains         = [string[]]@($defaultRules.knownDomains | ForEach-Object { [string]$_ })
    knownProcessNames    = [string[]]@($defaultRules.knownProcessNames | ForEach-Object { [string]$_ })
    knownRunValueNames   = [string[]]@($defaultRules.knownRunValueNames | ForEach-Object { [string]$_ })
    knownTaskNames       = [string[]]@($defaultRules.knownTaskNames | ForEach-Object { [string]$_ })
    knownPathTemplates   = [string[]]@($defaultRules.knownPathTemplates | ForEach-Object { [string]$_ })
    suspiciousStrings    = [object[]]$normalizedStrings
    steamInjectionNames  = [string[]]@($defaultRules.steamInjectionNames | ForEach-Object { [string]$_ })
}
if ($SchemaVersion -eq 2) {
    $rulePayload['revokedRuleIds'] = [string[]]@($mergedRevoked.ToArray())
    $rulePayload['families'] = [object[]]@($mergedFamilies)
}

$createdTempStaging = $false
$stageRoot = if (-not [string]::IsNullOrWhiteSpace($OutputDirectory)) {
    [IO.Path]::GetFullPath($OutputDirectory)
}
elseif ($OutputOnly) {
    [IO.Path]::GetFullPath((Join-Path $SourceRoot 'artifacts\rule-publish'))
}
else {
    $createdTempStaging = $true
    Join-Path ([IO.Path]::GetTempPath()) ('steamsentinel-publish-' + [Guid]::NewGuid().ToString('N'))
}

$rulesStageDir = Join-Path $stageRoot 'rules'
[IO.Directory]::CreateDirectory($rulesStageDir) | Out-Null

$srulesFileName = "$ruleVersion.srules"
$srulesPath = Join-Path $rulesStageDir $srulesFileName
$manifestPath = Join-Path $stageRoot 'manifest.sjson'

$utf8NoBom = [Text.UTF8Encoding]::new($false)
$rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
try {
    $srulesText = New-SignedEnvelope -PayloadObject $rulePayload -EnvelopeSchemaVersion $SchemaVersion -KeyId $SigningThumbprint -RsaKey $rsa
    [IO.File]::WriteAllText($srulesPath, $srulesText, $utf8NoBom)
    $srulesSha256 = (Get-FileHash -LiteralPath $srulesPath -Algorithm SHA256).Hash.ToUpperInvariant()

    $manifestPublishedAt = [DateTimeOffset]::UtcNow
    $manifestExpiresAt = $manifestPublishedAt.AddDays($ValidDays)
    $manifestPayload = [ordered]@{
        schemaVersion              = 2
        publishedAtUtc             = $manifestPublishedAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
        expiresAtUtc               = $manifestExpiresAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
        latestRuleVersion          = $ruleVersion
        rulePackageUrl             = "$normalizedBaseUrl/v1/updates/rules/$srulesFileName"
        rulePackageSha256          = $srulesSha256
        latestAppVersion           = $LatestAppVersion
        minimumSupportedAppVersion = $MinimumSupportedAppVersion
        appDownloadUrls            = [string[]]@($normalizedAppUrls)
        appInstallerSha256         = $AppInstallerSha256
        releaseNotesZh             = $ReleaseNotesZh
        releaseNotesEn             = $ReleaseNotesEn
    }

    $manifestText = New-SignedEnvelope -PayloadObject $manifestPayload -EnvelopeSchemaVersion 2 -KeyId $SigningThumbprint -RsaKey $rsa
    [IO.File]::WriteAllText($manifestPath, $manifestText, $utf8NoBom)
    $manifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToUpperInvariant()
}
finally {
    $rsa.Dispose()
}

$remoteVerifyResult = $null
try {
    if (-not $OutputOnly) {
        $remoteToken = [Guid]::NewGuid().ToString('N')
        $remoteSrulesTmp = "$RemoteUpdatesDir/rules/.tmp-$srulesFileName.$remoteToken"
        $remoteSrulesFinal = "$RemoteUpdatesDir/rules/$srulesFileName"
        $remoteManifestTmp = "$RemoteUpdatesDir/.tmp-manifest.sjson.$remoteToken"
        $remoteManifestFinal = "$RemoteUpdatesDir/manifest.sjson"

        & ssh $SshTarget "mkdir -p '$RemoteUpdatesDir/rules'"
        if ($LASTEXITCODE -ne 0) { throw "无法初始化远端目录 $RemoteUpdatesDir" }

        & scp -q $srulesPath "${SshTarget}:$remoteSrulesTmp"
        if ($LASTEXITCODE -ne 0) { throw "上传规则包至远端失败：$remoteSrulesTmp" }

        & scp -q $manifestPath "${SshTarget}:$remoteManifestTmp"
        if ($LASTEXITCODE -ne 0) { throw "上传清单至远端失败：$remoteManifestTmp" }

        $promoteCmd = "chown steamsentinel:steamsentinel '$remoteSrulesTmp' '$remoteManifestTmp' && chmod 0644 '$remoteSrulesTmp' '$remoteManifestTmp' && mv -f '$remoteSrulesTmp' '$remoteSrulesFinal' && mv -f '$remoteManifestTmp' '$remoteManifestFinal'"
        & ssh $SshTarget $promoteCmd
        if ($LASTEXITCODE -ne 0) { throw '远端原子替换规则清单与规则包失败。' }

        if (-not $SkipRemoteVerify) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
            $health = Invoke-RestMethod -Uri "$normalizedBaseUrl/v1/health" -Method Get -TimeoutSec 15
            if ($health.status -ne 'ok' -or $health.latestRuleVersion -ne $ruleVersion) {
                throw "线上 /v1/health 校验异常：status=$($health.status), latestRuleVersion=$($health.latestRuleVersion), expected=$ruleVersion"
            }

            $verifyDir = Join-Path ([IO.Path]::GetTempPath()) ('steamsentinel-verify-' + [Guid]::NewGuid().ToString('N'))
            [IO.Directory]::CreateDirectory($verifyDir) | Out-Null
            try {
                $dlManifest = Join-Path $verifyDir 'manifest.sjson'
                $dlSrules = Join-Path $verifyDir $srulesFileName
                Invoke-WebRequest -Uri "$normalizedBaseUrl/v1/updates/manifest.sjson" -OutFile $dlManifest -UseBasicParsing -TimeoutSec 15
                Invoke-WebRequest -Uri "$normalizedBaseUrl/v1/updates/rules/$srulesFileName" -OutFile $dlSrules -UseBasicParsing -TimeoutSec 15

                $dlManifestSha = (Get-FileHash -LiteralPath $dlManifest -Algorithm SHA256).Hash.ToUpperInvariant()
                $dlSrulesSha = (Get-FileHash -LiteralPath $dlSrules -Algorithm SHA256).Hash.ToUpperInvariant()
                if ($dlManifestSha -cne $manifestSha256 -or $dlSrulesSha -cne $srulesSha256) {
                    throw "线上 HTTPS 拉取文件哈希与本地发布产物不一致（manifest=$dlManifestSha/$manifestSha256, srules=$dlSrulesSha/$srulesSha256）。"
                }

                $remoteVerifyResult = [ordered]@{
                    healthStatus       = [string]$health.status
                    latestRuleVersion  = [string]$health.latestRuleVersion
                    manifestVerified   = $true
                    rulePackageSha256  = $dlSrulesSha
                }
            }
            finally {
                Remove-Item -LiteralPath $verifyDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }

    [pscustomobject]@{
        mode               = if ($OutputOnly) { 'OutputOnly' } else { 'Published' }
        schemaVersion      = $SchemaVersion
        ruleVersion        = $ruleVersion
        srulesPath         = if ($createdTempStaging) { $remoteSrulesFinal } else { $srulesPath }
        srulesSha256       = $srulesSha256
        manifestPath       = if ($createdTempStaging) { $remoteManifestFinal } else { $manifestPath }
        manifestSha256     = $manifestSha256
        keyId              = $SigningThumbprint
        rulePackageUrl     = "$normalizedBaseUrl/v1/updates/rules/$srulesFileName"
        remoteVerification = $remoteVerifyResult
    }
}
finally {
    if ($createdTempStaging -and (Test-Path -LiteralPath $stageRoot)) {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
