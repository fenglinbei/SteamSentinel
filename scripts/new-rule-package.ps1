#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$OutputPath,
    [Parameter(Mandatory = $true)][string]$SigningThumbprint,
    [string]$SourceRoot = '',
    [string]$MinimumEngineVersion = '',
    [int]$ValidDays = 180,
    [ValidateSet(1, 2, 3)][int]$SchemaVersion = 2,
    [string]$RulesPath = '',
    [string[]]$RevokedRuleIds = @(),
    [string]$FamiliesJsonPath = '',
    [string]$VerifiedSteamBinariesJsonPath = '',
    [string]$KnownLocalCaHintsJsonPath = ''
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if ([string]::IsNullOrWhiteSpace($SourceRoot)) {
    $SourceRoot = Split-Path -Parent $PSScriptRoot
}
if ($ValidDays -lt 1 -or $ValidDays -gt 365) {
    throw 'ValidDays must be between 1 and 365.'
}

$managerSource = Get-Content -LiteralPath (Join-Path $SourceRoot 'SteamSentinel.Core\Rules\RulePackageManager.cs') -Raw -Encoding UTF8
if ($managerSource -notmatch 'SigningKeyId = "([A-F0-9]{40})";') {
    throw 'Missing pinned SigningKeyId in RulePackageManager.cs'
}
$expectedThumbprint = $Matches[1]
if ($SigningThumbprint -cne $expectedThumbprint) {
    throw "Signing certificate thumbprint '$SigningThumbprint' differs from embedded key '$expectedThumbprint'."
}

$propsXml = [xml](Get-Content -LiteralPath (Join-Path $SourceRoot 'Directory.Build.props') -Raw -Encoding UTF8)
$productVersion = $propsXml.Project.PropertyGroup.VersionPrefix
if ([string]::IsNullOrWhiteSpace($MinimumEngineVersion)) {
    $MinimumEngineVersion = $productVersion
}
# Schema v3 专属字段不得写入 v1/v2 包（0.5.0 客户端使用 UnmappedMemberHandling.Disallow 严格拒收）
if ($SchemaVersion -lt 3 -and
    (-not [string]::IsNullOrWhiteSpace($VerifiedSteamBinariesJsonPath) -or -not [string]::IsNullOrWhiteSpace($KnownLocalCaHintsJsonPath))) {
    throw 'VerifiedSteamBinariesJsonPath and KnownLocalCaHintsJsonPath require -SchemaVersion 3.'
}
if ($SchemaVersion -ge 3) {
    $parsedMinimumEngine = $null
    if (-not [Version]::TryParse(([string]$MinimumEngineVersion -split '-')[0], [ref]$parsedMinimumEngine) -or
        $parsedMinimumEngine -lt [Version]'0.5.1') {
        throw "SchemaVersion 3 requires MinimumEngineVersion >= 0.5.1 (current: $MinimumEngineVersion)."
    }
}

if (Test-Path -LiteralPath $OutputPath) {
    throw "Refusing to overwrite existing rule package: $OutputPath"
}

$certificate = Get-Item -LiteralPath ('Cert:\CurrentUser\My\' + $SigningThumbprint)
if (-not $certificate.HasPrivateKey -or
    $certificate.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow -or
    $certificate.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow) {
    throw 'A valid publisher certificate with private key in Cert:\CurrentUser\My is required.'
}

$resolvedRulesPath = if ([string]::IsNullOrWhiteSpace($RulesPath)) {
    Join-Path $SourceRoot 'SteamSentinel.Core\Rules\default-rules.json'
} else {
    $RulesPath
}
$defaultRules = Get-Content -LiteralPath $resolvedRulesPath -Raw -Encoding UTF8 | ConvertFrom-Json
$publishedAt = [DateTimeOffset]::Parse($defaultRules.publishedAtUtc).ToUniversalTime()
$expiresAt = $publishedAt.AddDays($ValidDays)

# 兼容 Schema v1 输入未声明 v2 可选字段的场景
$baseRevoked = if ($null -ne $defaultRules.PSObject.Properties['revokedRuleIds'] -and $null -ne $defaultRules.revokedRuleIds) {
    @($defaultRules.revokedRuleIds | ForEach-Object { [string]$_ })
} else {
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
    $familiesRaw = Get-Content -LiteralPath $FamiliesJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json
    @($familiesRaw)
} elseif ($null -ne $defaultRules.PSObject.Properties['families'] -and $null -ne $defaultRules.families) {
    @($defaultRules.families)
} else {
    @()
}

if ($SchemaVersion -eq 1 -and ($mergedRevoked.Count -gt 0 -or $mergedFamilies.Count -gt 0)) {
    throw 'RevokedRuleIds and Families require -SchemaVersion 2.'
}

$payload = [ordered]@{
    schemaVersion = $SchemaVersion
    product = 'SteamSentinel'
    version = [string]$defaultRules.version
    publishedAtUtc = $publishedAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
    expiresAtUtc = $expiresAt.ToString('yyyy-MM-ddTHH:mm:ssZ')
    minimumEngineVersion = $MinimumEngineVersion
    knownHashes = @($defaultRules.knownHashes)
    knownDomains = @($defaultRules.knownDomains)
    knownProcessNames = @($defaultRules.knownProcessNames)
    knownRunValueNames = @($defaultRules.knownRunValueNames)
    knownTaskNames = @($defaultRules.knownTaskNames)
    knownPathTemplates = @($defaultRules.knownPathTemplates)
    suspiciousStrings = @($defaultRules.suspiciousStrings)
    steamInjectionNames = @($defaultRules.steamInjectionNames)
}
if ($SchemaVersion -ge 2) {
    $payload['revokedRuleIds'] = @($mergedRevoked.ToArray())
    $payload['families'] = @($mergedFamilies)
}
$binaryCount = 0
$caHintCount = 0
if ($SchemaVersion -ge 3) {
    $rawBinaries = if (-not [string]::IsNullOrWhiteSpace($VerifiedSteamBinariesJsonPath)) {
        @((Get-Content -LiteralPath $VerifiedSteamBinariesJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json))
    } elseif ($null -ne $defaultRules.PSObject.Properties['verifiedSteamBinaryHashes'] -and $null -ne $defaultRules.verifiedSteamBinaryHashes) {
        @($defaultRules.verifiedSteamBinaryHashes)
    } else {
        @()
    }
    $rawCaHints = if (-not [string]::IsNullOrWhiteSpace($KnownLocalCaHintsJsonPath)) {
        @((Get-Content -LiteralPath $KnownLocalCaHintsJsonPath -Raw -Encoding UTF8 | ConvertFrom-Json))
    } elseif ($null -ne $defaultRules.PSObject.Properties['knownLocalCaHints'] -and $null -ne $defaultRules.knownLocalCaHints) {
        @($defaultRules.knownLocalCaHints)
    } else {
        @()
    }
    $binaries = @($rawBinaries | Where-Object { $null -ne $_ } | ForEach-Object {
        $sha = ([string]$_.sha256).Trim().ToUpperInvariant()
        $relativePath = [string]$_.relativePath
        $leaf = ($relativePath -replace '\\', '/').Split('/')[-1]
        if ($sha -notmatch '^[A-F0-9]{64}$' -or [string]::IsNullOrWhiteSpace($relativePath) -or
            $relativePath -match '[\*\?]' -or $leaf -ieq 'steam.exe') {
            throw "Invalid verifiedSteamBinaryHashes entry: $($_.id)"
        }
        [ordered]@{ id = [string]$_.id; relativePath = $relativePath; sha256 = $sha; label = [string]$_.label }
    })
    $caHints = @($rawCaHints | Where-Object { $null -ne $_ } | ForEach-Object {
        [ordered]@{
            id = [string]$_.id
            subjectContains = [string]$_.subjectContains
            displayName = [string]$_.displayName
            category = [string]$_.category
        }
    })
    $payload['verifiedSteamBinaryHashes'] = [object[]]$binaries
    $payload['knownLocalCaHints'] = [object[]]$caHints
    $binaryCount = $binaries.Count
    $caHintCount = $caHints.Count
}
# 签名信封格式未变化，外层架构版本封顶为 2 以兼容 0.5.0 客户端的信封解析
$envelopeSchemaVersion = [Math]::Min($SchemaVersion, 2)

$payloadJson = ($payload | ConvertTo-Json -Depth 12 -Compress)
$payloadBytes = [Text.Encoding]::UTF8.GetBytes($payloadJson)
$rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
try {
    $signature = $rsa.SignData($payloadBytes, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pss)
}
finally {
    $rsa.Dispose()
}

$envelope = [ordered]@{
    schemaVersion = $envelopeSchemaVersion
    keyId = $SigningThumbprint
    payloadBase64 = [Convert]::ToBase64String($payloadBytes)
    signatureBase64 = [Convert]::ToBase64String($signature)
}

$resolvedOutput = [IO.Path]::GetFullPath($OutputPath)
$parentDir = Split-Path -Parent $resolvedOutput
if (-not [string]::IsNullOrWhiteSpace($parentDir) -and -not (Test-Path -LiteralPath $parentDir)) {
    [IO.Directory]::CreateDirectory($parentDir) | Out-Null
}
[IO.File]::WriteAllText($resolvedOutput, (($envelope | ConvertTo-Json -Compress) + "`r`n"), [Text.UTF8Encoding]::new($false))

[pscustomobject]@{
    file = [IO.Path]::GetFileName($resolvedOutput)
    schemaVersion = $SchemaVersion
    version = [string]$defaultRules.version
    hashRules = @($defaultRules.knownHashes).Count
    domains = @($defaultRules.knownDomains).Count
    revokedRules = $mergedRevoked.Count
    families = @($mergedFamilies).Count
    verifiedSteamBinaries = $binaryCount
    knownLocalCaHints = $caHintCount
    sha256 = (Get-FileHash -LiteralPath $resolvedOutput -Algorithm SHA256).Hash
    keyId = $SigningThumbprint
    expiresAtUtc = $payload.expiresAtUtc
}
