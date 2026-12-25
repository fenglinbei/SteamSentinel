#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputDirectory = '',
    [string]$BuildDirectory = '',
    [string]$SigningThumbprint = '',
    [string]$SignToolPath = '',
    [string]$TimestampUrl = '',
    [switch]$BuildTestHost,
    [string]$SourceRoot = '',
    [string]$BuildIdentity = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$utf8NoBom = [Text.UTF8Encoding]::new($false)

if ([string]::IsNullOrWhiteSpace($SourceRoot)) {
    $SourceRoot = Split-Path -Parent $PSScriptRoot
}
$SourceRoot = (Resolve-Path -LiteralPath $SourceRoot).Path

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $SourceRoot 'artifacts\online-setup'
}
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)

$autoCreatedBuildDir = $false
if ([string]::IsNullOrWhiteSpace($BuildDirectory)) {
    $BuildDirectory = Join-Path ([IO.Path]::GetTempPath()) ('steamsentinel-onlinesetup-build-' + [Guid]::NewGuid().ToString('N'))
    $autoCreatedBuildDir = $true
}
else {
    $BuildDirectory = [IO.Path]::GetFullPath($BuildDirectory)
}

foreach ($candidate in @($SourceRoot, $OutputDirectory, $BuildDirectory)) {
    if ($candidate -match '["%!\r\n]') {
        throw "Path contains unsupported command expansion characters: $candidate"
    }
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        throw "Directory parameter must not point to an existing file: $candidate"
    }
}

$trimmedOut = $OutputDirectory.TrimEnd('\', '/')
$trimmedBuild = $BuildDirectory.TrimEnd('\', '/')
if ([string]::Equals($trimmedOut, $trimmedBuild, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'BuildDirectory and OutputDirectory must be distinct directories.'
}

function Assert-NoReparsePointChain([string]$TargetPath) {
    $current = [IO.Path]::GetFullPath($TargetPath)
    while (-not [string]::IsNullOrWhiteSpace($current)) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing to build through a reparse point: $current"
            }
        }
        $parent = Split-Path -Parent $current
        if ([string]::IsNullOrWhiteSpace($parent) -or [string]::Equals($parent, $current, [StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $current = $parent
    }
}

if (-not ('SteamSentinelOnlineSetupPeInspector' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

public static class SteamSentinelOnlineSetupPeInspector
{
    public const int MaxBinaryBytes = 1024 * 1024;

    private static readonly string[] ForbiddenImportPrefixes = new string[]
    {
        "VCRUNTIME",
        "MSVCP",
        "UCRTBASE",
        "API-MS-WIN-CRT",
        "MSVCR"
    };

    private static readonly string[] ForbiddenProductionStrings = new string[]
    {
        "--manifest-url",
        "--cert-der",
        "--selftest",
        "--dry-run",
        "--output-json",
        "--skip-authenticode",
        "--allow-http-loopback",
        "--cancel-after-ms",
        "--decline-confirm",
        "--fast-fallback-ms",
        "STEAMSENTINEL_ONLINESETUP_SELFTEST"
    };

    private static int RvaToOffsetWithBounds(byte[] data, int pe, uint rva, int minBytes, out int sectionEndOffset)
    {
        int optional = pe + 24;
        int sizeOfOptional = BitConverter.ToUInt16(data, pe + 20);
        int sectionTable = optional + sizeOfOptional;
        int sectionCount = BitConverter.ToUInt16(data, pe + 6);
        if (sectionCount <= 0 || sectionCount > 96 || sectionTable > data.Length - sectionCount * 40)
        {
            throw new InvalidDataException("PE section table exceeds file bounds.");
        }
        for (int i = 0; i < sectionCount; i++)
        {
            int s = sectionTable + i * 40;
            uint virtualAddr = BitConverter.ToUInt32(data, s + 12);
            uint rawSize = BitConverter.ToUInt32(data, s + 16);
            uint rawOffset = BitConverter.ToUInt32(data, s + 20);
            if (rva >= virtualAddr && (ulong)(rva - virtualAddr) + (ulong)minBytes <= (ulong)rawSize)
            {
                long off = (long)rawOffset + (rva - virtualAddr);
                long end = (long)rawOffset + rawSize;
                if (off < 0 || off + minBytes > data.LongLength || end > data.LongLength)
                {
                    throw new InvalidDataException("PE mapped range is out of file bounds.");
                }
                sectionEndOffset = checked((int)end);
                return checked((int)off);
            }
        }
        throw new InvalidDataException("PE RVA is not backed by section raw data: 0x" + rva.ToString("X"));
    }

    private static int RvaToOffset(byte[] data, int pe, uint rva, int minBytes)
    {
        int unused;
        return RvaToOffsetWithBounds(data, pe, rva, minBytes, out unused);
    }

    private static string ReadAsciiZBounded(byte[] data, int pe, uint rva, int maxLen)
    {
        int sectionEnd;
        int offset = RvaToOffsetWithBounds(data, pe, rva, 1, out sectionEnd);
        int limit = Math.Min(sectionEnd, offset + maxLen);
        int end = offset;
        while (end < limit && data[end] != 0)
        {
            end++;
        }
        if (end >= limit)
        {
            throw new InvalidDataException("PE imported DLL name is missing a NUL terminator within section bounds.");
        }
        if (end == offset)
        {
            throw new InvalidDataException("PE imported DLL name must not be empty.");
        }
        return Encoding.ASCII.GetString(data, offset, end - offset);
    }

    private static byte ToLowerAscii(byte b)
    {
        if (b >= (byte)'A' && b <= (byte)'Z')
        {
            return (byte)(b + 32);
        }
        return b;
    }

    private static bool ContainsAsciiIgnoreCase(byte[] haystack, string needle)
    {
        byte[] pat = Encoding.ASCII.GetBytes(needle);
        if (pat.Length == 0 || haystack.Length < pat.Length)
        {
            return false;
        }
        int limit = haystack.Length - pat.Length;
        for (int i = 0; i <= limit; i++)
        {
            bool match = true;
            for (int j = 0; j < pat.Length; j++)
            {
                if (ToLowerAscii(haystack[i + j]) != ToLowerAscii(pat[j]))
                {
                    match = false;
                    break;
                }
            }
            if (match)
            {
                return true;
            }
        }
        return false;
    }

    private static bool ContainsUtf16LeIgnoreCase(byte[] haystack, string needle)
    {
        byte[] pat = Encoding.ASCII.GetBytes(needle);
        int byteLen = pat.Length * 2;
        if (byteLen == 0 || haystack.Length < byteLen)
        {
            return false;
        }
        int limit = haystack.Length - byteLen;
        for (int i = 0; i <= limit; i++)
        {
            bool match = true;
            for (int j = 0; j < pat.Length; j++)
            {
                if (ToLowerAscii(haystack[i + j * 2]) != ToLowerAscii(pat[j]) || haystack[i + j * 2 + 1] != 0)
                {
                    match = false;
                    break;
                }
            }
            if (match)
            {
                return true;
            }
        }
        return false;
    }

    private static void CheckImportedDllName(string dll, string path)
    {
        if (string.IsNullOrEmpty(dll))
        {
            return;
        }
        for (int i = 0; i < ForbiddenImportPrefixes.Length; i++)
        {
            if (dll.IndexOf(ForbiddenImportPrefixes[i], StringComparison.OrdinalIgnoreCase) >= 0)
            {
                throw new InvalidDataException("OnlineSetup binary dynamically imports forbidden CRT module '" + dll + "': " + path);
            }
        }
    }

    public static string[] Verify(string path, ushort expectedSubsystem, bool forbidSelfTestStrings)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException("OnlineSetup binary not found.", path);
        }
        byte[] data = File.ReadAllBytes(path);
        if (data.Length <= 0 || data.Length >= MaxBinaryBytes)
        {
            throw new InvalidDataException("OnlineSetup binary size (" + data.Length + " bytes) must be > 0 and < 1048576 bytes: " + path);
        }
        if (data.Length < 64 || BitConverter.ToUInt16(data, 0) != 0x5A4D)
        {
            throw new InvalidDataException("Invalid DOS MZ header: " + path);
        }
        int pe = BitConverter.ToInt32(data, 60);
        if (pe < 64 || pe > data.Length - 264 ||
            BitConverter.ToUInt32(data, pe) != 0x00004550 ||
            BitConverter.ToUInt16(data, pe + 4) != 0x8664 ||
            BitConverter.ToUInt16(data, pe + 24) != 0x020B)
        {
            throw new InvalidDataException("Expected Windows x64 PE32+ executable: " + path);
        }

        int optional = pe + 24;
        int sizeOfOptionalHeader = BitConverter.ToUInt16(data, pe + 20);
        int sectionCount = BitConverter.ToUInt16(data, pe + 6);
        if (sizeOfOptionalHeader < 112 || optional + sizeOfOptionalHeader > data.Length ||
            sectionCount <= 0 || sectionCount > 96 ||
            optional + sizeOfOptionalHeader + sectionCount * 40 > data.Length)
        {
            throw new InvalidDataException("Invalid PE optional header or section table bounds on " + path);
        }

        ushort subsystem = BitConverter.ToUInt16(data, optional + 68);
        if (subsystem != expectedSubsystem)
        {
            throw new InvalidDataException("Unexpected PE subsystem for " + path + ": expected " + expectedSubsystem + ", observed " + subsystem);
        }

        ushort dllCharacteristics = BitConverter.ToUInt16(data, optional + 70);
        if ((dllCharacteristics & 0x0020) == 0)
        {
            throw new InvalidDataException("Missing HIGHENTROPYVA (0x0020) on " + path);
        }
        if ((dllCharacteristics & 0x0040) == 0)
        {
            throw new InvalidDataException("Missing DYNAMICBASE (0x0040) on " + path);
        }
        if ((dllCharacteristics & 0x0100) == 0)
        {
            throw new InvalidDataException("Missing NXCOMPAT (0x0100) on " + path);
        }
        if ((dllCharacteristics & 0x4000) == 0)
        {
            throw new InvalidDataException("Missing GUARD:CF (0x4000) on " + path);
        }

        uint numDataDirs = BitConverter.ToUInt32(data, optional + 108);
        if (numDataDirs < 14 || numDataDirs > 32 ||
            112 + (long)numDataDirs * 8 > sizeOfOptionalHeader)
        {
            throw new InvalidDataException("Unexpected PE data directory count (" + numDataDirs + ") on " + path);
        }

        uint importRva = BitConverter.ToUInt32(data, optional + 112 + 1 * 8);
        uint importSize = BitConverter.ToUInt32(data, optional + 112 + 1 * 8 + 4);
        if (importRva == 0 || importSize < 20 || importSize > 64 * 1024)
        {
            throw new InvalidDataException("Missing or oversized PE import directory on " + path);
        }
        int importOffset = RvaToOffset(data, pe, importRva, checked((int)importSize));
        int importEnd = importOffset + checked((int)importSize);
        bool importTerminated = false;
        List<string> imports = new List<string>();
        for (int pos = importOffset; pos + 20 <= importEnd; pos += 20)
        {
            uint ilt = BitConverter.ToUInt32(data, pos);
            uint ts = BitConverter.ToUInt32(data, pos + 4);
            uint fwd = BitConverter.ToUInt32(data, pos + 8);
            uint nameRva = BitConverter.ToUInt32(data, pos + 12);
            uint iat = BitConverter.ToUInt32(data, pos + 16);
            if (ilt == 0 && ts == 0 && fwd == 0 && nameRva == 0 && iat == 0)
            {
                importTerminated = true;
                break;
            }
            if (nameRva == 0)
            {
                throw new InvalidDataException("Malformed PE import descriptor with null nameRva on " + path);
            }
            string dll = ReadAsciiZBounded(data, pe, nameRva, 260);
            CheckImportedDllName(dll, path);
            imports.Add(dll);
        }
        if (!importTerminated || imports.Count == 0)
        {
            throw new InvalidDataException("PE import table is empty or missing null terminator within directory bounds on " + path);
        }

        uint delayRva = BitConverter.ToUInt32(data, optional + 112 + 13 * 8);
        uint delaySize = BitConverter.ToUInt32(data, optional + 112 + 13 * 8 + 4);
        if (delayRva != 0 || delaySize != 0)
        {
            if (delayRva == 0 || delaySize < 32 || delaySize > 64 * 1024)
            {
                throw new InvalidDataException("Invalid PE delay-import directory bounds on " + path);
            }
            int delayOffset = RvaToOffset(data, pe, delayRva, checked((int)delaySize));
            int delayEnd = delayOffset + checked((int)delaySize);
            bool delayTerminated = false;
            for (int pos = delayOffset; pos + 32 <= delayEnd; pos += 32)
            {
                bool allZero = true;
                for (int dw = 0; dw < 32; dw += 4)
                {
                    if (BitConverter.ToUInt32(data, pos + dw) != 0)
                    {
                        allZero = false;
                        break;
                    }
                }
                if (allZero)
                {
                    delayTerminated = true;
                    break;
                }
                uint dllNameRva = BitConverter.ToUInt32(data, pos + 4);
                if (dllNameRva == 0)
                {
                    throw new InvalidDataException("Malformed PE delay-import descriptor with null dllNameRva on " + path);
                }
                string delayDll = ReadAsciiZBounded(data, pe, dllNameRva, 260);
                CheckImportedDllName(delayDll, path);
                imports.Add(delayDll);
            }
            if (!delayTerminated)
            {
                throw new InvalidDataException("PE delay-import table is missing null terminator within directory bounds on " + path);
            }
        }

        // Load Config Directory (DataDirectory[10]): require DependentLoadFlags == 0x0800 (LOAD_LIBRARY_SEARCH_SYSTEM32)
        uint loadCfgRva = BitConverter.ToUInt32(data, optional + 112 + 10 * 8);
        uint loadCfgSize = BitConverter.ToUInt32(data, optional + 112 + 10 * 8 + 4);
        if (loadCfgRva == 0 || loadCfgSize < 80 || loadCfgSize > 4096)
        {
            throw new InvalidDataException("Missing or invalid PE Load Config directory (required for /DEPENDENTLOADFLAG:0x800) on " + path);
        }
        int loadCfgOffset = RvaToOffset(data, pe, loadCfgRva, 80);
        uint loadCfgStructSize = BitConverter.ToUInt32(data, loadCfgOffset);
        if (loadCfgStructSize < 80)
        {
            throw new InvalidDataException("PE Load Config struct size (" + loadCfgStructSize + ") is too small for DependentLoadFlags on " + path);
        }
        ushort dependentLoadFlags = BitConverter.ToUInt16(data, loadCfgOffset + 78);
        if (dependentLoadFlags != 0x0800)
        {
            throw new InvalidDataException("PE Load Config DependentLoadFlags must be 0x0800 (observed 0x" + dependentLoadFlags.ToString("X4") + ") on " + path);
        }

        uint debugRva = BitConverter.ToUInt32(data, optional + 112 + 6 * 8);
        uint debugBytes = BitConverter.ToUInt32(data, optional + 112 + 6 * 8 + 4);
        bool cetCompat = false;
        if (debugRva != 0 && debugBytes != 0)
        {
            if (debugBytes % 28 != 0 || debugBytes > 28 * 1024)
            {
                throw new InvalidDataException("Invalid PE debug directory size on " + path);
            }
            int directory = RvaToOffset(data, pe, debugRva, checked((int)debugBytes));
            for (int i = 0; i < debugBytes / 28; i++)
            {
                int entry = directory + i * 28;
                if (BitConverter.ToUInt32(data, entry + 12) != 20)
                {
                    continue;
                }
                uint size = BitConverter.ToUInt32(data, entry + 16);
                uint offset = BitConverter.ToUInt32(data, entry + 24);
                if (size < 4 || size > (uint)data.Length || (ulong)offset + 4 > (ulong)data.Length || (ulong)offset + size > (ulong)data.Length)
                {
                    throw new InvalidDataException("Invalid extended DLL characteristics debug entry on " + path);
                }
                cetCompat |= (BitConverter.ToUInt32(data, checked((int)offset)) & 1) != 0;
            }
        }
        if (!cetCompat)
        {
            throw new InvalidDataException("Missing CETCOMPAT extended DLL characteristic on " + path);
        }

        if (forbidSelfTestStrings)
        {
            for (int i = 0; i < ForbiddenProductionStrings.Length; i++)
            {
                string marker = ForbiddenProductionStrings[i];
                if (ContainsAsciiIgnoreCase(data, marker) || ContainsUtf16LeIgnoreCase(data, marker))
                {
                    throw new InvalidDataException("Production OnlineSetup binary contains forbidden self-test marker '" + marker + "': " + path);
                }
            }
        }

        return imports.ToArray();
    }
}
'@
}

try {
    Assert-NoReparsePointChain -TargetPath $SourceRoot

    $propsPath = Join-Path $SourceRoot 'Directory.Build.props'
    if (-not (Test-Path -LiteralPath $propsPath -PathType Leaf)) {
        throw "Missing Directory.Build.props: $propsPath"
    }
    [xml]$propsXml = Get-Content -LiteralPath $propsPath -Raw -Encoding UTF8
    $version = ([string]$propsXml.Project.PropertyGroup.VersionPrefix).Trim()
    if ($version -notmatch '^\d+\.\d+\.\d+$') {
        throw "Invalid VersionPrefix in Directory.Build.props: $version"
    }

    if ([string]::IsNullOrWhiteSpace($BuildIdentity)) {
        if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_SHA) -and $env:GITHUB_SHA.Trim() -match '^[0-9a-fA-F]{7,40}$') {
            $BuildIdentity = "$version+$($env:GITHUB_SHA.Trim()).ci"
        }
        else {
            $gitSha = $null
            if (Get-Command 'git' -ErrorAction SilentlyContinue) {
                $global:LASTEXITCODE = 0
                $revOut = @(& git -C $SourceRoot rev-parse HEAD 2>$null)
                if ($LASTEXITCODE -eq 0 -and $revOut.Count -gt 0 -and ([string]$revOut[0]).Trim() -match '^[0-9a-fA-F]{7,40}$') {
                    $gitSha = ([string]$revOut[0]).Trim()
                }
            }
            if (-not [string]::IsNullOrWhiteSpace($gitSha)) {
                $BuildIdentity = "$version+$gitSha.local"
            }
            else {
                $BuildIdentity = "$version+unattributed.local"
            }
        }
    }
    if ($BuildIdentity -notmatch '^[A-Za-z0-9.+_-]+$') {
        throw "Invalid BuildIdentity format: $BuildIdentity"
    }

    # 读取并严格校验内置规则签名公钥证书 SHA-1 指纹与 RulePackageManager.cs 锁定的 SigningKeyId 一致
    $ruleManagerPath = Join-Path $SourceRoot 'SteamSentinel.Core\Rules\RulePackageManager.cs'
    $pinnedCerPath = Join-Path $SourceRoot 'SteamSentinel.Core\Rules\rule-signing.cer'
    if (-not (Test-Path -LiteralPath $ruleManagerPath -PathType Leaf)) {
        throw "Missing RulePackageManager.cs: $ruleManagerPath"
    }
    if (-not (Test-Path -LiteralPath $pinnedCerPath -PathType Leaf)) {
        throw "Missing rule-signing.cer: $pinnedCerPath"
    }
    $ruleManagerText = Get-Content -LiteralPath $ruleManagerPath -Raw -Encoding UTF8
    if ($ruleManagerText -notmatch 'public\s+const\s+string\s+SigningKeyId\s*=\s*"([A-F0-9]{40})"\s*;') {
        throw 'Could not extract SigningKeyId from RulePackageManager.cs.'
    }
    $pinnedKeyId = $Matches[1]
    if ($pinnedKeyId -cne '3395882D18D66EFA1545C1FE6DD867EB004176D1') {
        throw "RulePackageManager.cs SigningKeyId ('$pinnedKeyId') drifted from expected '3395882D18D66EFA1545C1FE6DD867EB004176D1'."
    }

    $cerBytes = [IO.File]::ReadAllBytes($pinnedCerPath)
    if ($cerBytes.Length -lt 128 -or $cerBytes.Length -gt 16384) {
        throw "Unexpected rule-signing.cer byte length: $($cerBytes.Length)"
    }
    $sha1Alg = [Security.Cryptography.SHA1]::Create()
    try {
        $cerSha1Bytes = $sha1Alg.ComputeHash($cerBytes)
    }
    finally {
        $sha1Alg.Dispose()
    }
    $cerSha1Hex = [BitConverter]::ToString($cerSha1Bytes).Replace('-', '').ToUpperInvariant()
    if ($cerSha1Bytes.Length -ne 20 -or $cerSha1Hex -cne $pinnedKeyId) {
        throw "rule-signing.cer SHA-1 fingerprint ('$cerSha1Hex') does not match SigningKeyId ('$pinnedKeyId')."
    }
    $loadedCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($cerBytes)
    try {
        if ($loadedCert.Thumbprint.ToUpperInvariant() -cne $pinnedKeyId -or $loadedCert.RawData.Length -ne $cerBytes.Length) {
            throw 'rule-signing.cer must be a pure ASN.1 DER X.509 certificate matching SigningKeyId.'
        }
    }
    finally {
        $loadedCert.Dispose()
    }

    $nativeDir = Join-Path $SourceRoot 'native'
    $shadowHeaderPath = Join-Path $nativeDir 'GeneratedPinnedCert.h'
    if (Test-Path -LiteralPath $shadowHeaderPath) {
        throw "Forbidden shadowing header detected in native directory: $shadowHeaderPath"
    }
    $coreHeaderPath = Join-Path $nativeDir 'SteamSentinel.OnlineSetup.Core.h'
    $coreCppPath = Join-Path $nativeDir 'SteamSentinel.OnlineSetup.Core.cpp'
    $mainCppPath = Join-Path $nativeDir 'SteamSentinel.OnlineSetup.cpp'
    $manifestPath = Join-Path $nativeDir 'SteamSentinel.OnlineSetup.manifest'
    $iconPath = Join-Path $SourceRoot 'SteamSentinel.App\Assets\App.ico'

    foreach ($requiredFile in @($coreHeaderPath, $coreCppPath, $mainCppPath, $manifestPath, $iconPath)) {
        if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
            throw "Required OnlineSetup build input is missing: $requiredFile"
        }
        if ($requiredFile -match '["%!\r\n]') {
            throw "Input path contains unsupported command characters: $requiredFile"
        }
    }

    [xml]$onlineManifestXml = Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8
    $manifestVersion = ([string]$onlineManifestXml.assembly.assemblyIdentity.version).Trim()
    if ($manifestVersion -cne "$version.0") {
        throw "OnlineSetup manifest assemblyIdentity version ('$manifestVersion') drifted from Directory.Build.props ('$version.0')."
    }

    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        throw 'Visual Studio C++ Build Tools (vswhere.exe) are required to build SteamSentinel-OnlineSetup.exe.'
    }
    # 先等待 vswhere.exe 完整退出再筛选，避免 Select-Object -First 1 提前中止管道导致 $LASTEXITCODE = -1
    $global:LASTEXITCODE = 0
    $vsCandidates = @(& $vswhere '-latest' '-products' '*' '-requires' 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64' '-property' 'installationPath' 2>$null)
    if ($LASTEXITCODE -ne 0) {
        throw "vswhere.exe failed (exit $LASTEXITCODE)."
    }
    $visualStudio = $vsCandidates | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($visualStudio)) {
        throw 'An x64 Visual C++ toolchain (Microsoft.VisualStudio.Component.VC.Tools.x86.x64) was not found.'
    }
    $vcvars = Join-Path $visualStudio 'VC\Auxiliary\Build\vcvars64.bat'
    if (-not (Test-Path -LiteralPath $vcvars -PathType Leaf)) {
        throw "Visual C++ environment script is missing: $vcvars"
    }

    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
    New-Item -ItemType Directory -Path $BuildDirectory -Force | Out-Null
    Assert-NoReparsePointChain -TargetPath $OutputDirectory
    Assert-NoReparsePointChain -TargetPath $BuildDirectory

    $includeDir = Join-Path $BuildDirectory 'include'
    $prodBuildDir = Join-Path $BuildDirectory 'prod'
    New-Item -ItemType Directory -Path $includeDir -Force | Out-Null
    New-Item -ItemType Directory -Path $prodBuildDir -Force | Out-Null

    # 生成编译期锁定证书头文件 GeneratedPinnedCert.h（严格匹配公共契约符号名与类型）
    $sha1Literal = ($cerSha1Bytes | ForEach-Object { '0x{0:X2}' -f $_ }) -join ', '
    $derLines = [Collections.Generic.List[string]]::new()
    for ($offset = 0; $offset -lt $cerBytes.Length; $offset += 16) {
        $end = [Math]::Min($offset + 16, $cerBytes.Length)
        $chunkItems = [Collections.Generic.List[string]]::new()
        for ($idx = $offset; $idx -lt $end; $idx++) {
            $chunkItems.Add(('0x{0:X2}' -f $cerBytes[$idx]))
        }
        $suffix = if ($end -lt $cerBytes.Length) { ',' } else { '' }
        $derLines.Add('    ' + ($chunkItems -join ', ') + $suffix)
    }
    $derLiteralBlock = $derLines -join "`r`n"

    $generatedHeaderPath = Join-Path $includeDir 'GeneratedPinnedCert.h'
    $generatedHeaderText = @"
#pragma once
#include <cstddef>
#include <cstdint>

namespace SteamSentinel::OnlineSetup {
inline constexpr char kPinnedSigningKeyId[] = "$pinnedKeyId";
inline constexpr uint8_t kPinnedCertSha1[20] = { $sha1Literal };
inline constexpr uint8_t kPinnedCertDer[] = {
$derLiteralBlock
};
inline constexpr size_t kPinnedCertDerLen = sizeof(kPinnedCertDer);
inline constexpr wchar_t kDefaultManifestUrl[] = L"https://sentinel.yoxu.me/v1/updates/manifest.sjson";
inline constexpr wchar_t kFallbackReleasesUrl[] = L"https://github.com/fenglinbei/SteamSentinel/releases";
inline constexpr wchar_t kAppVersionText[] = L"$version";
inline constexpr int kAppIconResourceId = 1;
}
"@
    [IO.File]::WriteAllText($generatedHeaderPath, (($generatedHeaderText -replace '\r?\n', "`r`n") + "`r`n"), $utf8NoBom)

    # 复核刚生成的头文件中嵌入的 DER 与 rule-signing.cer 逐字节一致
    $headerReadback = [IO.File]::ReadAllText($generatedHeaderPath, [Text.Encoding]::UTF8)
    if ($headerReadback -notmatch '(?s)kPinnedCertDer\[\]\s*=\s*\{([^}]+)\}') {
        throw 'Failed to locate kPinnedCertDer array inside generated header.'
    }
    $hexMatches = [regex]::Matches($Matches[1], '0x([0-9A-Fa-f]{2})')
    if ($hexMatches.Count -ne $cerBytes.Length) {
        throw "Generated header DER byte count mismatch: $($hexMatches.Count) vs $($cerBytes.Length)."
    }
    for ($i = 0; $i -lt $cerBytes.Length; $i++) {
        $parsedByte = [Convert]::ToByte($hexMatches[$i].Groups[1].Value, 16)
        if ($parsedByte -ne $cerBytes[$i]) {
            throw "Generated header DER byte mismatch at offset $i."
        }
    }

    $versionTuple = $version.Replace('.', ',') + ',0'
    $escapedIconPath = $iconPath.Replace('\', '\\')

    function New-ResourceScriptText([string]$Description, [string]$OriginalFile) {
        return @"
#pragma code_page(65001)
#include <windows.h>
1 ICON "$escapedIconPath"
VS_VERSION_INFO VERSIONINFO
 FILEVERSION $versionTuple
 PRODUCTVERSION $versionTuple
 FILEFLAGSMASK 0x3fL
 FILEFLAGS 0x0L
 FILEOS VOS_NT_WINDOWS32
 FILETYPE VFT_APP
 FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904b0"
    BEGIN
      VALUE "CompanyName", "SteamSentinel contributors\0"
      VALUE "FileDescription", "$Description\0"
      VALUE "FileVersion", "$version.0\0"
      VALUE "InternalName", "SteamSentinel.OnlineSetup\0"
      VALUE "LegalCopyright", "Copyright 2026 fenglinbei\0"
      VALUE "OriginalFilename", "$OriginalFile\0"
      VALUE "ProductName", "SteamSentinel\0"
      VALUE "ProductVersion", "$BuildIdentity\0"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"@
    }

    $prodExeName = 'SteamSentinel-OnlineSetup.exe'
    $prodExePath = Join-Path $OutputDirectory $prodExeName
    $prodRcPath = Join-Path $prodBuildDir 'OnlineSetup.rc'
    $prodResPath = Join-Path $prodBuildDir 'OnlineSetup.res'
    $prodRcText = New-ResourceScriptText -Description 'SteamSentinel online setup bootstrapper' -OriginalFile $prodExeName
    [IO.File]::WriteAllText($prodRcPath, (($prodRcText -replace '\r?\n', "`r`n") + "`r`n"), $utf8NoBom)

    $commonClFlags = '/nologo /std:c++17 /W4 /WX /utf-8 /EHsc /MT /O2 /GS /guard:cf /DUNICODE /D_UNICODE /DWIN32_LEAN_AND_MEAN /DNOMINMAX'
    $commonLibs = 'winhttp.lib bcrypt.lib crypt32.lib wintrust.lib shell32.lib user32.lib gdi32.lib comctl32.lib advapi32.lib ole32.lib'
    $commonLinkFlags = '/DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF /CETCOMPAT /DEPENDENTLOADFLAG:0x800 /INCREMENTAL:NO /MANIFEST:EMBED'

    $testExePath = $null
    $testHostSection = ''
    if ($BuildTestHost) {
        $testBuildDir = Join-Path $BuildDirectory 'testhost'
        $testOutDir = Join-Path $OutputDirectory 'testhost'
        New-Item -ItemType Directory -Path $testBuildDir -Force | Out-Null
        New-Item -ItemType Directory -Path $testOutDir -Force | Out-Null
        Assert-NoReparsePointChain -TargetPath $testBuildDir
        Assert-NoReparsePointChain -TargetPath $testOutDir

        $testExeName = 'SteamSentinel.OnlineSetup.TestHost.exe'
        $testExePath = Join-Path $testOutDir $testExeName
        $testRcPath = Join-Path $testBuildDir 'OnlineSetup.TestHost.rc'
        $testResPath = Join-Path $testBuildDir 'OnlineSetup.TestHost.res'
        $testRcText = New-ResourceScriptText -Description 'SteamSentinel online setup self-test host' -OriginalFile $testExeName
        [IO.File]::WriteAllText($testRcPath, (($testRcText -replace '\r?\n', "`r`n") + "`r`n"), $utf8NoBom)

        $testHostSection = @"
cd /d "$testBuildDir"
if errorlevel 1 exit /b %errorlevel%
rc.exe /nologo /c65001 /fo "$testResPath" "$testRcPath"
if errorlevel 1 exit /b %errorlevel%
cl.exe $commonClFlags /DSTEAMSENTINEL_ONLINESETUP_SELFTEST /I"$includeDir" /I"$nativeDir" /Fe"$testExePath" "$coreCppPath" "$mainCppPath" "$testResPath" /link $commonLibs /SUBSYSTEM:CONSOLE $commonLinkFlags /MANIFESTINPUT:"$manifestPath"
if errorlevel 1 exit /b %errorlevel%
"@
    }

    $cmdPath = Join-Path $BuildDirectory 'compile-online-setup.cmd'
    $cmdText = @"
@echo off
chcp 65001 >nul
call "$vcvars" >nul
if errorlevel 1 exit /b %errorlevel%
cd /d "$prodBuildDir"
if errorlevel 1 exit /b %errorlevel%
rc.exe /nologo /c65001 /fo "$prodResPath" "$prodRcPath"
if errorlevel 1 exit /b %errorlevel%
cl.exe $commonClFlags /I"$includeDir" /I"$nativeDir" /Fe"$prodExePath" "$coreCppPath" "$mainCppPath" "$prodResPath" /link $commonLibs /SUBSYSTEM:WINDOWS $commonLinkFlags /MANIFESTINPUT:"$manifestPath"
if errorlevel 1 exit /b %errorlevel%
$testHostSection
exit /b 0
"@
    [IO.File]::WriteAllText($cmdPath, (($cmdText -replace '\r?\n', "`r`n") + "`r`n"), $utf8NoBom)

    $global:LASTEXITCODE = 0
    & $env:ComSpec '/d' '/c' $cmdPath | Out-Host
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $prodExePath -PathType Leaf)) {
        throw "SteamSentinel-OnlineSetup.exe compilation failed (exit $LASTEXITCODE)."
    }
    if ($BuildTestHost -and -not (Test-Path -LiteralPath $testExePath -PathType Leaf)) {
        throw 'SteamSentinel.OnlineSetup.TestHost.exe was not produced.'
    }

    $prodImports = @([SteamSentinelOnlineSetupPeInspector]::Verify($prodExePath, [uint16]2, $true))
    $testImports = @()
    if ($BuildTestHost) {
        $testImports = @([SteamSentinelOnlineSetupPeInspector]::Verify($testExePath, [uint16]3, $false))
    }

    $isSigned = $false
    if (-not [string]::IsNullOrWhiteSpace($SigningThumbprint)) {
        . (Join-Path $PSScriptRoot 'code-signing.ps1')
        $signingProfile = Get-ReleaseSigningProfile -Thumbprint $SigningThumbprint -SignToolPath $SignToolPath -TimestampUrl $TimestampUrl
        Sign-ReleaseFiles -Profile $signingProfile -Root $OutputDirectory -RelativeFiles @($prodExeName)
        # 签名嵌入后再次复核 PE 安全特征、体积上限 (< 1 MB) 与零测试字符串约束
        $prodImports = @([SteamSentinelOnlineSetupPeInspector]::Verify($prodExePath, [uint16]2, $true))
        $isSigned = $true
    }

    $prodItem = Get-Item -LiteralPath $prodExePath
    $prodSha256 = (Get-FileHash -LiteralPath $prodExePath -Algorithm SHA256).Hash.ToUpperInvariant()
    $testSha256 = if ($BuildTestHost) { (Get-FileHash -LiteralPath $testExePath -Algorithm SHA256).Hash.ToUpperInvariant() } else { $null }
    $testBytes = if ($BuildTestHost) { (Get-Item -LiteralPath $testExePath).Length } else { $null }

    Write-Host "Built and verified SteamSentinel-OnlineSetup.exe ($($prodItem.Length) bytes, SHA256=$prodSha256, Signed=$isSigned): $prodExePath"
    if ($BuildTestHost) {
        Write-Host "Built and verified SteamSentinel.OnlineSetup.TestHost.exe ($testBytes bytes, SHA256=$testSha256): $testExePath"
    }

    [pscustomobject][ordered]@{
        schema = 'SteamSentinel.OnlineSetupBuild/1'
        version = $version
        buildIdentity = $BuildIdentity
        signingKeyId = $pinnedKeyId
        outputPath = $prodExePath
        sha256 = $prodSha256
        bytes = $prodItem.Length
        imports = $prodImports
        signed = $isSigned
        testHostPath = $testExePath
        testHostSha256 = $testSha256
        testHostBytes = $testBytes
        testHostImports = $testImports
    }
}
finally {
    if ($autoCreatedBuildDir -and (Test-Path -LiteralPath $BuildDirectory)) {
        Remove-Item -LiteralPath $BuildDirectory -Recurse -Force -ErrorAction SilentlyContinue
    }
}
