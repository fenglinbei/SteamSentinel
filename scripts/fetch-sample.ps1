#requires -Version 5.1
<#
.SYNOPSIS
    通过 SSH 取回一份加密样本，或在本机验证已有的 .sssmpl 信封。
.DESCRIPTION
    需要本机 .NET 10 SDK 和 Cert:\CurrentUser\My\EE3E1622F3DF3F21BC6CF55327545276A617E0CB 私钥。
    默认仅显示经验证的脱敏清单。指定输出时只创建新文件，不覆盖已有文件。
    加密归档格式为 SSARCH1 加零字节、迭代次数（4 字节）、盐（16 字节）、
    随机数（12 字节）、密文长度（4 字节）、认证标签（16 字节）、加密 ZIP。
    整数使用大端序。PBKDF2-SHA256 使用 UTF-8 密码派生 32 字节密钥，
    AES-256-GCM 将标签之前的 44 字节作为附加认证数据。
.EXAMPLE
    .\fetch-sample.ps1 -TicketCode SS-ABCD-EFGH -OutputManifestPath .\manifest.json
.EXAMPLE
    .\fetch-sample.ps1 -EnvelopePath .\sample.sssmpl -ExportEncryptedArchivePath .\sample.ssarch -ArchivePassword (Read-Host -AsSecureString)
#>
[CmdletBinding(DefaultParameterSetName = 'Remote')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Remote', Position = 0)]
    [ValidateNotNullOrEmpty()][string]$TicketCode,
    [Parameter(Mandatory = $true, ParameterSetName = 'Offline')]
    [ValidateNotNullOrEmpty()][string]$EnvelopePath,
    [Parameter(ParameterSetName = 'Remote')][switch]$DeleteAfterFetch,
    [Parameter(ParameterSetName = 'Remote')]
    [ValidatePattern('\A[A-Za-z0-9_][A-Za-z0-9_.@-]*\z')][string]$SshTarget = 'aliyun',
    [Parameter(ParameterSetName = 'Remote')][string]$AdminBaseUrl = 'http://127.0.0.1:19520/admin/v1',
    [ValidateNotNullOrEmpty()][string]$OutputManifestPath,
    [ValidateNotNullOrEmpty()][string]$ExportEncryptedArchivePath,
    [Security.SecureString]$ArchivePassword
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Read-BoundedSampleStream {
    param([IO.Stream]$Stream, [int]$Limit)
    $buffer = [IO.MemoryStream]::new()
    $chunk = [byte[]]::new(65536)
    try {
        while (($count = $Stream.Read($chunk, 0, $chunk.Length)) -gt 0) {
            if ($buffer.Length + $count -gt $Limit) {
                throw '读取的内容超过允许的大小。'
            }
            $buffer.Write($chunk, 0, $count)
        }
        return ,$buffer.ToArray()
    }
    finally {
        $buffer.Dispose()
    }
}

function Invoke-SampleAdminRequest {
    param([ValidateSet('GET', 'DELETE')][string]$Method, [string]$Code)

    # 远端命令只拼接受限的端口、方法与规范化短码，不传递调用方的原始 URL。
    if ($AdminBaseUrl -cnotmatch '\Ahttp://127\.0\.0\.1:([0-9]{1,5})/admin/v1/?\z') {
        throw '管理员接口仅允许 http://127.0.0.1:端口/admin/v1。'
    }
    $port = ([Uri]$AdminBaseUrl).Port
    if ($port -lt 1 -or $port -gt 65535) {
        throw '管理员接口端口无效。'
    }
    $url = "http://127.0.0.1:$port/admin/v1/samples/$Code"
    $remoteCommand = "curl -q -fsS --noproxy '*' --speed-limit 1024 --speed-time 30 --max-time 300 -X $Method '$url'"
    $sshPath = (Get-Command -Name 'ssh' -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
    $proc = [Diagnostics.Process]::new()
    $proc.StartInfo.FileName = $sshPath
    $proc.StartInfo.Arguments = "-T -n -o BatchMode=yes -o ConnectTimeout=15 $SshTarget `"$remoteCommand`""
    $proc.StartInfo.UseShellExecute = $false
    $proc.StartInfo.CreateNoWindow = $true
    $proc.StartInfo.RedirectStandardOutput = $true
    $proc.StartInfo.RedirectStandardError = $true
    $started = $false
    try {
        $started = $proc.Start()
        if (-not $started) { throw '无法启动 SSH。' }
        $errorTask = $proc.StandardError.ReadToEndAsync()
        $limit = if ($Method -eq 'GET') { 16MB } else { 4096 }
        # Windows PowerShell 5.1 的原生命令管道会将二进制响应转为文本。
        $body = Read-BoundedSampleStream -Stream $proc.StandardOutput.BaseStream -Limit $limit
        $proc.WaitForExit()
        $null = $errorTask.GetAwaiter().GetResult()
        if ($proc.ExitCode -ne 0) {
            throw "远端样本请求失败（$Method，exit=$($proc.ExitCode)）。"
        }
        return ,$body
    }
    finally {
        if ($started -and -not $proc.HasExited) { $proc.Kill() }
        $proc.Dispose()
    }
}

function Invoke-Net10SampleVerifier {
    param(
        [byte[]]$Envelope,
        [string]$ExpectedCode,
        [string]$ArchivePath,
        [Security.SecureString]$Password
    )

    $project = @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <OutputType>Exe</OutputType>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <UseAppHost>false</UseAppHost>
  </PropertyGroup>
</Project>
'@
    $program = @'
using System.Buffers;
using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

internal static class SampleVerifier
{
    private const string Thumbprint = "EE3E1622F3DF3F21BC6CF55327545276A617E0CB";
    private const int MaxEnvelopeBytes = 16 * 1024 * 1024;
    private const int MaxZipBytes = 32 * 1024 * 1024;
    private const int Iterations = 600_000;

    public static int Main(string[] args)
    {
        Console.OutputEncoding = new UTF8Encoding(false);
        string stage = "读取信封";
        byte[] password = [];
        byte[] zip = new byte[MaxZipBytes];
        try
        {
            // 密码来自重定向的匿名管道，不进入命令行、环境变量或辅助器项目。
            // Windows PowerShell 5.1 在 chcp 65001 下会先向子进程 stdin 写入 UTF-8 BOM。
            using Stream input = Console.OpenStandardInput();
            using BinaryReader reader = new(input);
            byte[] prefix = new byte[4];
            input.ReadExactly(prefix);
            if (prefix is [0xEF, 0xBB, 0xBF, _])
            {
                prefix[0] = prefix[3];
                input.ReadExactly(prefix.AsSpan(1));
            }
            int passwordLength = BinaryPrimitives.ReadInt32LittleEndian(prefix);
            if (args.Length != 2 || passwordLength is < 0 or > 131072 || passwordLength % 2 != 0 ||
                (passwordLength == 0) != string.IsNullOrEmpty(args[1]))
                throw new InvalidDataException();
            password = new byte[passwordLength];
            input.ReadExactly(password);
            byte[] envelope = reader.ReadBytes(MaxEnvelopeBytes + 1);

            stage = "验证信封或访问当前用户的证书私钥";
            int zipLength = OpenEnvelope(envelope, zip);
            stage = "校验 ZIP、工单短码和样本摘要";
            string manifest = VerifyPackage(zip, zipLength, args[0]);
            if (args[1].Length > 0)
            {
                stage = "导出并回读验证加密归档";
                ExportArchive(args[1], MemoryMarshal.Cast<byte, char>(password.AsSpan()), zip.AsSpan(0, zipLength));
            }
            Console.Write(manifest);
            return 0;
        }
        catch (Exception)
        {
            // 不回显来自不可信信封的路径、条目名、JSON 字段或异常文本。
            Console.Error.WriteLine($"{stage}失败。");
            return 1;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(zip);
        }
    }

    private static int OpenEnvelope(ReadOnlySpan<byte> envelope, Span<byte> zip)
    {
        if (envelope.Length <= 64 + 128 || envelope.Length > MaxEnvelopeBytes ||
            !envelope.StartsWith("SSSMPL1\0"u8) || BinaryPrimitives.ReadUInt16BigEndian(envelope[8..]) != 1 ||
            !envelope[10..30].SequenceEqual(Convert.FromHexString(Thumbprint)))
            throw new InvalidDataException();

        int wrapped = BinaryPrimitives.ReadUInt16BigEndian(envelope[30..]);
        int header = 64 + wrapped;
        if (wrapped is < 128 or > 1024 || envelope.Length <= header ||
            BinaryPrimitives.ReadUInt32BigEndian(envelope[(60 + wrapped)..]) != envelope.Length - header)
            throw new InvalidDataException();

        using X509Store store = new(StoreName.My, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        using X509Certificate2 cert = store.Certificates.Find(X509FindType.FindByThumbprint, Thumbprint, validOnly: false)
            .OfType<X509Certificate2>().FirstOrDefault(item => item.HasPrivateKey) ?? throw new CryptographicException();
        using RSA rsa = cert.GetRSAPrivateKey() ?? throw new CryptographicException();

        // 认证数据为 [0, 44 + W) 和 [60 + W, 64 + W)，不包含认证标签。
        byte[] aad = new byte[48 + wrapped];
        envelope[..(44 + wrapped)].CopyTo(aad);
        envelope.Slice(60 + wrapped, 4).CopyTo(aad.AsSpan(44 + wrapped));
        byte[] compressed = new byte[envelope.Length - header];
        byte[] dek = rsa.Decrypt(envelope.Slice(32, wrapped), RSAEncryptionPadding.OaepSHA256);
        try
        {
            if (dek.Length != 32) throw new CryptographicException();
            using AesGcm aes = new(dek, 16);
            aes.Decrypt(envelope.Slice(32 + wrapped, 12), envelope[header..],
                envelope.Slice(44 + wrapped, 16), compressed, aad);
            using BrotliDecoder decoder = new();
            OperationStatus status = decoder.Decompress(compressed, zip, out int consumed, out int written);
            if (status != OperationStatus.Done || consumed != compressed.Length || written == 0)
                throw new InvalidDataException();
            return written;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dek);
            CryptographicOperations.ZeroMemory(compressed);
        }
    }

    private static string VerifyPackage(byte[] zip, int length, string expectedCode)
    {
        using MemoryStream input = new(zip, 0, length, writable: false);
        using ZipArchive archive = new(input, ZipArchiveMode.Read);
        if (archive.Entries.Count is < 2 or > 6) throw new InvalidDataException();

        byte[] json = ReadStoredEntry(archive, "manifest.json", 64 * 1024);
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json, new JsonDocumentOptions
            {
                MaxDepth = 8,
                AllowDuplicateProperties = false
            });
            JsonElement root = doc.RootElement;
            string ticketCode = root.GetProperty("ticketCode").GetString() ?? "";
            JsonElement samples = root.GetProperty("samples");
            if (root.GetProperty("schemaVersion").GetInt32() != 1 ||
                !Regex.IsMatch(ticketCode, @"\ASS-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}\z") ||
                (expectedCode.Length != 0 && ticketCode != expectedCode) ||
                !Version.TryParse(root.GetProperty("appVersion").GetString(), out Version? version) ||
                samples.GetArrayLength() != archive.Entries.Count - 1)
                throw new InvalidDataException();

            // 清单和所有连续编号条目均须存在。条目总数相等同时排除了额外条目和重名条目。
            List<object> verified = [];
            int remaining = 24 * 1024 * 1024;
            foreach (JsonElement sample in samples.EnumerateArray())
            {
                string entryName = $"files/{verified.Count:D2}.bin";
                int size = sample.GetProperty("sizeBytes").GetInt32();
                if (sample.GetProperty("entryName").GetString() != entryName ||
                    size <= 0 || size > MaxEnvelopeBytes || size > remaining)
                    throw new InvalidDataException();

                byte[] content = ReadStoredEntry(archive, entryName, size);
                try
                {
                    string digest = Convert.ToHexString(SHA256.HashData(content));
                    if (content.Length != size ||
                        !digest.Equals(sample.GetProperty("sha256").GetString(), StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException();

                    // 公钥可供任何人加密。即使认证通过，也不直接输出信封提供的路径、文件名或自由文本。
                    string? fingerprint = sample.GetProperty("managedCodeFingerprint").GetString();
                    if (fingerprint is not null && !Regex.IsMatch(fingerprint, @"\A[A-Fa-f0-9]{64}\z"))
                        throw new InvalidDataException();
                    string? reason = sample.GetProperty("closureErrorCode").GetString();
                    verified.Add(new
                    {
                        entryName,
                        sha256 = digest,
                        sizeBytes = size,
                        maskedPath = "[REDACTED]",
                        sanitizedFileName = "[REDACTED]",
                        closureReason = sample.GetProperty("closureReason").GetString() == "UnknownPayload"
                            ? "UnknownPayload" : "[REDACTED]",
                        closureErrorCode = reason is "closure.resident_unknown_payload" or "closure.embedded_proof_failed"
                            ? reason : "closure.other",
                        managedCodeFingerprint = fingerprint
                    });
                    remaining -= size;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(content);
                }
            }

            return JsonSerializer.Serialize(new
            {
                schemaVersion = 1,
                ticketCode,
                appVersion = version.ToString(),
                createdAtUtc = root.GetProperty("createdAtUtc").GetDateTimeOffset().ToUniversalTime(),
                samples = verified
            }, new JsonSerializerOptions { WriteIndented = true });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(json);
        }
    }

    private static byte[] ReadStoredEntry(ZipArchive archive, string name, int limit)
    {
        ZipArchiveEntry entry = archive.GetEntry(name) ?? throw new InvalidDataException();
        if (entry.Length <= 0 || entry.Length > limit || entry.CompressedLength != entry.Length)
            throw new InvalidDataException();

        byte[] bytes = new byte[(int)entry.Length];
        try
        {
            using Stream stream = entry.Open();
            stream.ReadExactly(bytes);
            if (stream.ReadByte() != -1) throw new InvalidDataException();
            return bytes;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw;
        }
    }

    private static void ExportArchive(string path, ReadOnlySpan<char> password, ReadOnlySpan<byte> zip)
    {
        // 头部 44 字节全部参与认证，口令派生参数、随机数与 ZIP 长度均不可替换。
        byte[] archive = new byte[60 + zip.Length];
        Span<byte> header = archive.AsSpan(0, 44);
        "SSARCH1\0"u8.CopyTo(header);
        BinaryPrimitives.WriteInt32BigEndian(header[8..], Iterations);
        RandomNumberGenerator.Fill(header[12..40]);
        BinaryPrimitives.WriteInt32BigEndian(header[40..], zip.Length);
        Span<byte> key = stackalloc byte[32];
        byte[] verified = new byte[zip.Length];
        string directory = Path.GetDirectoryName(path) ?? throw new InvalidDataException();
        Directory.CreateDirectory(directory);
        string temporary = Path.Combine(directory, ".tmp-" + Guid.NewGuid().ToString("N"));
        try
        {
            Rfc2898DeriveBytes.Pbkdf2(password, header[12..28], key, Iterations, HashAlgorithmName.SHA256);
            using (AesGcm aes = new(key, 16))
            {
                aes.Encrypt(header[28..40], zip, archive.AsSpan(60), archive.AsSpan(44, 16), header);
            }
            CryptographicOperations.ZeroMemory(key);
            using (FileStream output = new(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                output.Write(archive);
                output.Flush(flushToDisk: true);
            }

            // 关闭后重新从磁盘读取，按落盘的盐重新派生密钥，认证并逐字节核对 ZIP。
            Array.Clear(archive);
            using (FileStream readBack = File.OpenRead(temporary))
            {
                readBack.ReadExactly(archive);
                if (readBack.ReadByte() != -1 || !header.StartsWith("SSARCH1\0"u8) ||
                    BinaryPrimitives.ReadInt32BigEndian(header[8..]) != Iterations ||
                    BinaryPrimitives.ReadInt32BigEndian(header[40..]) != zip.Length)
                    throw new InvalidDataException();
            }
            Rfc2898DeriveBytes.Pbkdf2(password, header[12..28], key, Iterations, HashAlgorithmName.SHA256);
            using (AesGcm aes = new(key, 16))
            {
                aes.Decrypt(header[28..40], archive.AsSpan(60), archive.AsSpan(44, 16), verified, header);
            }
            if (!CryptographicOperations.FixedTimeEquals(zip, verified)) throw new CryptographicException();
            File.Move(temporary, path, overwrite: false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(verified);
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }
}
'@

    # 项目只引用本机框架，空包源避免构建辅助器时访问外部源。
    $utf8 = [Text.UTF8Encoding]::new($false)
    $toolDir = Join-Path $env:LOCALAPPDATA ("SteamSentinel\Tools\SampleVerifier-" + [Guid]::NewGuid().ToString('N'))
    $projectPath = Join-Path $toolDir 'SampleVerifier.csproj'
    $configPath = Join-Path $toolDir 'NuGet.Config'
    $dllPath = Join-Path $toolDir 'bin\Release\net10.0\SampleVerifier.dll'
    [IO.Directory]::CreateDirectory($toolDir) | Out-Null
    try {
        [IO.File]::WriteAllText($projectPath, $project, $utf8)
        [IO.File]::WriteAllText((Join-Path $toolDir 'Program.cs'), $program, $utf8)
        [IO.File]::WriteAllText($configPath, '<configuration><packageSources><clear /></packageSources></configuration>', $utf8)
        Push-Location -LiteralPath $toolDir
        try {
            $build = & dotnet build $projectPath -c Release --configfile $configPath 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "构建本机 .NET 10 样本验证工具失败。`n$($build -join "`n")"
            }
        }
        finally {
            Pop-Location
        }

        $dotnetPath = (Get-Command -Name 'dotnet' -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source
        $proc = [Diagnostics.Process]::new()
        $proc.StartInfo.FileName = $dotnetPath
        $proc.StartInfo.Arguments = "`"$dllPath`" `"$ExpectedCode`" `"$ArchivePath`""
        $proc.StartInfo.UseShellExecute = $false
        $proc.StartInfo.CreateNoWindow = $true
        $proc.StartInfo.RedirectStandardInput = $true
        $proc.StartInfo.RedirectStandardOutput = $true
        $proc.StartInfo.RedirectStandardError = $true
        $proc.StartInfo.StandardOutputEncoding = $utf8
        $proc.StartInfo.StandardErrorEncoding = $utf8
        try {
            if (-not $proc.Start()) { throw '无法启动本机样本验证工具。' }
            $errorTask = $proc.StandardError.ReadToEndAsync()
            $outputTask = $proc.StandardOutput.ReadToEndAsync()
            $pipe = $proc.StandardInput.BaseStream
            try {
                # 管道依次写入小端密码字节数、UTF-16LE 密码和原始二进制信封。
                $length = if ($null -eq $Password) { 0 } else { 2 * $Password.Length }
                $pipe.Write([BitConverter]::GetBytes([int]$length), 0, 4)
                if ($length -gt 0) {
                    $bytes = [byte[]]::new($length)
                    $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
                    try {
                        [Runtime.InteropServices.Marshal]::Copy($pointer, $bytes, 0, $length)
                        $pipe.Write($bytes, 0, $length)
                    }
                    finally {
                        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer)
                        [Array]::Clear($bytes, 0, $length)
                    }
                }
                $pipe.Write($Envelope, 0, $Envelope.Length)
            }
            finally {
                $pipe.Close()
            }
            $proc.WaitForExit()
            $errorText = $errorTask.GetAwaiter().GetResult()
            $manifest = $outputTask.GetAwaiter().GetResult()
            if ($proc.ExitCode -ne 0 -or [string]::IsNullOrWhiteSpace($manifest)) {
                throw "本机样本验证失败。$errorText"
            }
            return $manifest
        }
        finally {
            $proc.Dispose()
        }
    }
    finally {
        Remove-Item -LiteralPath $toolDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Resolve-SampleOutputPath {
    param([string]$Path)
    if ([string]::IsNullOrEmpty($Path)) { return '' }
    $fullPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    if ($fullPath.Contains('"') -or [string]::IsNullOrWhiteSpace([IO.Path]::GetFileName($fullPath)) -or
        (Test-Path -LiteralPath $fullPath)) {
        throw '输出路径必须指向尚未创建的文件。'
    }
    return $fullPath
}

$archivePath = Resolve-SampleOutputPath -Path $ExportEncryptedArchivePath
$manifestPath = Resolve-SampleOutputPath -Path $OutputManifestPath
if ($PSBoundParameters.ContainsKey('ArchivePassword') -and
    (-not $archivePath -or $null -eq $ArchivePassword -or $ArchivePassword.Length -eq 0)) {
    throw '使用 -ArchivePassword 时须指定 -ExportEncryptedArchivePath 和非空密码。'
}
if ($archivePath -and $archivePath -eq $manifestPath) {
    throw '清单与加密归档需要不同的输出路径。'
}
if ($DeleteAfterFetch -and -not $archivePath) {
    throw '使用 -DeleteAfterFetch 时必须同时指定 -ExportEncryptedArchivePath，防止删除远端唯一副本。'
}

$code = ''
if ($PSCmdlet.ParameterSetName -eq 'Remote') {
    $code = $TicketCode.Trim().ToUpperInvariant()
    if ($code -cnotmatch '\ASS-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}\z') {
        throw '工单短码格式无效。'
    }
    $envelope = Invoke-SampleAdminRequest -Method GET -Code $code
}
else {
    $inputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($EnvelopePath)
    $file = [IO.File]::OpenRead($inputPath)
    try {
        $envelope = Read-BoundedSampleStream -Stream $file -Limit 16MB
    }
    finally {
        $file.Dispose()
    }
}

$generated = $null
try {
    if ($archivePath -and $null -eq $ArchivePassword) {
        $random = [Security.Cryptography.RandomNumberGenerator]::Create()
        $entropy = [byte[]]::new(24)
        try {
            $random.GetBytes($entropy)
            $generated = [Convert]::ToBase64String($entropy)
            $ArchivePassword = ConvertTo-SecureString -String $generated -AsPlainText -Force
        }
        finally {
            [Array]::Clear($entropy, 0, $entropy.Length)
            $random.Dispose()
        }
    }

    $manifest = Invoke-Net10SampleVerifier -Envelope $envelope -ExpectedCode $code -ArchivePath $archivePath -Password $ArchivePassword
    if ($null -ne $generated) {
        Write-Host "请立即保存归档密码（仅显示一次） $generated" -ForegroundColor Yellow
    }
}
finally {
    if ($null -ne $generated) {
        $generated = $null
        $ArchivePassword.Dispose()
    }
}

if ($manifestPath) {
    [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($manifestPath)) | Out-Null
    $json = [Text.UTF8Encoding]::new($false).GetBytes($manifest)
    $outFile = [IO.File]::Open($manifestPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $outFile.Write($json, 0, $json.Length)
        $outFile.Flush($true)
    }
    finally {
        $outFile.Dispose()
    }
}
Write-Host $manifest

# 仅远端参数集允许删除。解封、逐项核验和所有显式请求的输出均已成功。
if ($DeleteAfterFetch) {
    $response = Invoke-SampleAdminRequest -Method DELETE -Code $code
    $result = [Text.Encoding]::UTF8.GetString($response) | ConvertFrom-Json
    if ($result.deleted -ne $true -or $result.ticketCode -cne $code) {
        throw '管理员接口未确认删除指定工单的样本。'
    }
    Write-Host "已删除远端样本 $code。"
}
