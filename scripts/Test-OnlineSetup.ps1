#requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ResultsPath,
    [switch]$KeepFixtures
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$utf8NoBom = [Text.UTF8Encoding]::new($false)

$repoRoot = (Resolve-Path -LiteralPath (Split-Path -Parent $PSScriptRoot)).Path
$ResultsPath = [IO.Path]::GetFullPath($ResultsPath)
$resultsDir = Split-Path -Parent $ResultsPath
if (-not [string]::IsNullOrWhiteSpace($resultsDir)) {
    New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
}

# 预热程序集以确保 Windows PowerShell 5.1 与 PowerShell 7 的 Add-Type 均可直接绑定网络与加密类型
$null = [System.Net.HttpListener]
$null = [System.Net.Sockets.TcpListener]
$null = [System.Security.Cryptography.RSACng]
$null = [System.Security.Cryptography.X509Certificates.CertificateRequest]

if (-not ('SteamSentinelOnlineSetupLoopbackServer' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;

public sealed class SteamSentinelOnlineSetupRoute
{
    public int StatusCode;
    public string ContentType;
    public byte[] Body;
    public string RedirectLocation;
    public long OverrideContentLength;
    public int TruncateAfterBytes;
    public int HeaderDelayMs;
    public int BodyChunkDelayMs;
    public int DrizzleIntervalMs;
    public int HitCount;
    public int FirstChunkSentCount;
    public int FullBodySentCount;
}

public sealed class SteamSentinelOnlineSetupLoopbackServer : IDisposable
{
    private readonly object _sync = new object();
    private readonly Dictionary<string, SteamSentinelOnlineSetupRoute> _routes =
        new Dictionary<string, SteamSentinelOnlineSetupRoute>(StringComparer.Ordinal);
    private HttpListener _httpListener;
    private TcpListener _tcpListener;
    private Thread _acceptThread;
    private volatile bool _stopped;

    public int Port { get; private set; }
    public string BaseUrl { get; private set; }
    public string Mode { get; private set; }

    public SteamSentinelOnlineSetupLoopbackServer()
    {
        StartServer();
    }

    private static int ReserveFreeLoopbackPort()
    {
        TcpListener probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        try
        {
            return ((IPEndPoint)probe.LocalEndpoint).Port;
        }
        finally
        {
            probe.Stop();
        }
    }

    private void StartServer()
    {
        bool fallbackToTcp = false;
        if (HttpListener.IsSupported)
        {
            for (int attempt = 0; attempt < 10; attempt++)
            {
                int candidatePort = ReserveFreeLoopbackPort();
                HttpListener candidate = new HttpListener();
                try
                {
                    candidate.Prefixes.Add("http://127.0.0.1:" + candidatePort + "/");
                    candidate.Start();
                    _httpListener = candidate;
                    Port = candidatePort;
                    BaseUrl = "http://127.0.0.1:" + candidatePort;
                    Mode = "HttpListener";
                    _acceptThread = new Thread(HttpListenerAcceptLoop);
                    _acceptThread.IsBackground = true;
                    _acceptThread.Name = "SteamSentinelOnlineSetupHttpListener";
                    _acceptThread.Start();
                    return;
                }
                catch (HttpListenerException ex)
                {
                    try { candidate.Close(); } catch { }
                    if (ex.ErrorCode == 5)
                    {
                        fallbackToTcp = true;
                        break;
                    }
                }
                catch
                {
                    try { candidate.Close(); } catch { }
                }
            }
        }
        else
        {
            fallbackToTcp = true;
        }

        if (!fallbackToTcp && _httpListener == null)
        {
            fallbackToTcp = true;
        }

        _tcpListener = new TcpListener(IPAddress.Loopback, 0);
        _tcpListener.Start();
        Port = ((IPEndPoint)_tcpListener.LocalEndpoint).Port;
        BaseUrl = "http://127.0.0.1:" + Port;
        Mode = "TcpListenerFallback";
        _acceptThread = new Thread(TcpListenerAcceptLoop);
        _acceptThread.IsBackground = true;
        _acceptThread.Name = "SteamSentinelOnlineSetupTcpListener";
        _acceptThread.Start();
    }

    public void RegisterRoute(
        string path,
        int statusCode,
        string contentType,
        byte[] body,
        string redirectLocation,
        long overrideContentLength,
        int truncateAfterBytes)
    {
        RegisterRoute(path, statusCode, contentType, body, redirectLocation, overrideContentLength, truncateAfterBytes, 0, 0);
    }

    public void RegisterRoute(
        string path,
        int statusCode,
        string contentType,
        byte[] body,
        string redirectLocation,
        long overrideContentLength,
        int truncateAfterBytes,
        int headerDelayMs,
        int bodyChunkDelayMs)
    {
        RegisterRoute(path, statusCode, contentType, body, redirectLocation, overrideContentLength, truncateAfterBytes, headerDelayMs, bodyChunkDelayMs, 0);
    }

    public void RegisterRoute(
        string path,
        int statusCode,
        string contentType,
        byte[] body,
        string redirectLocation,
        long overrideContentLength,
        int truncateAfterBytes,
        int headerDelayMs,
        int bodyChunkDelayMs,
        int drizzleIntervalMs)
    {
        if (string.IsNullOrEmpty(path) || path[0] != '/')
        {
            throw new ArgumentException("Route path must start with '/'.", "path");
        }
        SteamSentinelOnlineSetupRoute route = new SteamSentinelOnlineSetupRoute();
        route.StatusCode = statusCode;
        route.ContentType = contentType;
        route.Body = body ?? new byte[0];
        route.RedirectLocation = redirectLocation;
        route.OverrideContentLength = overrideContentLength;
        route.TruncateAfterBytes = truncateAfterBytes;
        route.HeaderDelayMs = headerDelayMs;
        route.BodyChunkDelayMs = bodyChunkDelayMs;
        route.DrizzleIntervalMs = drizzleIntervalMs;
        route.HitCount = 0;
        route.FirstChunkSentCount = 0;
        route.FullBodySentCount = 0;
        lock (_sync)
        {
            _routes[path] = route;
        }
    }

    public int GetHitCount(string path)
    {
        lock (_sync)
        {
            SteamSentinelOnlineSetupRoute route;
            if (_routes.TryGetValue(path, out route))
            {
                return Interlocked.CompareExchange(ref route.HitCount, 0, 0);
            }
            return 0;
        }
    }

    public int GetFirstChunkSentCount(string path)
    {
        lock (_sync)
        {
            SteamSentinelOnlineSetupRoute route;
            if (_routes.TryGetValue(path, out route))
            {
                return Interlocked.CompareExchange(ref route.FirstChunkSentCount, 0, 0);
            }
            return 0;
        }
    }

    public int GetFullBodySentCount(string path)
    {
        lock (_sync)
        {
            SteamSentinelOnlineSetupRoute route;
            if (_routes.TryGetValue(path, out route))
            {
                return Interlocked.CompareExchange(ref route.FullBodySentCount, 0, 0);
            }
            return 0;
        }
    }

    private SteamSentinelOnlineSetupRoute MatchRoute(string rawTarget, string path)
    {
        lock (_sync)
        {
            SteamSentinelOnlineSetupRoute route;
            if (!string.IsNullOrEmpty(rawTarget) && _routes.TryGetValue(rawTarget, out route))
            {
                Interlocked.Increment(ref route.HitCount);
                return route;
            }
            if (_routes.TryGetValue(path, out route))
            {
                Interlocked.Increment(ref route.HitCount);
                return route;
            }
            return null;
        }
    }

    private bool SleepInterruptible(int totalMs)
    {
        int remaining = totalMs;
        while (remaining > 0)
        {
            if (_stopped)
            {
                return false;
            }
            int slice = remaining > 50 ? 50 : remaining;
            Thread.Sleep(slice);
            remaining -= slice;
        }
        return !_stopped;
    }

    private void HttpListenerAcceptLoop()
    {
        while (!_stopped)
        {
            HttpListenerContext ctx = null;
            try
            {
                ctx = _httpListener.GetContext();
            }
            catch
            {
                if (_stopped)
                {
                    break;
                }
                continue;
            }
            if (ctx != null)
            {
                ThreadPool.QueueUserWorkItem(HandleHttpListenerContext, ctx);
            }
        }
    }

    private void HandleHttpListenerContext(object state)
    {
        HttpListenerContext ctx = (HttpListenerContext)state;
        HttpListenerResponse resp = ctx.Response;
        try
        {
            string rawTarget = ctx.Request.Url != null ? ctx.Request.Url.PathAndQuery : "/";
            string path = ctx.Request.Url != null ? ctx.Request.Url.AbsolutePath : "/";
            SteamSentinelOnlineSetupRoute route = MatchRoute(rawTarget, path);
            resp.KeepAlive = false;
            if (route == null)
            {
                byte[] notFound = Encoding.UTF8.GetBytes("not found");
                resp.StatusCode = 404;
                resp.ContentType = "text/plain; charset=utf-8";
                resp.ContentLength64 = notFound.LongLength;
                resp.OutputStream.Write(notFound, 0, notFound.Length);
                resp.Close();
                return;
            }

            if (route.HeaderDelayMs > 0)
            {
                if (!SleepInterruptible(route.HeaderDelayMs))
                {
                    try { resp.Abort(); } catch { }
                    return;
                }
            }

            resp.StatusCode = route.StatusCode;
            if (!string.IsNullOrEmpty(route.ContentType))
            {
                resp.ContentType = route.ContentType;
            }
            if (!string.IsNullOrEmpty(route.RedirectLocation))
            {
                resp.Headers["Location"] = route.RedirectLocation;
            }

            byte[] body = route.Body ?? new byte[0];
            if (route.TruncateAfterBytes >= 0)
            {
                long advertised = route.OverrideContentLength >= 0 ? route.OverrideContentLength : body.LongLength;
                resp.ContentLength64 = advertised;
                int toWrite = Math.Min(route.TruncateAfterBytes, body.Length);
                if (toWrite > 0)
                {
                    resp.OutputStream.Write(body, 0, toWrite);
                    resp.OutputStream.Flush();
                }
                Thread.Sleep(40);
                resp.Abort();
                return;
            }

            if (route.OverrideContentLength > body.LongLength)
            {
                resp.ContentLength64 = route.OverrideContentLength;
                byte[] probeChunk = body.Length > 0 ? body : new byte[64];
                int chunkLen = Math.Min(probeChunk.Length, 64);
                resp.OutputStream.Write(probeChunk, 0, chunkLen);
                resp.OutputStream.Flush();
                Thread.Sleep(80);
                resp.Abort();
                return;
            }

            resp.ContentLength64 = body.LongLength;
            if (body.Length > 0 && !string.Equals(ctx.Request.HttpMethod, "HEAD", StringComparison.OrdinalIgnoreCase))
            {
                if (route.DrizzleIntervalMs > 0)
                {
                    int offset = 0;
                    bool firstChunkRecorded = false;
                    while (offset < body.Length)
                    {
                        int chunkLen = Math.Min(1024, body.Length - offset);
                        resp.OutputStream.Write(body, offset, chunkLen);
                        resp.OutputStream.Flush();
                        offset += chunkLen;
                        if (!firstChunkRecorded)
                        {
                            Interlocked.Increment(ref route.FirstChunkSentCount);
                            firstChunkRecorded = true;
                        }
                        if (offset < body.Length && !SleepInterruptible(route.DrizzleIntervalMs))
                        {
                            try { resp.Abort(); } catch { }
                            return;
                        }
                    }
                    Interlocked.Increment(ref route.FullBodySentCount);
                }
                else if (route.BodyChunkDelayMs > 0)
                {
                    int firstLen = Math.Min(4096, body.Length);
                    resp.OutputStream.Write(body, 0, firstLen);
                    resp.OutputStream.Flush();
                    Interlocked.Increment(ref route.FirstChunkSentCount);
                    if (!SleepInterruptible(route.BodyChunkDelayMs))
                    {
                        try { resp.Abort(); } catch { }
                        return;
                    }
                    if (body.Length > firstLen)
                    {
                        resp.OutputStream.Write(body, firstLen, body.Length - firstLen);
                        resp.OutputStream.Flush();
                    }
                    Interlocked.Increment(ref route.FullBodySentCount);
                }
                else
                {
                    resp.OutputStream.Write(body, 0, body.Length);
                    Interlocked.Increment(ref route.FullBodySentCount);
                }
            }
            else
            {
                Interlocked.Increment(ref route.FullBodySentCount);
            }
            resp.Close();
        }
        catch
        {
            try { resp.Abort(); } catch { }
        }
    }

    private void TcpListenerAcceptLoop()
    {
        while (!_stopped)
        {
            TcpClient client = null;
            try
            {
                client = _tcpListener.AcceptTcpClient();
            }
            catch
            {
                if (_stopped)
                {
                    break;
                }
                continue;
            }
            if (client != null)
            {
                ThreadPool.QueueUserWorkItem(HandleTcpClient, client);
            }
        }
    }

    private static string GetStatusReason(int code)
    {
        if (code == 200) return "OK";
        if (code == 301) return "Moved Permanently";
        if (code == 302) return "Found";
        if (code == 307) return "Temporary Redirect";
        if (code == 404) return "Not Found";
        if (code == 500) return "Internal Server Error";
        return "Response";
    }

    private void HandleTcpClient(object state)
    {
        TcpClient client = (TcpClient)state;
        try
        {
            client.ReceiveTimeout = 10000;
            client.SendTimeout = 10000;
            client.NoDelay = true;
            NetworkStream stream = client.GetStream();

            byte[] headerBuf = new byte[16384];
            int total = 0;
            int headerEnd = -1;
            while (total < headerBuf.Length)
            {
                int read = stream.Read(headerBuf, total, headerBuf.Length - total);
                if (read <= 0)
                {
                    break;
                }
                total += read;
                for (int i = 0; i <= total - 4; i++)
                {
                    if (headerBuf[i] == 13 && headerBuf[i + 1] == 10 &&
                        headerBuf[i + 2] == 13 && headerBuf[i + 3] == 10)
                    {
                        headerEnd = i;
                        break;
                    }
                }
                if (headerEnd >= 0)
                {
                    break;
                }
            }
            if (headerEnd < 0)
            {
                return;
            }

            string headerText = Encoding.ASCII.GetString(headerBuf, 0, headerEnd);
            int lineBreak = headerText.IndexOf("\r\n", StringComparison.Ordinal);
            string requestLine = lineBreak >= 0 ? headerText.Substring(0, lineBreak) : headerText;
            string[] parts = requestLine.Split(' ');
            if (parts.Length < 2)
            {
                return;
            }
            string method = parts[0];
            string rawTarget = parts[1];
            int qIdx = rawTarget.IndexOf('?');
            string path = qIdx >= 0 ? rawTarget.Substring(0, qIdx) : rawTarget;

            SteamSentinelOnlineSetupRoute route = MatchRoute(rawTarget, path);
            if (route == null)
            {
                byte[] nfBody = Encoding.UTF8.GetBytes("not found");
                byte[] nfHdr = Encoding.ASCII.GetBytes(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: " +
                    nfBody.Length + "\r\nConnection: close\r\n\r\n");
                stream.Write(nfHdr, 0, nfHdr.Length);
                stream.Write(nfBody, 0, nfBody.Length);
                stream.Flush();
                return;
            }

            if (route.HeaderDelayMs > 0)
            {
                if (!SleepInterruptible(route.HeaderDelayMs))
                {
                    return;
                }
            }

            byte[] body = route.Body ?? new byte[0];
            long advertisedLength = route.OverrideContentLength >= 0 ? route.OverrideContentLength : body.LongLength;

            StringBuilder sb = new StringBuilder();
            sb.Append("HTTP/1.1 ").Append(route.StatusCode).Append(' ').Append(GetStatusReason(route.StatusCode)).Append("\r\n");
            if (!string.IsNullOrEmpty(route.ContentType))
            {
                sb.Append("Content-Type: ").Append(route.ContentType).Append("\r\n");
            }
            if (!string.IsNullOrEmpty(route.RedirectLocation))
            {
                sb.Append("Location: ").Append(route.RedirectLocation).Append("\r\n");
            }
            sb.Append("Content-Length: ").Append(advertisedLength).Append("\r\n");
            sb.Append("Connection: close\r\n\r\n");

            byte[] hdrBytes = Encoding.ASCII.GetBytes(sb.ToString());
            stream.Write(hdrBytes, 0, hdrBytes.Length);

            if (route.TruncateAfterBytes >= 0)
            {
                int toWrite = Math.Min(route.TruncateAfterBytes, body.Length);
                if (toWrite > 0)
                {
                    stream.Write(body, 0, toWrite);
                }
                stream.Flush();
                Thread.Sleep(40);
                client.LingerState = new LingerOption(true, 0);
                return;
            }

            if (route.OverrideContentLength > body.LongLength)
            {
                byte[] probeChunk = body.Length > 0 ? body : new byte[64];
                int chunkLen = Math.Min(probeChunk.Length, 64);
                stream.Write(probeChunk, 0, chunkLen);
                stream.Flush();
                Thread.Sleep(80);
                client.LingerState = new LingerOption(true, 0);
                return;
            }

            if (body.Length > 0 && !string.Equals(method, "HEAD", StringComparison.OrdinalIgnoreCase))
            {
                if (route.DrizzleIntervalMs > 0)
                {
                    int offset = 0;
                    bool firstChunkRecorded = false;
                    while (offset < body.Length)
                    {
                        int chunkLen = Math.Min(1024, body.Length - offset);
                        stream.Write(body, offset, chunkLen);
                        stream.Flush();
                        offset += chunkLen;
                        if (!firstChunkRecorded)
                        {
                            Interlocked.Increment(ref route.FirstChunkSentCount);
                            firstChunkRecorded = true;
                        }
                        if (offset < body.Length && !SleepInterruptible(route.DrizzleIntervalMs))
                        {
                            return;
                        }
                    }
                    Interlocked.Increment(ref route.FullBodySentCount);
                }
                else if (route.BodyChunkDelayMs > 0)
                {
                    int firstLen = Math.Min(4096, body.Length);
                    stream.Write(body, 0, firstLen);
                    stream.Flush();
                    Interlocked.Increment(ref route.FirstChunkSentCount);
                    if (!SleepInterruptible(route.BodyChunkDelayMs))
                    {
                        return;
                    }
                    if (body.Length > firstLen)
                    {
                        stream.Write(body, firstLen, body.Length - firstLen);
                        stream.Flush();
                    }
                    Interlocked.Increment(ref route.FullBodySentCount);
                }
                else
                {
                    stream.Write(body, 0, body.Length);
                    Interlocked.Increment(ref route.FullBodySentCount);
                }
            }
            else
            {
                Interlocked.Increment(ref route.FullBodySentCount);
            }
            stream.Flush();
        }
        catch
        {
        }
        finally
        {
            try { client.Close(); } catch { }
        }
    }

    public void Dispose()
    {
        _stopped = true;
        if (_httpListener != null)
        {
            try { _httpListener.Stop(); } catch { }
            try { _httpListener.Close(); } catch { }
        }
        if (_tcpListener != null)
        {
            try { _tcpListener.Stop(); } catch { }
        }
        if (_acceptThread != null && _acceptThread.IsAlive)
        {
            try { _acceptThread.Join(2000); } catch { }
        }
    }
}
'@
}

function Quote-ProcessArgument([string]$Value) {
    return '"' + [regex]::Replace([regex]::Replace($Value, '(\\*)"', '$1$1\"'), '(\\+)$', '$1$1') + '"'
}

function Get-BytesSha256Hex([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToUpperInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Get-BytesSha1Hex([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA1]::Create()
    try {
        return [BitConverter]::ToString($sha.ComputeHash($Bytes)).Replace('-', '').ToUpperInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Resolve-SignToolExecutable {
    . (Join-Path $PSScriptRoot 'code-signing.ps1')
    $findCmd = Get-Command -Name 'Find-SignTool' -CommandType Function -ErrorAction SilentlyContinue
    if ($null -ne $findCmd) {
        $fromHelper = & $findCmd
        if (-not [string]::IsNullOrWhiteSpace($fromHelper) -and (Test-Path -LiteralPath $fromHelper -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $fromHelper).Path
        }
    }

    $inPath = Get-Command -Name 'signtool.exe' -ErrorAction SilentlyContinue
    if ($null -ne $inPath -and -not [string]::IsNullOrWhiteSpace($inPath.Source) -and (Test-Path -LiteralPath $inPath.Source -PathType Leaf)) {
        return (Resolve-Path -LiteralPath $inPath.Source).Path
    }

    $kitsRoots = @(
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'),
        (Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\8.1\bin')
    )
    foreach ($kitRoot in $kitsRoots) {
        if (-not (Test-Path -LiteralPath $kitRoot -PathType Container)) {
            continue
        }
        foreach ($arch in @('x64', 'x86')) {
            $versionedMatch = Get-ChildItem -LiteralPath $kitRoot -Directory -ErrorAction SilentlyContinue |
                Sort-Object Name -Descending |
                ForEach-Object { Join-Path $_.FullName ($arch + '\signtool.exe') } |
                Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
                Select-Object -First 1
            if (-not [string]::IsNullOrWhiteSpace($versionedMatch)) {
                return (Resolve-Path -LiteralPath $versionedMatch).Path
            }
            $directMatch = Join-Path $kitRoot ($arch + '\signtool.exe')
            if (Test-Path -LiteralPath $directMatch -PathType Leaf) {
                return (Resolve-Path -LiteralPath $directMatch).Path
            }
        }
    }

    $appCertTool = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\App Certification Kit\signtool.exe'
    if (Test-Path -LiteralPath $appCertTool -PathType Leaf) {
        return (Resolve-Path -LiteralPath $appCertTool).Path
    }

    return $null
}

function New-EphemeralCodeSigningMaterial([string]$WorkDir, [string]$Prefix, [string]$SubjectText) {
    # 使用匿名内存 CNG 密钥创建临时 RSA-3072 自签名代码签名证书，零系统证书库写入
    $keyParams = [System.Security.Cryptography.CngKeyCreationParameters]::new()
    $keyParams.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowExport -bor [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $lengthBytes = [BitConverter]::GetBytes([int]3072)
    $lengthProp = [System.Security.Cryptography.CngProperty]::new('Length', [byte[]]$lengthBytes, [System.Security.Cryptography.CngPropertyOptions]::None)
    $keyParams.Parameters.Add($lengthProp)

    $cngKey = [System.Security.Cryptography.CngKey]::Create([System.Security.Cryptography.CngAlgorithm]::Rsa, [NullString]::Value, $keyParams)
    $rsa = [System.Security.Cryptography.RSACng]::new($cngKey)
    if ($rsa.KeySize -ne 3072) {
        $rsa.Dispose()
        $cngKey.Dispose()
        throw "Expected ephemeral RSA-3072 key, got $($rsa.KeySize)."
    }

    $dn = [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new($SubjectText)
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        $dn,
        $rsa,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)

    $req.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false, $false, 0, $true))
    $req.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new(
            [System.Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))

    $ekuOids = [System.Security.Cryptography.OidCollection]::new()
    [void]$ekuOids.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
    $req.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($ekuOids, $false))
    $req.CertificateExtensions.Add(
        [System.Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($req.PublicKey, $false))

    $nowUtc = [DateTimeOffset]::UtcNow
    $cert = $req.CreateSelfSigned($nowUtc.AddMinutes(-15), $nowUtc.AddDays(3))

    $derBytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    $pfxPassword = [Guid]::NewGuid().ToString('N')
    $pfxBytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $pfxPassword)
    $keyId = Get-BytesSha1Hex -Bytes $derBytes
    if ($cert.Thumbprint.ToUpperInvariant() -cne $keyId) {
        throw "Ephemeral certificate SHA-1 mismatch: $($cert.Thumbprint) vs $keyId"
    }

    $cerPath = Join-Path $WorkDir ($Prefix + '.cer')
    $pfxPath = Join-Path $WorkDir ($Prefix + '.pfx')
    [IO.File]::WriteAllBytes($cerPath, $derBytes)
    [IO.File]::WriteAllBytes($pfxPath, $pfxBytes)

    return [pscustomobject]@{
        CngKey = $cngKey
        Rsa = $rsa
        Certificate = $cert
        DerBytes = $derBytes
        KeyId = $keyId
        CerPath = $cerPath
        PfxPath = $pfxPath
        PfxPassword = $pfxPassword
    }
}

function Dispose-SigningMaterial($Material) {
    if ($null -eq $Material) { return }
    try { if ($null -ne $Material.Certificate) { $Material.Certificate.Dispose() } } catch {}
    try { if ($null -ne $Material.Rsa) { $Material.Rsa.Dispose() } } catch {}
    try { if ($null -ne $Material.CngKey) { $Material.CngKey.Dispose() } } catch {}
}

function New-ManifestPayloadObject {
    param(
        [Parameter(Mandatory = $true)][string[]]$AppDownloadUrls,
        [Parameter(Mandatory = $true)][string]$AppInstallerSha256,
        [Parameter(Mandatory = $true)][string]$AppVersion,
        [DateTimeOffset]$PublishedAtUtc = ([DateTimeOffset]::UtcNow.AddMinutes(-5)),
        [DateTimeOffset]$ExpiresAtUtc = ([DateTimeOffset]::UtcNow.AddDays(30)),
        [int]$SchemaVersion = 2
    )

    return [ordered]@{
        schemaVersion = $SchemaVersion
        publishedAtUtc = $PublishedAtUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        expiresAtUtc = $ExpiresAtUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        latestRuleVersion = '2026.12.25.1'
        rulePackageUrl = 'https://sentinel.yoxu.me/v1/updates/rules/2026.12.25.1.srules'
        rulePackageSha256 = '0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF'
        latestAppVersion = $AppVersion
        minimumSupportedAppVersion = $AppVersion
        appDownloadUrls = [string[]]@($AppDownloadUrls)
        appInstallerSha256 = $AppInstallerSha256.ToUpperInvariant()
        releaseNotesZh = 'SteamSentinel 在线引导安装器本地回环黑盒测试。'
        releaseNotesEn = 'SteamSentinel online setup bootstrapper loopback black-box test.'
    }
}

function New-SignedRawJsonEnvelopeBytes {
    param(
        [Parameter(Mandatory = $true)][string]$RawPayloadJson,
        [Parameter(Mandatory = $true)][string]$KeyId,
        [Parameter(Mandatory = $true)][System.Security.Cryptography.RSA]$RsaKey,
        [int]$EnvelopeSchemaVersion = 2
    )

    $payloadBytes = $utf8NoBom.GetBytes($RawPayloadJson)
    $signatureBytes = $RsaKey.SignData(
        $payloadBytes,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pss)

    $envelope = [ordered]@{
        schemaVersion = $EnvelopeSchemaVersion
        keyId = $KeyId
        payloadBase64 = [Convert]::ToBase64String($payloadBytes)
        signatureBase64 = [Convert]::ToBase64String($signatureBytes)
    }
    return $utf8NoBom.GetBytes((($envelope | ConvertTo-Json -Compress) + "`n"))
}

function New-SignedManifestBytes {
    param(
        [Parameter(Mandatory = $true)]$PayloadObject,
        [Parameter(Mandatory = $true)][string]$KeyId,
        [Parameter(Mandatory = $true)][System.Security.Cryptography.RSA]$RsaKey,
        [int]$EnvelopeSchemaVersion = 2
    )

    $payloadJson = ($PayloadObject | ConvertTo-Json -Depth 10 -Compress)
    return (New-SignedRawJsonEnvelopeBytes -RawPayloadJson $payloadJson -KeyId $KeyId -RsaKey $RsaKey -EnvelopeSchemaVersion $EnvelopeSchemaVersion)
}

$tests = [Collections.Generic.List[object]]::new()
$watch = [Diagnostics.Stopwatch]::StartNew()
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('steamsentinel-onlinesetup-e2e-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

$localAppDataOnlineDir = if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
    Join-Path $env:LOCALAPPDATA 'SteamSentinel\OnlineSetup'
}
else {
    $null
}
$localOnlineDirPreExisted = (-not [string]::IsNullOrWhiteSpace($localAppDataOnlineDir)) -and (Test-Path -LiteralPath $localAppDataOnlineDir)

$server = $null
$primarySigner = $null
$wrongSigner = $null

function Assert-Condition([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw $Message
    }
}

function Run-TestCase([string]$Name, [scriptblock]$Body) {
    $caseWatch = [Diagnostics.Stopwatch]::StartNew()
    try {
        & $Body
        $caseWatch.Stop()
        $tests.Add([pscustomobject][ordered]@{
            name = $Name
            passed = $true
            skipped = $false
            elapsedMs = $caseWatch.ElapsedMilliseconds
            error = $null
        })
        Write-Host ("PASS {0} ({1} ms)" -f $Name, $caseWatch.ElapsedMilliseconds)
    }
    catch {
        $caseWatch.Stop()
        $errMsg = $_.Exception.Message
        $tests.Add([pscustomobject][ordered]@{
            name = $Name
            passed = $false
            skipped = $false
            elapsedMs = $caseWatch.ElapsedMilliseconds
            error = $errMsg
        })
        Write-Host ("FAIL {0} : {1}" -f $Name, $errMsg)
    }
}

try {
    [xml]$propsXml = Get-Content -LiteralPath (Join-Path $repoRoot 'Directory.Build.props') -Raw -Encoding UTF8
    $productVersion = ([string]$propsXml.Project.PropertyGroup.VersionPrefix).Trim()
    Assert-Condition ($productVersion -match '^\d+\.\d+\.\d+$') "Invalid VersionPrefix: $productVersion"

    # 1. 编译生产版 + 测试宿主（全程隔离在系统临时目录，不在仓库落任何二进制）
    $isolatedOutDir = Join-Path $tempRoot 'out'
    $isolatedBuildDir = Join-Path $tempRoot 'build'
    $buildScriptPath = Join-Path $PSScriptRoot 'build-online-setup.ps1'

    $buildResult = & $buildScriptPath -OutputDirectory $isolatedOutDir -BuildDirectory $isolatedBuildDir -BuildTestHost -SourceRoot $repoRoot
    $prodExePath = [string]$buildResult.outputPath
    $testHostPath = [string]$buildResult.testHostPath

    Assert-Condition (Test-Path -LiteralPath $prodExePath -PathType Leaf) "Production binary missing: $prodExePath"
    Assert-Condition (Test-Path -LiteralPath $testHostPath -PathType Leaf) "TestHost binary missing: $testHostPath"
    Assert-Condition (-not $prodExePath.StartsWith($repoRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) 'Production test build must be isolated outside the repository.'
    Assert-Condition (-not $testHostPath.StartsWith($repoRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) 'TestHost build must be isolated outside the repository.'

    # 2. 创建两套互不信任的临时 RSA-3072 代码签名密钥对（用于主验签与伪造/错签对照）
    $fixturesDir = Join-Path $tempRoot 'fixtures'
    New-Item -ItemType Directory -Path $fixturesDir -Force | Out-Null

    $primarySigner = New-EphemeralCodeSigningMaterial -WorkDir $fixturesDir -Prefix 'ephemeral-primary' -SubjectText 'CN=SteamSentinel OnlineSetup Ephemeral Test'
    $wrongSigner = New-EphemeralCodeSigningMaterial -WorkDir $fixturesDir -Prefix 'ephemeral-wrong' -SubjectText 'CN=SteamSentinel OnlineSetup Untrusted Other'
    Assert-Condition ($primarySigner.KeyId -cne $wrongSigner.KeyId) 'Primary and wrong ephemeral certificates must have distinct SHA-1 thumbprints.'

    # 3. 编译无副作用最小 x64 PE 测试安装包（即使被意外启动也仅立即返回 0）并准备签名与篡改样本
    $unsignedInstallerPath = Join-Path $fixturesDir 'SteamSentinel-unsigned-setup.exe'
    $dummyCsPath = Join-Path $fixturesDir 'DummySetup.cs'
    [IO.File]::WriteAllText($dummyCsPath, 'public static class DummySetup { public static int Main() { return 0; } }', $utf8NoBom)
    $cscPath = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $cscPath -PathType Leaf)) {
        throw "Required .NET Framework x64 C# compiler not found for dummy PE fixture: $cscPath"
    }
    $global:LASTEXITCODE = 0
    $cscOut = & $cscPath '/nologo' '/target:exe' '/platform:x64' '/optimize+' "/out:$unsignedInstallerPath" $dummyCsPath 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $unsignedInstallerPath -PathType Leaf)) {
        throw "Failed to compile dummy installer PE fixture (exit $LASTEXITCODE): $($cscOut | Out-String)"
    }

    $unsignedInstallerBytes = [IO.File]::ReadAllBytes($unsignedInstallerPath)
    Assert-Condition ($unsignedInstallerBytes.Length -ge 1024) 'Dummy installer PE fixture is unexpectedly small.'
    $unsignedInstallerSha256 = Get-BytesSha256Hex -Bytes $unsignedInstallerBytes

    $tamperedInstallerBytes = [byte[]]::new($unsignedInstallerBytes.Length)
    [Array]::Copy($unsignedInstallerBytes, $tamperedInstallerBytes, $unsignedInstallerBytes.Length)
    $flipOffset = [int]($tamperedInstallerBytes.Length / 2)
    $tamperedInstallerBytes[$flipOffset] = [byte]($tamperedInstallerBytes[$flipOffset] -bxor 0xFF)

    $signToolPath = Resolve-SignToolExecutable
    if ([string]::IsNullOrWhiteSpace($signToolPath)) {
        throw 'Windows SDK signtool.exe was not found; real Authenticode verification tests cannot be skipped.'
    }
    Write-Host "Using SignTool for Authenticode fixtures: $signToolPath"

    $signedInstallerPath = Join-Path $fixturesDir 'SteamSentinel-signed-setup.exe'
    Copy-Item -LiteralPath $unsignedInstallerPath -Destination $signedInstallerPath -Force
    $global:LASTEXITCODE = 0
    $signOut1 = & $signToolPath 'sign' '/f' $primarySigner.PfxPath '/p' $primarySigner.PfxPassword '/fd' 'SHA256' $signedInstallerPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe failed to sign primary test installer (exit $LASTEXITCODE): $($signOut1 | Out-String)"
    }
    $sigCheck1 = Get-AuthenticodeSignature -LiteralPath $signedInstallerPath
    Assert-Condition ($null -ne $sigCheck1.SignerCertificate -and $sigCheck1.SignerCertificate.Thumbprint.ToUpperInvariant() -ceq $primarySigner.KeyId) 'Primary signed test installer failed local signature sanity check.'
    $signedInstallerBytes = [IO.File]::ReadAllBytes($signedInstallerPath)
    $signedInstallerSha256 = Get-BytesSha256Hex -Bytes $signedInstallerBytes

    $wrongSignedInstallerPath = Join-Path $fixturesDir 'SteamSentinel-wrong-signed-setup.exe'
    Copy-Item -LiteralPath $unsignedInstallerPath -Destination $wrongSignedInstallerPath -Force
    $global:LASTEXITCODE = 0
    $signOut2 = & $signToolPath 'sign' '/f' $wrongSigner.PfxPath '/p' $wrongSigner.PfxPassword '/fd' 'SHA256' $wrongSignedInstallerPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe failed to sign wrong-signer test installer (exit $LASTEXITCODE): $($signOut2 | Out-String)"
    }
    $sigCheck2 = Get-AuthenticodeSignature -LiteralPath $wrongSignedInstallerPath
    Assert-Condition ($null -ne $sigCheck2.SignerCertificate -and $sigCheck2.SignerCertificate.Thumbprint.ToUpperInvariant() -ceq $wrongSigner.KeyId) 'Wrong-signer test installer failed local signature sanity check.'
    $wrongSignedInstallerBytes = [IO.File]::ReadAllBytes($wrongSignedInstallerPath)
    $wrongSignedInstallerSha256 = Get-BytesSha256Hex -Bytes $wrongSignedInstallerBytes

    # 4. 启动本地回环服务器并注册端到端黑盒测试路由
    $server = [SteamSentinelOnlineSetupLoopbackServer]::new()
    $baseUrl = $server.BaseUrl
    Write-Host "Started loopback server at $baseUrl (mode=$($server.Mode))"

    $jsonContentType = 'application/json; charset=utf-8'
    $binContentType = 'application/octet-stream'

    $server.RegisterRoute('/v1/updates/installers/good-unsigned-setup.exe', 200, $binContentType, $unsignedInstallerBytes, $null, -1L, -1)
    $server.RegisterRoute('/v1/updates/installers/backup-500-setup.exe', 200, $binContentType, $unsignedInstallerBytes, $null, -1L, -1)
    $server.RegisterRoute('/v1/updates/installers/backup-trunc-setup.exe', 200, $binContentType, $unsignedInstallerBytes, $null, -1L, -1)
    $server.RegisterRoute('/v1/updates/installers/fail-500-setup.exe', 500, 'text/plain; charset=utf-8', $utf8NoBom.GetBytes('upstream failure'), $null, -1L, -1)
    $server.RegisterRoute('/v1/updates/installers/fail-truncated-setup.exe', 200, $binContentType, $unsignedInstallerBytes, $null, [long]$unsignedInstallerBytes.Length, [int]($unsignedInstallerBytes.Length / 4))
    $server.RegisterRoute('/v1/updates/installers/tampered-setup.exe', 200, $binContentType, $tamperedInstallerBytes, $null, -1L, -1)
    $server.RegisterRoute('/v1/updates/installers/redirect-evil-setup.exe', 302, 'text/plain; charset=utf-8', [byte[]]@(), 'https://evil.example/setup.exe', -1L, -1)
    $server.RegisterRoute('/v1/updates/installers/empty-setup.exe', 200, $binContentType, [byte[]]@(), $null, 0L, -1)
    $server.RegisterRoute('/v1/updates/installers/oversized-setup.exe', 200, $binContentType, $unsignedInstallerBytes, $null, 1073741825L, -1)
    $server.RegisterRoute('/v1/updates/installers/oversized-4gib-setup.exe', 200, $binContentType, $unsignedInstallerBytes, $null, 4294967297L, -1)
    $server.RegisterRoute('/v1/updates/installers/query-target.exe', 302, 'text/plain; charset=utf-8', [byte[]]@(), '?hop=1', -1L, -1)
    $server.RegisterRoute('/v1/updates/installers/query-target.exe?hop=1', 200, $binContentType, $unsignedInstallerBytes, $null, -1L, -1)
    $server.RegisterRoute('/v1/updates/installers/signed-primary-setup.exe', 200, $binContentType, $signedInstallerBytes, $null, -1L, -1)
    $server.RegisterRoute('/v1/updates/installers/signed-wrong-setup.exe', 200, $binContentType, $wrongSignedInstallerBytes, $null, -1L, -1)

    # 编译并签署无副作用的真实启动验证 exe（winexe 无黑框，写入外部标记文件记录工作目录后立即返回 0）
    $launchMarkerPath = Join-Path $tempRoot 'live-launch-marker.txt'
    $liveDummyCsPath = Join-Path $fixturesDir 'DummyLaunchSetup.cs'
    $liveDummySource = "using System; using System.IO; public static class DummyLaunchSetup { public static int Main() { File.WriteAllText(@`"$launchMarkerPath`", Environment.CurrentDirectory); return 0; } }"
    [IO.File]::WriteAllText($liveDummyCsPath, $liveDummySource, $utf8NoBom)
    $liveDummyUnsignedPath = Join-Path $fixturesDir 'SteamSentinel-live-launch-unsigned.exe'
    $global:LASTEXITCODE = 0
    $cscLiveOut = & $cscPath '/nologo' '/target:winexe' '/platform:x64' '/optimize+' "/out:$liveDummyUnsignedPath" $liveDummyCsPath 2>&1
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $liveDummyUnsignedPath -PathType Leaf)) {
        throw "Failed to compile live-launch dummy winexe (exit $LASTEXITCODE): $($cscLiveOut | Out-String)"
    }
    $liveDummySignedPath = Join-Path $fixturesDir 'SteamSentinel-live-launch-signed.exe'
    Copy-Item -LiteralPath $liveDummyUnsignedPath -Destination $liveDummySignedPath -Force
    $global:LASTEXITCODE = 0
    $signOutLive = & $signToolPath 'sign' '/f' $primarySigner.PfxPath '/p' $primarySigner.PfxPassword '/fd' 'SHA256' $liveDummySignedPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "signtool.exe failed to sign live-launch dummy winexe (exit $LASTEXITCODE): $($signOutLive | Out-String)"
    }
    $liveDummySignedBytes = [IO.File]::ReadAllBytes($liveDummySignedPath)
    $liveDummySignedSha256 = Get-BytesSha256Hex -Bytes $liveDummySignedBytes
    $server.RegisterRoute('/v1/updates/installers/signed-live-launch.exe', 200, $binContentType, $liveDummySignedBytes, $null, -1L, -1)

    function Invoke-OnlineSetupCli {
        param(
            [Parameter(Mandatory = $true)][string]$ManifestUrl,
            [string]$CertDerPath = $primarySigner.CerPath,
            [switch]$SkipAuthenticode,
            [switch]$NoDryRun,
            [switch]$DeclineConfirm,
            [int]$CancelAfterMs = 0,
            [int]$FastFallbackMs = 0,
            [int]$TimeoutMs = 45000
        )

        $runId = [Guid]::NewGuid().ToString('N')
        $caseTemp = Join-Path $tempRoot ('run-temp-' + $runId)
        $jsonOutPath = Join-Path $tempRoot ('run-result-' + $runId + '.json')
        New-Item -ItemType Directory -Path $caseTemp -Force | Out-Null

        $preLocalEntries = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if (-not [string]::IsNullOrWhiteSpace($localAppDataOnlineDir) -and (Test-Path -LiteralPath $localAppDataOnlineDir -PathType Container)) {
            foreach ($entry in @(Get-ChildItem -LiteralPath $localAppDataOnlineDir -Force -ErrorAction SilentlyContinue)) {
                [void]$preLocalEntries.Add($entry.FullName)
            }
        }

        $cliArgs = [Collections.Generic.List[string]]::new()
        $cliArgs.Add('--selftest')
        $cliArgs.Add('--manifest-url')
        $cliArgs.Add($ManifestUrl)
        $cliArgs.Add('--cert-der')
        $cliArgs.Add($CertDerPath)
        if (-not $NoDryRun) {
            $cliArgs.Add('--dry-run')
        }
        $cliArgs.Add('--allow-http-loopback')
        if ($SkipAuthenticode) {
            $cliArgs.Add('--skip-authenticode')
        }
        if ($DeclineConfirm) {
            $cliArgs.Add('--decline-confirm')
        }
        if ($CancelAfterMs -gt 0) {
            $cliArgs.Add('--cancel-after-ms')
            $cliArgs.Add([string]$CancelAfterMs)
        }
        if ($FastFallbackMs -gt 0) {
            $cliArgs.Add('--fast-fallback-ms')
            $cliArgs.Add([string]$FastFallbackMs)
        }
        $cliArgs.Add('--output-json')
        $cliArgs.Add($jsonOutPath)

        $psi = [Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $testHostPath
        $psi.WorkingDirectory = Split-Path -Parent $testHostPath
        $psi.Arguments = (($cliArgs | ForEach-Object { Quote-ProcessArgument -Value $_ }) -join ' ')
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [Text.Encoding]::UTF8
        $psi.StandardErrorEncoding = [Text.Encoding]::UTF8
        $psi.EnvironmentVariables['TEMP'] = $caseTemp
        $psi.EnvironmentVariables['TMP'] = $caseTemp

        $proc = [Diagnostics.Process]::new()
        $proc.StartInfo = $psi
        try {
            if (-not $proc.Start()) {
                throw 'Failed to start SteamSentinel.OnlineSetup.TestHost.exe.'
            }
            $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
            $stderrTask = $proc.StandardError.ReadToEndAsync()
            if (-not $proc.WaitForExit($TimeoutMs)) {
                try { $proc.Kill() } catch {}
                [void]$proc.WaitForExit(5000)
                throw "OnlineSetup TestHost timed out after ${TimeoutMs} ms."
            }
            if (-not $stdoutTask.Wait(5000) -or -not $stderrTask.Wait(5000)) {
                throw 'OnlineSetup TestHost standard streams did not close cleanly.'
            }
            $exitCode = $proc.ExitCode
            $stdoutText = $stdoutTask.Result
            $stderrText = $stderrTask.Result
        }
        finally {
            $proc.Dispose()
        }

        $parsedJson = $null
        $stdoutJsonParsed = $false
        $trimmedLines = @($stdoutText -split '\r?\n' | ForEach-Object { $_.Trim() } | Where-Object { $_.StartsWith('{') -and $_.EndsWith('}') })
        if ($trimmedLines.Count -gt 0) {
            $parsedJson = ($trimmedLines[$trimmedLines.Count - 1] | ConvertFrom-Json)
            $stdoutJsonParsed = $true
        }
        $fileJson = $null
        if (Test-Path -LiteralPath $jsonOutPath -PathType Leaf) {
            $rawFileJson = (Get-Content -LiteralPath $jsonOutPath -Raw -Encoding UTF8).Trim()
            if (-not [string]::IsNullOrWhiteSpace($rawFileJson)) {
                $fileJson = ($rawFileJson | ConvertFrom-Json)
                if ($null -eq $parsedJson) {
                    $parsedJson = $fileJson
                }
            }
        }

        $newLocalItems = [Collections.Generic.List[string]]::new()
        if (-not [string]::IsNullOrWhiteSpace($localAppDataOnlineDir) -and (Test-Path -LiteralPath $localAppDataOnlineDir -PathType Container)) {
            foreach ($entry in @(Get-ChildItem -LiteralPath $localAppDataOnlineDir -Force -ErrorAction SilentlyContinue)) {
                if (-not $preLocalEntries.Contains($entry.FullName)) {
                    $newLocalItems.Add($entry.FullName)
                }
            }
        }
        $leftoverTempItems = [Collections.Generic.List[string]]::new()
        if (Test-Path -LiteralPath $caseTemp -PathType Container) {
            foreach ($entry in @(Get-ChildItem -LiteralPath $caseTemp -Force -Recurse -ErrorAction SilentlyContinue)) {
                $leftoverTempItems.Add($entry.FullName)
            }
            Remove-Item -LiteralPath $caseTemp -Recurse -Force -ErrorAction SilentlyContinue
        }

        return [pscustomobject]@{
            ExitCode = $exitCode
            Json = $parsedJson
            FileJson = $fileJson
            StdoutJsonParsed = $stdoutJsonParsed
            JsonOutPath = $jsonOutPath
            Stdout = $stdoutText
            Stderr = $stderrText
            NewLocalResidue = @($newLocalItems.ToArray())
            TempResidue = @($leftoverTempItems.ToArray())
        }
    }

    function Get-JsonField($JsonObject, [string]$FieldName, $DefaultValue = $null) {
        if ($null -eq $JsonObject) { return $DefaultValue }
        $prop = $JsonObject.PSObject.Properties[$FieldName]
        if ($null -eq $prop) { return $DefaultValue }
        return $prop.Value
    }

    function Assert-ZeroResidue($Invocation) {
        Assert-Condition ($null -ne $Invocation.Json) "TestHost did not emit structured JSON output (exit=$($Invocation.ExitCode), stdout='$($Invocation.Stdout)', stderr='$($Invocation.Stderr)')."
        $cleaned = Get-JsonField -JsonObject $Invocation.Json -FieldName 'tempCleanedUp' -DefaultValue $null
        Assert-Condition ([bool]$cleaned -eq $true) "TestHost reported tempCleanedUp=$cleaned."
        Assert-Condition (@($Invocation.NewLocalResidue).Count -eq 0) ("Residual files left in LocalAppData OnlineSetup directory: " + ($Invocation.NewLocalResidue -join '; '))
        Assert-Condition (@($Invocation.TempResidue).Count -eq 0) ("Residual files left in process TEMP directory: " + ($Invocation.TempResidue -join '; '))
    }

    function Assert-CliRejected {
        param(
            $Invocation,
            [int[]]$AllowedCodes,
            [string[]]$AllowedNames
        )

        Assert-ZeroResidue -Invocation $Invocation
        Assert-Condition ($Invocation.ExitCode -ne 0) "Expected non-zero exit code on rejected scenario, got 0 (stdout=$($Invocation.Stdout))."
        $okVal = Get-JsonField -JsonObject $Invocation.Json -FieldName 'ok' -DefaultValue $true
        Assert-Condition ([bool]$okVal -eq $false) "Expected json.ok == false on rejected scenario (stdout=$($Invocation.Stdout))."
        $actualCode = [int](Get-JsonField -JsonObject $Invocation.Json -FieldName 'errorCode' -DefaultValue -1)
        $actualName = [string](Get-JsonField -JsonObject $Invocation.Json -FieldName 'errorCodeName' -DefaultValue '')
        $msgEn = [string](Get-JsonField -JsonObject $Invocation.Json -FieldName 'messageEn' -DefaultValue '')
        $codeOk = ($AllowedCodes -contains $actualCode)
        $nameOk = ($AllowedNames -contains $actualName)
        Assert-Condition ($codeOk -and $nameOk) ("Unexpected error classification: errorCode=$actualCode, errorCodeName='$actualName' (expected codes=[$($AllowedCodes -join ',')], names=[$($AllowedNames -join ',')]; messageEn='$msgEn').")
    }

    # 用例 1：生产版 PE 安全特征 + 体积 < 1 MB + 零测试字符串
    Run-TestCase '01-production-pe-security-size-and-zero-test-surface' {
        $imports = @([SteamSentinelOnlineSetupPeInspector]::Verify($prodExePath, [uint16]2, $true))
        Assert-Condition ($imports.Count -gt 0) 'Expected non-empty Win32 system DLL imports on production binary.'
        $prodFile = Get-Item -LiteralPath $prodExePath
        Assert-Condition ($prodFile.Length -gt 0 -and $prodFile.Length -lt 1048576) "Production binary size ($($prodFile.Length)) must be < 1 MB."
        Assert-Condition ($prodFile.VersionInfo.FileVersion -eq "$productVersion.0") "Unexpected FileVersion on production binary: $($prodFile.VersionInfo.FileVersion)"
        $testImports = @([SteamSentinelOnlineSetupPeInspector]::Verify($testHostPath, [uint16]3, $false))
        Assert-Condition ($testImports.Count -gt 0) 'Expected non-empty Win32 system DLL imports on test host.'
    }

    # 用例 2：正例 — 有效 RSA-PSS 签名清单 + 合法安装包 → 退出 0、SHA-256 精确匹配、临时目录零残留
    Run-TestCase '02-happy-path-valid-rsa-pss-manifest-and-installer' {
        $goodUrl = "$baseUrl/v1/updates/installers/good-unsigned-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($goodUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-happy.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-happy.sjson" -SkipAuthenticode
        Assert-ZeroResidue -Invocation $res
        foreach ($contractField in @('ok', 'errorCode', 'errorCodeName', 'version', 'sourceUrl', 'fileBytes', 'sha256Hex', 'tempCleanedUp', 'messageEn', 'messageZh')) {
            Assert-Condition ($null -ne $res.Json.PSObject.Properties[$contractField]) "Missing #1 CLI JSON contract field: $contractField"
        }
        $msgEn = Get-JsonField -JsonObject $res.Json -FieldName 'messageEn' -DefaultValue ''
        Assert-Condition ($res.ExitCode -eq 0) "Expected exit code 0, got $($res.ExitCode): $msgEn ($($res.Stderr))"
        Assert-Condition ([bool]$res.Json.ok -eq $true) "Expected json.ok == true, got $($res.Json.ok): $msgEn"
        Assert-Condition ([int]$res.Json.errorCode -eq 0 -and [string]$res.Json.errorCodeName -ceq 'None') "Expected errorCode=0/None, got $($res.Json.errorCode)/$($res.Json.errorCodeName)"
        Assert-Condition (([string]$res.Json.sha256Hex).ToUpperInvariant() -ceq $unsignedInstallerSha256) "SHA-256 mismatch: expected $unsignedInstallerSha256, got $($res.Json.sha256Hex)"
        Assert-Condition ([long]$res.Json.fileBytes -eq $unsignedInstallerBytes.LongLength) "File byte count mismatch: expected $($unsignedInstallerBytes.LongLength), got $($res.Json.fileBytes)"
        Assert-Condition ([string]$res.Json.version -ceq $productVersion) "Version mismatch: expected $productVersion, got $($res.Json.version)"
        Assert-Condition ($res.StdoutJsonParsed -and $null -ne $res.FileJson) 'Expected JSON result on both stdout and --output-json file.'
    }

    # 用例 3：主镜像返回 500 → 自动回退备用镜像成功
    Run-TestCase '03-fallback-to-secondary-mirror-on-primary-http-500' {
        $primary500Url = "$baseUrl/v1/updates/installers/fail-500-setup.exe"
        $backupUrl = "$baseUrl/v1/updates/installers/backup-500-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($primary500Url, $backupUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-fallback-500.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-fallback-500.sjson" -SkipAuthenticode
        Assert-ZeroResidue -Invocation $res
        $msgEn = Get-JsonField -JsonObject $res.Json -FieldName 'messageEn' -DefaultValue ''
        Assert-Condition ($res.ExitCode -eq 0 -and [bool]$res.Json.ok -eq $true) "Mirror fallback on HTTP 500 failed (exit=$($res.ExitCode)): $msgEn"
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/fail-500-setup.exe') -ge 1) 'Primary HTTP 500 mirror was never attempted.'
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/backup-500-setup.exe') -eq 1) 'Secondary backup mirror was not hit exactly once.'
        Assert-Condition ([string]$res.Json.sourceUrl -ceq $backupUrl) "Expected sourceUrl='$backupUrl', got '$($res.Json.sourceUrl)'."
        Assert-Condition (([string]$res.Json.sha256Hex).ToUpperInvariant() -ceq $unsignedInstallerSha256) 'Fallback download SHA-256 mismatch.'
    }

    # 用例 4：主镜像截断/字节数不足 → 自动回退备用镜像成功
    Run-TestCase '04-fallback-to-secondary-mirror-on-primary-truncated-stream' {
        $primaryTruncUrl = "$baseUrl/v1/updates/installers/fail-truncated-setup.exe"
        $backupTruncUrl = "$baseUrl/v1/updates/installers/backup-trunc-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($primaryTruncUrl, $backupTruncUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-fallback-trunc.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-fallback-trunc.sjson" -SkipAuthenticode
        Assert-ZeroResidue -Invocation $res
        $msgEn = Get-JsonField -JsonObject $res.Json -FieldName 'messageEn' -DefaultValue ''
        Assert-Condition ($res.ExitCode -eq 0 -and [bool]$res.Json.ok -eq $true) "Mirror fallback on truncated primary failed (exit=$($res.ExitCode)): $msgEn"
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/fail-truncated-setup.exe') -ge 1) 'Primary truncated mirror was never attempted.'
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/backup-trunc-setup.exe') -eq 1) 'Secondary backup mirror after truncation was not hit.'
        Assert-Condition ([string]$res.Json.sourceUrl -ceq $backupTruncUrl) "Expected sourceUrl='$backupTruncUrl', got '$($res.Json.sourceUrl)'."
        Assert-Condition (([string]$res.Json.sha256Hex).ToUpperInvariant() -ceq $unsignedInstallerSha256) 'Fallback download SHA-256 mismatch after truncation.'
    }

    # 用例 5：篡改 manifest.sjson 载荷 1 字节 → 拒签（非 0）
    Run-TestCase '05-reject-manifest-with-1-byte-tampered-payload' {
        $goodUrl = "$baseUrl/v1/updates/installers/good-unsigned-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($goodUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $validBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $envelopeObj = ($utf8NoBom.GetString($validBytes) | ConvertFrom-Json)
        $decodedPayload = [Convert]::FromBase64String([string]$envelopeObj.payloadBase64)
        $payloadText = $utf8NoBom.GetString($decodedPayload)
        $mutatedText = $payloadText.Replace('loopback black-box test.', 'loopback Black-box test.')
        Assert-Condition ($mutatedText -cne $payloadText) 'Failed to mutate 1 byte of manifest payload text.'
        $tamperedEnvelope = [ordered]@{
            schemaVersion = [int]$envelopeObj.schemaVersion
            keyId = [string]$envelopeObj.keyId
            payloadBase64 = [Convert]::ToBase64String($utf8NoBom.GetBytes($mutatedText))
            signatureBase64 = [string]$envelopeObj.signatureBase64
        }
        $tamperedManifestBytes = $utf8NoBom.GetBytes((($tamperedEnvelope | ConvertTo-Json -Compress) + "`n"))
        $server.RegisterRoute('/v1/updates/manifest-tampered-payload.sjson', 200, $jsonContentType, $tamperedManifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-tampered-payload.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $res -AllowedCodes @(7) -AllowedNames @('ManifestSignatureInvalid')
    }

    # 用例 6：伪造不同 keyId → 拒签
    Run-TestCase '06-reject-manifest-with-forged-key-id' {
        $goodUrl = "$baseUrl/v1/updates/installers/good-unsigned-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($goodUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $forgedBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $wrongSigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-forged-keyid.sjson', 200, $jsonContentType, $forgedBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-forged-keyid.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $res -AllowedCodes @(7) -AllowedNames @('ManifestSignatureInvalid')
    }

    # 用例 7：已过期 expiresAtUtc → 拒绝
    Run-TestCase '07-reject-expired-manifest' {
        $goodUrl = "$baseUrl/v1/updates/installers/good-unsigned-setup.exe"
        $nowUtc = [DateTimeOffset]::UtcNow
        $expiredPayload = New-ManifestPayloadObject -AppDownloadUrls @($goodUrl) -AppInstallerSha256 $unsignedInstallerSha256 `
            -AppVersion $productVersion -PublishedAtUtc ($nowUtc.AddDays(-14)) -ExpiresAtUtc ($nowUtc.AddHours(-2))
        $expiredBytes = New-SignedManifestBytes -PayloadObject $expiredPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-expired.sjson', 200, $jsonContentType, $expiredBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-expired.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $res -AllowedCodes @(8) -AllowedNames @('ManifestExpired')
    }

    # 用例 8：含重复 JSON 键的 manifest.sjson（同时验证外层信封重复键与已签名内层载荷重复键）→ 拒绝
    Run-TestCase '08-reject-duplicate-json-keys-in-manifest' {
        $goodUrl = "$baseUrl/v1/updates/installers/good-unsigned-setup.exe"
        $nowUtc = [DateTimeOffset]::UtcNow
        $pubStr = $nowUtc.AddMinutes(-5).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $expStr = $nowUtc.AddDays(30).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $dummyRuleSha = '0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF'

        $dupInnerJson = '{"schemaVersion":2,"publishedAtUtc":"' + $pubStr + '","expiresAtUtc":"' + $expStr +
            '","latestRuleVersion":"2026.12.25.1","rulePackageUrl":"https://sentinel.yoxu.me/v1/updates/rules/2026.12.25.1.srules",' +
            '"rulePackageSha256":"' + $dummyRuleSha + '","latestAppVersion":"' + $productVersion +
            '","latestAppVersion":"9.9.9","minimumSupportedAppVersion":"' + $productVersion +
            '","appDownloadUrls":["' + $goodUrl + '"],"appInstallerSha256":"' + $unsignedInstallerSha256 +
            '","releaseNotesZh":"重复键测试","releaseNotesEn":"Duplicate key test"}'
        $dupInnerManifestBytes = New-SignedRawJsonEnvelopeBytes -RawPayloadJson $dupInnerJson -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-dup-inner.sjson', 200, $jsonContentType, $dupInnerManifestBytes, $null, -1L, -1)

        $resInner = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-dup-inner.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $resInner -AllowedCodes @(6) -AllowedNames @('ManifestInvalidOrTooLarge')

        $validPayload = New-ManifestPayloadObject -AppDownloadUrls @($goodUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $validEnvObj = ($utf8NoBom.GetString((New-SignedManifestBytes -PayloadObject $validPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa)) | ConvertFrom-Json)
        $dupOuterJson = '{"schemaVersion":2,"keyId":"' + $primarySigner.KeyId + '","keyId":"' + $primarySigner.KeyId +
            '","payloadBase64":"' + $validEnvObj.payloadBase64 + '","signatureBase64":"' + $validEnvObj.signatureBase64 + '"}'
        $server.RegisterRoute('/v1/updates/manifest-dup-outer.sjson', 200, $jsonContentType, $utf8NoBom.GetBytes($dupOuterJson), $null, -1L, -1)

        $resOuter = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-dup-outer.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $resOuter -AllowedCodes @(6) -AllowedNames @('ManifestInvalidOrTooLarge')
    }

    # 用例 9：安装包篡改 1 字节（SHA-256 不匹配）→ 拒绝且零残留
    Run-TestCase '09-reject-tampered-installer-sha256-mismatch-zero-residue' {
        $tamperedUrl = "$baseUrl/v1/updates/installers/tampered-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($tamperedUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-tampered-installer.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-tampered-installer.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $res -AllowedCodes @(11) -AllowedNames @('Sha256Mismatch')
    }

    # 用例 10：302 跳转至白名单外域名（https://evil.example/setup.exe）→ 拒绝
    Run-TestCase '10-reject-302-redirect-to-unwhitelisted-domain' {
        $redirectUrl = "$baseUrl/v1/updates/installers/redirect-evil-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($redirectUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-redirect-evil.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-redirect-evil.sjson" -SkipAuthenticode
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/redirect-evil-setup.exe') -ge 1) 'Expected 302 redirect endpoint to be queried.'
        Assert-CliRejected -Invocation $res -AllowedCodes @(5) -AllowedNames @('UnsafeUrlOrRedirect')
    }

    # 用例 11：清单含非 HTTPS 非白名单 URL（http://evil.example/setup.exe）→ 拒绝
    Run-TestCase '11-reject-non-https-untrusted-url-in-manifest' {
        $payload = New-ManifestPayloadObject -AppDownloadUrls @('http://evil.example/setup.exe') -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-http-evil.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-http-evil.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $res -AllowedCodes @(5) -AllowedNames @('UnsafeUrlOrRedirect')
    }

    # 用例 12：0 字节安装包与超限 Content-Length → 拒绝
    Run-TestCase '12-reject-empty-and-oversized-content-length-installer' {
        $emptyUrl = "$baseUrl/v1/updates/installers/empty-setup.exe"
        $emptyPayload = New-ManifestPayloadObject -AppDownloadUrls @($emptyUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $emptyManifestBytes = New-SignedManifestBytes -PayloadObject $emptyPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-empty-installer.sjson', 200, $jsonContentType, $emptyManifestBytes, $null, -1L, -1)

        $resEmpty = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-empty-installer.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $resEmpty -AllowedCodes @(9) -AllowedNames @('InstallerTooLargeOrEmpty')

        $oversizedUrl = "$baseUrl/v1/updates/installers/oversized-setup.exe"
        $oversizedPayload = New-ManifestPayloadObject -AppDownloadUrls @($oversizedUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $oversizedManifestBytes = New-SignedManifestBytes -PayloadObject $oversizedPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-oversized-installer.sjson', 200, $jsonContentType, $oversizedManifestBytes, $null, -1L, -1)

        $resOversized = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-oversized-installer.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $resOversized -AllowedCodes @(9) -AllowedNames @('InstallerTooLargeOrEmpty')
    }

    # 用例 13：Authenticode 真校验（不加 --skip-authenticode）— 未签名测试 exe 预期 AuthenticodeInvalid 拒绝
    Run-TestCase '13-authenticode-reject-unsigned-installer' {
        $unsignedUrl = "$baseUrl/v1/updates/installers/good-unsigned-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($unsignedUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-auth-unsigned.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-auth-unsigned.sjson"
        Assert-CliRejected -Invocation $res -AllowedCodes @(12) -AllowedNames @('AuthenticodeInvalid')
    }

    # 用例 14：Authenticode 真校验 — 具备有效签名但叶证书指纹不匹配锁定公钥的 exe 预期 AuthenticodeInvalid 拒绝
    Run-TestCase '14-authenticode-reject-wrong-signer-thumbprint' {
        $wrongSignedUrl = "$baseUrl/v1/updates/installers/signed-wrong-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($wrongSignedUrl) -AppInstallerSha256 $wrongSignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-auth-wrong-signer.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-auth-wrong-signer.sjson"
        Assert-CliRejected -Invocation $res -AllowedCodes @(12) -AllowedNames @('AuthenticodeInvalid')
    }

    # 用例 15：Authenticode 真校验 — 使用匹配锁定指纹的临时证书签署的测试 exe 预期放行通过
    Run-TestCase '15-authenticode-accept-pinned-signer-installer' {
        $signedUrl = "$baseUrl/v1/updates/installers/signed-primary-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($signedUrl) -AppInstallerSha256 $signedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-auth-valid.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-auth-valid.sjson"
        Assert-ZeroResidue -Invocation $res
        $msgEn = Get-JsonField -JsonObject $res.Json -FieldName 'messageEn' -DefaultValue ''
        Assert-Condition ($res.ExitCode -eq 0) "Expected Authenticode-signed installer to pass (exit=$($res.ExitCode)): $msgEn ($($res.Stderr))"
        Assert-Condition ([bool]$res.Json.ok -eq $true) "Expected json.ok == true for signed installer: $msgEn"
        Assert-Condition ([int]$res.Json.errorCode -eq 0 -and [string]$res.Json.errorCodeName -ceq 'None') "Expected errorCode=0/None, got $($res.Json.errorCode)/$($res.Json.errorCodeName)"
        Assert-Condition (([string]$res.Json.sha256Hex).ToUpperInvariant() -ceq $signedInstallerSha256) "Signed installer SHA-256 mismatch: expected $signedInstallerSha256, got $($res.Json.sha256Hex)"
        Assert-Condition ([long]$res.Json.fileBytes -eq $signedInstallerBytes.LongLength) "Signed installer byte count mismatch: expected $($signedInstallerBytes.LongLength), got $($res.Json.fileBytes)"
    }

    # 用例 16：跨 32 位边界的 Content-Length (4 GiB + 1) → 拒绝
    Run-TestCase '16-reject-oversized-content-length-over-4gib' {
        $over4gUrl = "$baseUrl/v1/updates/installers/oversized-4gib-setup.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($over4gUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-oversized-4gib.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-oversized-4gib.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $res -AllowedCodes @(9) -AllowedNames @('InstallerTooLargeOrEmpty')
    }

    # 用例 17：清单缺少必填字段及修订号 1.2.3.0 > 1.2.3 版本比较 → 全部拒绝
    Run-TestCase '17-reject-manifest-missing-required-fields-and-version-revision' {
        $goodUrl = "$baseUrl/v1/updates/installers/good-unsigned-setup.exe"
        foreach ($requiredField in @('minimumSupportedAppVersion', 'latestRuleVersion', 'rulePackageUrl', 'rulePackageSha256')) {
            $payload = New-ManifestPayloadObject -AppDownloadUrls @($goodUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
            $payload.Remove($requiredField)
            $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
            $routePath = "/v1/updates/manifest-missing-$requiredField.sjson"
            $server.RegisterRoute($routePath, 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

            $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl$routePath" -SkipAuthenticode
            Assert-CliRejected -Invocation $res -AllowedCodes @(6) -AllowedNames @('ManifestInvalidOrTooLarge')
        }

        $revPayload = New-ManifestPayloadObject -AppDownloadUrls @($goodUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion '1.2.3'
        $revPayload['minimumSupportedAppVersion'] = '1.2.3.0'
        $revManifestBytes = New-SignedManifestBytes -PayloadObject $revPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-rev-mismatch.sjson', 200, $jsonContentType, $revManifestBytes, $null, -1L, -1)

        $revRes = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-rev-mismatch.sjson" -SkipAuthenticode
        Assert-CliRejected -Invocation $revRes -AllowedCodes @(6) -AllowedNames @('ManifestInvalidOrTooLarge')
    }

    # 用例 18：非 dry-run 真实启动已签名无副作用程序，核验读锁下启动、工作目录与退出后零残留
    Run-TestCase '18-live-launch-pinned-signed-dummy-and-wait-cleanup' {
        if (Test-Path -LiteralPath $launchMarkerPath) {
            Remove-Item -LiteralPath $launchMarkerPath -Force
        }
        $liveUrl = "$baseUrl/v1/updates/installers/signed-live-launch.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($liveUrl) -AppInstallerSha256 $liveDummySignedSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-live-launch.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-live-launch.sjson" -NoDryRun
        Assert-ZeroResidue -Invocation $res
        $msgEn = Get-JsonField -JsonObject $res.Json -FieldName 'messageEn' -DefaultValue ''
        Assert-Condition ($res.ExitCode -eq 0 -and [bool]$res.Json.ok -eq $true) "Live launch failed (exit=$($res.ExitCode)): $msgEn ($($res.Stderr))"
        Assert-Condition (Test-Path -LiteralPath $launchMarkerPath -PathType Leaf) 'Live-launch dummy executable did not run (marker file missing).'
        $recordedCwd = ([IO.File]::ReadAllText($launchMarkerPath, $utf8NoBom)).Trim()
        Assert-Condition ($recordedCwd -match '\\SteamSentinel\\OnlineSetup\\Run-[0-9a-f]{32}$') "Unexpected live-launch working directory: $recordedCwd"
        Assert-Condition (-not (Test-Path -LiteralPath $recordedCwd)) "Live-launch staging directory was not cleaned up: $recordedCwd"
    }

    # 用例 19：纯 ?query 重定向保留当前文件名
    Run-TestCase '19-redirect-relative-query-preserves-path' {
        $queryUrl = "$baseUrl/v1/updates/installers/query-target.exe"
        $payload = New-ManifestPayloadObject -AppDownloadUrls @($queryUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $manifestBytes = New-SignedManifestBytes -PayloadObject $payload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-query-redirect.sjson', 200, $jsonContentType, $manifestBytes, $null, -1L, -1)

        $res = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-query-redirect.sjson" -SkipAuthenticode
        Assert-ZeroResidue -Invocation $res
        $msgEn = Get-JsonField -JsonObject $res.Json -FieldName 'messageEn' -DefaultValue ''
        Assert-Condition ($res.ExitCode -eq 0 -and [bool]$res.Json.ok -eq $true) "Relative ?query redirect failed (exit=$($res.ExitCode)): $msgEn"
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/query-target.exe') -eq 1) 'Initial query-redirect route was not hit exactly once.'
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/query-target.exe?hop=1') -eq 1) 'Resolved ?hop=1 target route preserving filename was not hit.'
    }

    # 用例 20：慢清单响应与下载读取停顿期间在途异步取消 → 迅速返回 Cancelled、确认在途命中且有余量、零残留、绝不启动安装包
    Run-TestCase '20-cancel-inflight-slow-manifest-and-stalled-download' {
        $goodUrl = "$baseUrl/v1/updates/installers/good-unsigned-setup.exe"
        $slowManifestPayload = New-ManifestPayloadObject -AppDownloadUrls @($goodUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $slowManifestBytes = New-SignedManifestBytes -PayloadObject $slowManifestPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-slow-cancel.sjson', 200, $jsonContentType, $slowManifestBytes, $null, -1L, -1, 8000, 0)

        $swManifest = [Diagnostics.Stopwatch]::StartNew()
        $resManifest = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-slow-cancel.sjson" -SkipAuthenticode -CancelAfterMs 500 -TimeoutMs 15000
        $swManifest.Stop()
        Assert-CliRejected -Invocation $resManifest -AllowedCodes @(1) -AllowedNames @('Cancelled')
        Assert-ZeroResidue -Invocation $resManifest
        Assert-Condition ($swManifest.ElapsedMilliseconds -lt 3000) "In-flight manifest cancel took too long: $($swManifest.ElapsedMilliseconds) ms."
        Assert-Condition ($server.GetHitCount('/v1/updates/manifest-slow-cancel.sjson') -ge 1) 'Slow manifest route was never hit before cancellation.'
        Assert-Condition ($server.GetFullBodySentCount('/v1/updates/manifest-slow-cancel.sjson') -eq 0) 'Slow manifest response unexpectedly completed before cancellation.'

        if (Test-Path -LiteralPath $launchMarkerPath) {
            Remove-Item -LiteralPath $launchMarkerPath -Force
        }
        Assert-Condition ($liveDummySignedBytes.Length -gt 4096) "Stalled download fixture must exceed the 4096-byte first chunk (actual=$($liveDummySignedBytes.Length))."
        $server.RegisterRoute('/v1/updates/installers/stalled-live-launch.exe', 200, $binContentType, $liveDummySignedBytes, $null, -1L, -1, 0, 8000)
        $stalledUrl = "$baseUrl/v1/updates/installers/stalled-live-launch.exe"
        $stalledPayload = New-ManifestPayloadObject -AppDownloadUrls @($stalledUrl) -AppInstallerSha256 $liveDummySignedSha256 -AppVersion $productVersion
        $stalledManifestBytes = New-SignedManifestBytes -PayloadObject $stalledPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-stalled-cancel.sjson', 200, $jsonContentType, $stalledManifestBytes, $null, -1L, -1)

        $swDownload = [Diagnostics.Stopwatch]::StartNew()
        $resDownload = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-stalled-cancel.sjson" -NoDryRun -CancelAfterMs 600 -TimeoutMs 15000
        $swDownload.Stop()
        Assert-CliRejected -Invocation $resDownload -AllowedCodes @(1) -AllowedNames @('Cancelled')
        Assert-ZeroResidue -Invocation $resDownload
        Assert-Condition ($swDownload.ElapsedMilliseconds -lt 3500) "In-flight stalled download cancel took too long: $($swDownload.ElapsedMilliseconds) ms."
        Assert-Condition ($server.GetHitCount('/v1/updates/manifest-stalled-cancel.sjson') -eq 1) 'Stalled-download manifest route was not hit exactly once.'
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/stalled-live-launch.exe') -eq 1) 'Stalled installer route was not hit before cancellation.'
        Assert-Condition ($server.GetFirstChunkSentCount('/v1/updates/installers/stalled-live-launch.exe') -eq 1) 'Stalled installer did not flush its first 4096-byte chunk before cancellation.'
        Assert-Condition ($server.GetFullBodySentCount('/v1/updates/installers/stalled-live-launch.exe') -eq 0) 'Stalled installer unexpectedly finished sending full body before cancellation.'
        Assert-Condition (-not (Test-Path -LiteralPath $launchMarkerPath)) 'Cancelled download unexpectedly launched installer.'
    }

    # 用例 21：查到签名清单后在确认步骤拒绝 → 立即返回 Cancelled、绝对不请求安装包且零残留
    Run-TestCase '21-decline-confirmation-skips-download-zero-residue' {
        $server.RegisterRoute('/v1/updates/installers/confirm-declined-setup.exe', 200, $binContentType, $signedInstallerBytes, $null, -1L, -1)
        $declinedUrl = "$baseUrl/v1/updates/installers/confirm-declined-setup.exe"
        $declinedPayload = New-ManifestPayloadObject -AppDownloadUrls @($declinedUrl) -AppInstallerSha256 $signedInstallerSha256 -AppVersion $productVersion
        $declinedManifestBytes = New-SignedManifestBytes -PayloadObject $declinedPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-confirm-decline.sjson', 200, $jsonContentType, $declinedManifestBytes, $null, -1L, -1)

        $resDeclined = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-confirm-decline.sjson" -NoDryRun -DeclineConfirm
        Assert-CliRejected -Invocation $resDeclined -AllowedCodes @(1) -AllowedNames @('Cancelled')
        Assert-ZeroResidue -Invocation $resDeclined
        Assert-Condition ($server.GetHitCount('/v1/updates/manifest-confirm-decline.sjson') -eq 1) 'Manifest route was not hit exactly once before confirmation.'
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/confirm-declined-setup.exe') -eq 0) 'Installer route was unexpectedly requested after confirmation was declined.'
    }

    # 用例 22：有备用镜像时快失败（响应头超时 / 首块后停顿）与低速滴水熔断自动切换备用镜像
    Run-TestCase '22-fast-fallback-on-slow-primary-header-and-low-speed-stream' {
        $backupGoodUrl = "$baseUrl/v1/updates/installers/backup-fast-fallback.exe"
        $server.RegisterRoute('/v1/updates/installers/backup-fast-fallback.exe', 200, $binContentType, $unsignedInstallerBytes, $null, -1L, -1)

        # 场景 A：主源响应头卡顿 8000ms → 快失败切备用源
        $slowHdrUrl = "$baseUrl/v1/updates/installers/slow-hdr-primary.exe"
        $server.RegisterRoute('/v1/updates/installers/slow-hdr-primary.exe', 200, $binContentType, $unsignedInstallerBytes, $null, -1L, -1, 8000, 0, 0)
        $hdrPayload = New-ManifestPayloadObject -AppDownloadUrls @($slowHdrUrl, $backupGoodUrl) -AppInstallerSha256 $unsignedInstallerSha256 -AppVersion $productVersion
        $hdrManifestBytes = New-SignedManifestBytes -PayloadObject $hdrPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-fast-hdr.sjson', 200, $jsonContentType, $hdrManifestBytes, $null, -1L, -1)

        $swHdr = [Diagnostics.Stopwatch]::StartNew()
        $resHdr = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-fast-hdr.sjson" -SkipAuthenticode -FastFallbackMs 400 -TimeoutMs 15000
        $swHdr.Stop()
        Assert-ZeroResidue -Invocation $resHdr
        Assert-Condition ($resHdr.ExitCode -eq 0 -and [bool]$resHdr.Json.ok -eq $true) "Fast header fallback failed (exit=$($resHdr.ExitCode)): $(Get-JsonField -JsonObject $resHdr.Json -FieldName 'messageEn' -DefaultValue '')"
        Assert-Condition ([string]$resHdr.Json.sourceUrl -ceq $backupGoodUrl) "Expected backup mirror after slow header, got: $($resHdr.Json.sourceUrl)"
        Assert-Condition ($swHdr.ElapsedMilliseconds -lt 3500) "Slow header fallback took too long: $($swHdr.ElapsedMilliseconds) ms."
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/slow-hdr-primary.exe') -eq 1) 'Slow header primary mirror was not hit exactly once.'
        Assert-Condition ($server.GetFullBodySentCount('/v1/updates/installers/slow-hdr-primary.exe') -eq 0) 'Slow header primary unexpectedly completed before fallback.'
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/backup-fast-fallback.exe') -eq 1) 'Backup mirror was not hit after slow header fallback.'

        # 场景 B：主源首块后卡顿 8000ms → 读超时快切备用源
        $backupStallUrl = "$baseUrl/v1/updates/installers/backup-fast-stall.exe"
        $server.RegisterRoute('/v1/updates/installers/backup-fast-stall.exe', 200, $binContentType, $liveDummySignedBytes, $null, -1L, -1)
        $stallPrimaryUrl = "$baseUrl/v1/updates/installers/stall-primary-ff.exe"
        $server.RegisterRoute('/v1/updates/installers/stall-primary-ff.exe', 200, $binContentType, $liveDummySignedBytes, $null, -1L, -1, 0, 8000, 0)
        $stallPayload = New-ManifestPayloadObject -AppDownloadUrls @($stallPrimaryUrl, $backupStallUrl) -AppInstallerSha256 $liveDummySignedSha256 -AppVersion $productVersion
        $stallManifestBytes = New-SignedManifestBytes -PayloadObject $stallPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-fast-stall.sjson', 200, $jsonContentType, $stallManifestBytes, $null, -1L, -1)

        $swStall = [Diagnostics.Stopwatch]::StartNew()
        $resStall = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-fast-stall.sjson" -SkipAuthenticode -FastFallbackMs 400 -TimeoutMs 15000
        $swStall.Stop()
        Assert-ZeroResidue -Invocation $resStall
        Assert-Condition ($resStall.ExitCode -eq 0 -and [bool]$resStall.Json.ok -eq $true) "Fast stalled-read fallback failed (exit=$($resStall.ExitCode)): $(Get-JsonField -JsonObject $resStall.Json -FieldName 'messageEn' -DefaultValue '')"
        Assert-Condition ([string]$resStall.Json.sourceUrl -ceq $backupStallUrl) "Expected backup mirror after stalled read, got: $($resStall.Json.sourceUrl)"
        Assert-Condition ($swStall.ElapsedMilliseconds -lt 3500) "Stalled-read fallback took too long: $($swStall.ElapsedMilliseconds) ms."
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/stall-primary-ff.exe') -eq 1) 'Stalled primary mirror was not hit exactly once.'
        Assert-Condition ($server.GetFirstChunkSentCount('/v1/updates/installers/stall-primary-ff.exe') -eq 1) 'Stalled primary did not send its first chunk before fallback.'
        Assert-Condition ($server.GetFullBodySentCount('/v1/updates/installers/stall-primary-ff.exe') -eq 0) 'Stalled primary unexpectedly completed before fallback.'
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/backup-fast-stall.exe') -eq 1) 'Backup mirror was not hit after stalled-read fallback.'

        # 场景 C：主源每 100ms 持续滴水 1024B（≈10 KB/s << 150 KB/s），不触发单次读超时 → 精准命中低速熔断切备用源
        $drizzleBytes = [byte[]]::new(24576)
        [Array]::Copy($unsignedInstallerBytes, $drizzleBytes, [Math]::Min($unsignedInstallerBytes.Length, $drizzleBytes.Length))
        $drizzleSha256 = Get-BytesSha256Hex -Bytes $drizzleBytes
        $drizzlePrimaryUrl = "$baseUrl/v1/updates/installers/drizzle-primary.exe"
        $drizzleBackupUrl = "$baseUrl/v1/updates/installers/drizzle-backup.exe"
        $server.RegisterRoute('/v1/updates/installers/drizzle-primary.exe', 200, $binContentType, $drizzleBytes, $null, -1L, -1, 0, 0, 100)
        $server.RegisterRoute('/v1/updates/installers/drizzle-backup.exe', 200, $binContentType, $drizzleBytes, $null, -1L, -1)
        $drizzlePayload = New-ManifestPayloadObject -AppDownloadUrls @($drizzlePrimaryUrl, $drizzleBackupUrl) -AppInstallerSha256 $drizzleSha256 -AppVersion $productVersion
        $drizzleManifestBytes = New-SignedManifestBytes -PayloadObject $drizzlePayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-fast-drizzle.sjson', 200, $jsonContentType, $drizzleManifestBytes, $null, -1L, -1)

        $swDrizzle = [Diagnostics.Stopwatch]::StartNew()
        $resDrizzle = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-fast-drizzle.sjson" -SkipAuthenticode -FastFallbackMs 400 -TimeoutMs 15000
        $swDrizzle.Stop()
        Assert-ZeroResidue -Invocation $resDrizzle
        Assert-Condition ($resDrizzle.ExitCode -eq 0 -and [bool]$resDrizzle.Json.ok -eq $true) "Low-speed drizzle fallback failed (exit=$($resDrizzle.ExitCode)): $(Get-JsonField -JsonObject $resDrizzle.Json -FieldName 'messageEn' -DefaultValue '')"
        Assert-Condition ([string]$resDrizzle.Json.sourceUrl -ceq $drizzleBackupUrl) "Expected backup mirror after low-speed drizzle, got: $($resDrizzle.Json.sourceUrl)"
        Assert-Condition ($swDrizzle.ElapsedMilliseconds -lt 3500) "Low-speed drizzle fallback took too long: $($swDrizzle.ElapsedMilliseconds) ms."
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/drizzle-primary.exe') -eq 1) 'Drizzle primary mirror was not hit exactly once.'
        Assert-Condition ($server.GetFirstChunkSentCount('/v1/updates/installers/drizzle-primary.exe') -eq 1) 'Drizzle primary did not flush its first chunk before fallback.'
        Assert-Condition ($server.GetFullBodySentCount('/v1/updates/installers/drizzle-primary.exe') -eq 0) 'Drizzle primary unexpectedly sent full body before low-speed cutoff.'
        Assert-Condition ($server.GetHitCount('/v1/updates/installers/drizzle-backup.exe') -eq 1) 'Backup mirror was not hit after low-speed drizzle fallback.'
    }

    # 用例 23：清单中国内源在前、GitHub 在后时，确认阶段首选镜像自动重排为 GitHub
    Run-TestCase '23-prefer-github-mirror-order-before-domestic' {
        $domesticUrl = 'https://sentinel.yoxu.me/v1/updates/installers/SteamSentinel-0.5.5-setup.exe'
        $githubUrl = 'https://github.com/fenglinbei/SteamSentinel/releases/download/v0.5.5/SteamSentinel-0.5.5-setup.exe'
        $orderPayload = New-ManifestPayloadObject -AppDownloadUrls @($domesticUrl, $githubUrl) -AppInstallerSha256 $signedInstallerSha256 -AppVersion $productVersion
        $orderManifestBytes = New-SignedManifestBytes -PayloadObject $orderPayload -KeyId $primarySigner.KeyId -RsaKey $primarySigner.Rsa
        $server.RegisterRoute('/v1/updates/manifest-prefer-github.sjson', 200, $jsonContentType, $orderManifestBytes, $null, -1L, -1)

        $resOrder = Invoke-OnlineSetupCli -ManifestUrl "$baseUrl/v1/updates/manifest-prefer-github.sjson" -NoDryRun -DeclineConfirm
        Assert-CliRejected -Invocation $resOrder -AllowedCodes @(1) -AllowedNames @('Cancelled')
        Assert-ZeroResidue -Invocation $resOrder
        Assert-Condition ($server.GetHitCount('/v1/updates/manifest-prefer-github.sjson') -eq 1) 'Prefer-GitHub manifest route was not hit exactly once.'
        Assert-Condition ([string]$resOrder.Json.sourceUrl -ceq $githubUrl) "Expected GitHub URL to be prioritized first, got: $($resOrder.Json.sourceUrl)"
    }
}
catch {
    $tests.Add([pscustomobject][ordered]@{
        name = 'test-harness-setup'
        passed = $false
        skipped = $false
        elapsedMs = 0
        error = $_.Exception.Message
    })
    Write-Host "FAIL test-harness-setup : $($_.Exception.Message)"
}
finally {
    if ($null -ne $server) {
        try { $server.Dispose() } catch {}
    }
    Dispose-SigningMaterial -Material $primarySigner
    Dispose-SigningMaterial -Material $wrongSigner

    if (-not $localOnlineDirPreExisted -and
        -not [string]::IsNullOrWhiteSpace($localAppDataOnlineDir) -and
        (Test-Path -LiteralPath $localAppDataOnlineDir -PathType Container)) {
        $remaining = @(Get-ChildItem -LiteralPath $localAppDataOnlineDir -Force -ErrorAction SilentlyContinue)
        if ($remaining.Count -eq 0) {
            Remove-Item -LiteralPath $localAppDataOnlineDir -Force -ErrorAction SilentlyContinue
        }
    }

    $watch.Stop()
    $passedCount = @($tests | Where-Object { $_.passed }).Count
    $failedCount = @($tests | Where-Object { -not $_.passed -and -not $_.skipped }).Count
    $skippedCount = @($tests | Where-Object { $_.skipped }).Count

    $summary = [ordered]@{
        schema = 'SteamSentinel.OnlineSetupTests/1'
        passed = $passedCount
        failed = $failedCount
        skipped = $skippedCount
        elapsedMs = $watch.ElapsedMilliseconds
        tests = @($tests.ToArray())
    }
    [IO.File]::WriteAllText($ResultsPath, ($summary | ConvertTo-Json -Depth 8), $utf8NoBom)

    if (-not $KeepFixtures -and (Test-Path -LiteralPath $tempRoot)) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

[pscustomobject]$summary
$requiredTests = @(
    '01-production-pe-security-size-and-zero-test-surface',
    '02-happy-path-valid-rsa-pss-manifest-and-installer',
    '03-fallback-to-secondary-mirror-on-primary-http-500',
    '04-fallback-to-secondary-mirror-on-primary-truncated-stream',
    '05-reject-manifest-with-1-byte-tampered-payload',
    '06-reject-manifest-with-forged-key-id',
    '07-reject-expired-manifest',
    '08-reject-duplicate-json-keys-in-manifest',
    '09-reject-tampered-installer-sha256-mismatch-zero-residue',
    '10-reject-302-redirect-to-unwhitelisted-domain',
    '11-reject-non-https-untrusted-url-in-manifest',
    '12-reject-empty-and-oversized-content-length-installer',
    '13-authenticode-reject-unsigned-installer',
    '14-authenticode-reject-wrong-signer-thumbprint',
    '15-authenticode-accept-pinned-signer-installer',
    '16-reject-oversized-content-length-over-4gib',
    '17-reject-manifest-missing-required-fields-and-version-revision',
    '18-live-launch-pinned-signed-dummy-and-wait-cleanup',
    '19-redirect-relative-query-preserves-path',
    '20-cancel-inflight-slow-manifest-and-stalled-download',
    '21-decline-confirmation-skips-download-zero-residue',
    '22-fast-fallback-on-slow-primary-header-and-low-speed-stream',
    '23-prefer-github-mirror-order-before-domestic'
)
$testByName = @{}
foreach ($item in @($tests)) {
    $testByName[[string]$item.name] = $item
}
$missingOrFailed = @($requiredTests | Where-Object {
    -not $testByName.ContainsKey($_) -or -not [bool]$testByName[$_].passed -or [bool]$testByName[$_].skipped
})
if ($summary.failed -gt 0 -or $summary.skipped -gt 0 -or $summary.passed -lt $requiredTests.Count -or $missingOrFailed.Count -gt 0) {
    throw "Online setup end-to-end verification failed (passed=$($summary.passed), failed=$($summary.failed), skipped=$($summary.skipped), missing=$($missingOrFailed -join ',')); see $ResultsPath"
}
