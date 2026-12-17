using System.Buffers;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App.Services;

/// <summary>单实例 IPC 支持的控制命令类型。</summary>
public enum SingleInstanceCommandKind
{
    Show = 0,
    Inspect = 1
}

/// <summary>通过受限命名管道转发给已有实例的控制命令载荷。</summary>
public sealed record SingleInstanceCommand(
    [property: JsonPropertyName("command")]
    [property: JsonConverter(typeof(JsonStringEnumConverter<SingleInstanceCommandKind>))]
    SingleInstanceCommandKind Command,
    [property: JsonPropertyName("targetPath")]
    string? TargetPath = null);

/// <summary>
/// 单实例互斥体与仅当前用户 SID 可访问的命名管道控制通道。
/// 负责避免重复拉起常驻托盘进程，并将 `--tray` / `--inspect` 等启动意图安全转发给主实例。
/// </summary>
internal sealed class SingleInstanceIpc : IDisposable, IAsyncDisposable
{
    /// <summary>单条 UTF-8 JSON 消息最大允许字节数（8 KiB）。</summary>
    public const int MaximumMessageBytes = 8 * 1024;

    /// <summary>默认单实例转发与读取超时（2 秒）。</summary>
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(2);

    private const uint ProcessQueryLimitedInformation = 0x1000;
    private const uint TokenQuery = 0x0008;
    private const int TokenUserClass = 1;

    private static readonly UTF8Encoding StrictUtf8NoBom = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly JsonSerializerOptions WireJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = false,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        MaxDepth = 4
    };

    private readonly object _sync = new();
    private readonly Func<SafePipeHandle, bool> _clientIdentityVerifier;
    private Mutex? _mutex;
    private bool _ownsMutex;
    private CancellationTokenSource? _serverCts;
    private Task? _serverTask;
    private bool _disposed;

    /// <summary>构造单实例 IPC 协调器。</summary>
    /// <param name="mutexName">可选自定义命名互斥体名称（默认绑定当前用户 SID 哈希）。</param>
    /// <param name="pipeName">可选自定义命名管道名称（默认绑定当前用户 SID 哈希）。</param>
    public SingleInstanceIpc(string? mutexName = null, string? pipeName = null)
        : this(mutexName, pipeName, clientIdentityVerifier: null)
    {
    }

    /// <summary>构造支持注入客户端身份核验委托的单实例 IPC 协调器。</summary>
    /// <param name="mutexName">可选自定义命名互斥体名称（默认绑定当前用户 SID 哈希）。</param>
    /// <param name="pipeName">可选自定义命名管道名称（默认绑定当前用户 SID 哈希）。</param>
    /// <param name="clientIdentityVerifier">可选客户端管道对端身份核验委托；为空时默认执行内核同 Session 与 TokenUser SID 校验。</param>
    internal SingleInstanceIpc(
        string? mutexName,
        string? pipeName,
        Func<SafePipeHandle, bool>? clientIdentityVerifier)
    {
        string userHash = ComputeCurrentUserSidHash();
        MutexName = string.IsNullOrWhiteSpace(mutexName) ? $"Local\\SteamSentinel.Instance.{userHash}" : mutexName.Trim();
        PipeName = string.IsNullOrWhiteSpace(pipeName) ? $"SteamSentinel.Ipc.{userHash}" : pipeName.Trim();
        _clientIdentityVerifier = clientIdentityVerifier ?? (h => VerifyPeerIdentity(h, isServerPeer: false));
    }

    /// <summary>当前实例使用的命名互斥体名称。</summary>
    public string MutexName { get; }

    /// <summary>当前实例使用的命名管道名称。</summary>
    public string PipeName { get; }

    /// <summary>当前实例是否已持有主实例互斥体。</summary>
    public bool IsPrimaryOwner
    {
        get
        {
            lock (_sync)
            {
                return _ownsMutex;
            }
        }
    }

    /// <summary>尝试抢占主实例互斥体；若已有实例运行则返回 false。</summary>
    public bool TryAcquirePrimary()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        lock (_sync)
        {
            if (_ownsMutex)
            {
                return true;
            }

            Mutex candidate = new(initiallyOwned: true, MutexName, out bool createdNew);
            if (!createdNew)
            {
                candidate.Dispose();
                return false;
            }

            _mutex = candidate;
            _ownsMutex = true;
            return true;
        }
    }

    /// <summary>启动仅当前登录用户 SID 拥有完全控制权的命名管道控制服务端。</summary>
    public void StartServer(Action<SingleInstanceCommand> onCommand)
    {
        ArgumentNullException.ThrowIfNull(onCommand);
        StartServer(command =>
        {
            onCommand(command);
            return Task.CompletedTask;
        });
    }

    /// <summary>启动异步命名管道控制服务端，接收单行受限 JSON 命令。</summary>
    public void StartServer(Func<SingleInstanceCommand, Task> onCommand)
    {
        ArgumentNullException.ThrowIfNull(onCommand);
        ObjectDisposedException.ThrowIf(_disposed, this);

        lock (_sync)
        {
            if (_serverTask is not null)
            {
                throw new InvalidOperationException("单实例 IPC 服务端已在运行中。");
            }

            _serverCts = new CancellationTokenSource();
            _serverTask = AcceptLoopAsync(onCommand, _serverCts.Token);
        }
    }

    /// <summary>将控制命令发送至正在运行的同用户主实例命名管道，默认 2 秒超时。</summary>
    public Task<bool> TryForwardToRunningInstanceAsync(
        SingleInstanceCommand command,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        TryForwardToRunningInstanceAsync(command, PipeName, timeout, cancellationToken);

    /// <summary>向指定命名管道转发控制命令；发送并获服务端确认读取后返回 true，超时或失败返回 false。</summary>
    public static Task<bool> TryForwardToRunningInstanceAsync(
        SingleInstanceCommand command,
        string? pipeName = null,
        TimeSpan? timeout = null,
        CancellationToken cancellationToken = default) =>
        TryForwardToRunningInstanceAsync(command, pipeName, timeout, verifyServerIdentity: null, cancellationToken);

    /// <summary>向指定命名管道转发控制命令，并支持注入服务端身份核验委托。</summary>
    internal static async Task<bool> TryForwardToRunningInstanceAsync(
        SingleInstanceCommand command,
        string? pipeName,
        TimeSpan? timeout,
        Func<SafePipeHandle, bool>? verifyServerIdentity,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(command);
        byte[] framedPayload = SerializeWireCommand(command);

        string targetPipe = string.IsNullOrWhiteSpace(pipeName)
            ? $"SteamSentinel.Ipc.{ComputeCurrentUserSidHash()}"
            : pipeName.Trim();

        TimeSpan effectiveTimeout = timeout ?? DefaultTimeout;
        if (effectiveTimeout <= TimeSpan.Zero)
        {
            effectiveTimeout = DefaultTimeout;
        }

        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(effectiveTimeout);

        try
        {
            await using NamedPipeClientStream client = new(
                ".",
                targetPipe,
                PipeDirection.InOut,
                PipeOptions.Asynchronous);

            await client.ConnectAsync(timeoutCts.Token).ConfigureAwait(false);

            Func<SafePipeHandle, bool> verifier = verifyServerIdentity ?? (h => VerifyPeerIdentity(h, isServerPeer: true));
            if (!verifier(client.SafePipeHandle))
            {
                return false;
            }

            await client.WriteAsync(framedPayload, timeoutCts.Token).ConfigureAwait(false);
            await client.FlushAsync(timeoutCts.Token).ConfigureAwait(false);

            // 等待服务端读完并回写确认字节 0x06；若服务端校验失败直接断开则返回 false。
            byte[] ackBuffer = new byte[1];
            int ackRead = await client.ReadAsync(ackBuffer, timeoutCts.Token).ConfigureAwait(false);
            return ackRead == 1 && ackBuffer[0] == 0x06;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    /// <summary>构建仅授予当前登录用户 SID 完全控制权的命名管道安全描述符。</summary>
    internal static PipeSecurity BuildCurrentUserOnlyPipeSecurity()
    {
        PipeSecurity security = new();
        using WindowsIdentity current = WindowsIdentity.GetCurrent();
        SecurityIdentifier userSid = current.User
            ?? throw new InvalidOperationException("无法获取当前登录用户的安全标识符（SID）。");

        // 在 Elevated 管理员令牌下内核 TokenOwner 为 BUILTIN\Administrators，设定 userSid 为所有者会导致 PipeOptions.CurrentUserOnly 触发 UnauthorizedAccessException；
        // 故改用内核默认所有者 + 受保护单 SID 白名单 DACL + 双方内核级同 Session/同 TokenUser SID 核验。
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new PipeAccessRule(userSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        return security;
    }

    /// <summary>校验管道对端进程 PID、会话 ID 与用户 SID 是否均有效且与当前实例匹配。</summary>
    internal static bool IsPeerIdentityAllowed(
        uint peerPid,
        uint currentSessionId,
        string expectedUserSid,
        uint? peerSessionId,
        string? peerUserSid)
    {
        return peerPid != 0 &&
               !string.IsNullOrWhiteSpace(expectedUserSid) &&
               peerSessionId.HasValue &&
               peerSessionId.Value == currentSessionId &&
               !string.IsNullOrWhiteSpace(peerUserSid) &&
               peerUserSid.Equals(expectedUserSid, StringComparison.OrdinalIgnoreCase);
    }

    internal static byte[] SerializeWireCommand(SingleInstanceCommand command)
    {
        if (!Enum.IsDefined(command.Command))
        {
            throw new InvalidDataException(DisplayText.Get("V050.Guard.IpcInvalidCommand"));
        }

        if (command.Command == SingleInstanceCommandKind.Inspect &&
            !TryValidateInspectTargetPath(command.TargetPath, out _))
        {
            throw new InvalidDataException(DisplayText.Get("V050.Guard.IpcInvalidCommand"));
        }

        string json = JsonSerializer.Serialize(command, WireJsonOptions);
        if (json.IndexOfAny(['\r', '\n']) >= 0)
        {
            throw new InvalidDataException(DisplayText.Get("V050.Guard.IpcInvalidCommand"));
        }

        byte[] lineBytes = StrictUtf8NoBom.GetBytes(json + "\n");
        if (lineBytes.Length > MaximumMessageBytes)
        {
            throw new InvalidDataException(DisplayText.Format("V050.Guard.IpcPayloadTooLarge", MaximumMessageBytes / 1024));
        }

        return lineBytes;
    }

    internal static bool TryParseValidatedCommand(ReadOnlySpan<byte> utf8Line, out SingleInstanceCommand? command)
    {
        command = null;
        if (utf8Line.IsEmpty || utf8Line.Length > MaximumMessageBytes)
        {
            return false;
        }

        try
        {
            string text = StrictUtf8NoBom.GetString(utf8Line);
            if (string.IsNullOrWhiteSpace(text) || text.IndexOfAny(['\r', '\n', '\0']) >= 0)
            {
                return false;
            }

            if (!HasUniqueJsonProperties(utf8Line))
            {
                return false;
            }

            SingleInstanceCommand? parsed = JsonSerializer.Deserialize<SingleInstanceCommand>(utf8Line, WireJsonOptions);
            if (parsed is null || !Enum.IsDefined(parsed.Command))
            {
                return false;
            }

            if (parsed.Command == SingleInstanceCommandKind.Show)
            {
                command = new SingleInstanceCommand(SingleInstanceCommandKind.Show, null);
                return true;
            }

            if (parsed.Command == SingleInstanceCommandKind.Inspect &&
                TryValidateInspectTargetPath(parsed.TargetPath, out string safeFullPath))
            {
                command = new SingleInstanceCommand(SingleInstanceCommandKind.Inspect, safeFullPath);
                return true;
            }

            return false;
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException)
        {
            return false;
        }
    }

    internal static bool TryValidateInspectTargetPath(string? rawTargetPath, out string fullPath)
    {
        fullPath = string.Empty;
        if (string.IsNullOrWhiteSpace(rawTargetPath) ||
            rawTargetPath.Length > 4096 ||
            rawTargetPath.Any(char.IsControl))
        {
            return false;
        }

        if (!Path.IsPathFullyQualified(rawTargetPath) ||
            rawTargetPath.StartsWith(@"\\", StringComparison.Ordinal) ||
            !ContentDiscovery.IsLocalSafePath(rawTargetPath) ||
            Validation.ContainsReparsePoint(rawTargetPath))
        {
            return false;
        }

        try
        {
            string resolved = Path.GetFullPath(rawTargetPath);
            if (!ContentDiscovery.IsLocalSafePath(resolved) || Validation.ContainsReparsePoint(resolved))
            {
                return false;
            }

            fullPath = resolved;
            return true;
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private async Task AcceptLoopAsync(Func<SingleInstanceCommand, Task> onCommand, CancellationToken cancellationToken)
    {
        PipeSecurity pipeSecurity = BuildCurrentUserOnlyPipeSecurity();
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? server = null;
            try
            {
                server = NamedPipeServerStreamAcl.Create(
                    PipeName,
                    PipeDirection.InOut,
                    maxNumberOfServerInstances: 4,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    inBufferSize: MaximumMessageBytes,
                    outBufferSize: 256,
                    pipeSecurity);

                await server.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                NamedPipeServerStream accepted = server;
                server = null;

                _ = Task.Run(() => HandleClientAsync(accepted, onCommand, _clientIdentityVerifier, cancellationToken), CancellationToken.None);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // 短暂等待避免异常时紧循环空转
                try { await Task.Delay(50, cancellationToken).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
            finally
            {
                server?.Dispose();
            }
        }
    }

    private static async Task HandleClientAsync(
        NamedPipeServerStream pipe,
        Func<SingleInstanceCommand, Task> onCommand,
        Func<SafePipeHandle, bool> clientIdentityVerifier,
        CancellationToken serverToken)
    {
        try
        {
            using (pipe)
            {
                if (!clientIdentityVerifier(pipe.SafePipeHandle))
                {
                    try
                    {
                        if (pipe.IsConnected)
                        {
                            pipe.Disconnect();
                        }
                    }
                    catch
                    {
                    }

                    return;
                }

                using CancellationTokenSource readCts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
                readCts.CancelAfter(DefaultTimeout);

                byte[]? lineBytes = await ReadBoundedLineAsync(pipe, MaximumMessageBytes, readCts.Token).ConfigureAwait(false);
                if (lineBytes is not null && TryParseValidatedCommand(lineBytes, out SingleInstanceCommand? command) && command is not null)
                {
                    try
                    {
                        await onCommand(command).ConfigureAwait(false);
                    }
                    catch
                    {
                        // 回调异常不得中断服务端后续监听
                    }
                }

                try
                {
                    await pipe.WriteAsync(new byte[] { 0x06 }, readCts.Token).ConfigureAwait(false);
                    await pipe.FlushAsync(readCts.Token).ConfigureAwait(false);
                }
                catch
                {
                    // 单向客户端若已提前断开则静默忽略
                }

                try
                {
                    if (pipe.IsConnected)
                    {
                        pipe.Disconnect();
                    }
                }
                catch
                {
                }
            }
        }
        catch
        {
        }
    }

    private static async Task<byte[]?> ReadBoundedLineAsync(Stream stream, int maximumBytes, CancellationToken cancellationToken)
    {
        byte[] buffer = ArrayPool<byte>.Shared.Rent(maximumBytes + 1);
        try
        {
            int total = 0;
            bool sawNewline = false;
            while (total <= maximumBytes)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(total, maximumBytes + 1 - total), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                int newlineIndex = Array.IndexOf(buffer, (byte)'\n', total, read);
                if (newlineIndex >= 0)
                {
                    // 单行协议拒绝换行符之后仍附带多余字节
                    if (newlineIndex + 1 < total + read)
                    {
                        return null;
                    }

                    total = newlineIndex;
                    sawNewline = true;
                    break;
                }

                total += read;
                if (total > maximumBytes)
                {
                    return null;
                }
            }

            if (total == 0 && !sawNewline)
            {
                return null;
            }

            if (total > 0 && buffer[total - 1] == (byte)'\r')
            {
                total--;
            }

            if (total is <= 0 or > MaximumMessageBytes)
            {
                return null;
            }

            return buffer.AsSpan(0, total).ToArray();
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }
    }

    private static bool HasUniqueJsonProperties(ReadOnlySpan<byte> utf8Bytes)
    {
        using JsonDocument doc = JsonDocument.Parse(
            utf8Bytes.ToArray(),
            new JsonDocumentOptions
            {
                MaxDepth = 4,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow
            });

        if (doc.RootElement.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        HashSet<string> names = new(StringComparer.OrdinalIgnoreCase);
        foreach (JsonProperty property in doc.RootElement.EnumerateObject())
        {
            if (!names.Add(property.Name))
            {
                return false;
            }
        }

        return true;
    }

    private static string ComputeCurrentUserSidHash()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        string rawIdentity = identity.User?.Value ?? Environment.UserName;
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(rawIdentity));
        return Convert.ToHexString(digest)[..16].ToLowerInvariant();
    }

    /// <summary>通过内核 API 核验命名管道对端进程是否同处当前登录用户 SID 与同一 Windows 会话。</summary>
    private static bool VerifyPeerIdentity(SafePipeHandle pipeHandle, bool isServerPeer)
    {
        if (pipeHandle is null || pipeHandle.IsInvalid || pipeHandle.IsClosed)
        {
            return false;
        }

        uint peerPid;
        bool gotPeerPid = isServerPeer
            ? GetNamedPipeServerProcessId(pipeHandle, out peerPid)
            : GetNamedPipeClientProcessId(pipeHandle, out peerPid);
        if (!gotPeerPid || peerPid == 0)
        {
            return false;
        }

        if (!ProcessIdToSessionId((uint)Environment.ProcessId, out uint currentSessionId))
        {
            return false;
        }

        uint? peerSessionId = ProcessIdToSessionId(peerPid, out uint resolvedPeerSessionId)
            ? resolvedPeerSessionId
            : null;
        if (!peerSessionId.HasValue)
        {
            return false;
        }

        using WindowsIdentity currentIdentity = WindowsIdentity.GetCurrent();
        string? expectedUserSid = currentIdentity.User?.Value;
        if (string.IsNullOrWhiteSpace(expectedUserSid))
        {
            return false;
        }

        using SafeProcessHandle process = OpenProcess(ProcessQueryLimitedInformation, false, peerPid);
        if (process.IsInvalid)
        {
            return false;
        }

        string? peerUserSid = TryReadProcessUserSid(process);
        return IsPeerIdentityAllowed(peerPid, currentSessionId, expectedUserSid, peerSessionId, peerUserSid);
    }

    /// <summary>从进程令牌读取 TokenUser 用户 SID。</summary>
    private static string? TryReadProcessUserSid(SafeProcessHandle process)
    {
        bool opened = OpenProcessToken(process, TokenQuery, out SafeAccessTokenHandle token);
        using (token)
        {
            if (!opened || token.IsInvalid)
            {
                return null;
            }

            _ = GetTokenInformation(token, TokenUserClass, IntPtr.Zero, 0, out uint needed);
            if (needed == 0 || needed > 4096)
            {
                return null;
            }

            IntPtr buffer = Marshal.AllocHGlobal((int)needed);
            try
            {
                if (!GetTokenInformation(token, TokenUserClass, buffer, needed, out _))
                {
                    return null;
                }

                IntPtr sidPtr = Marshal.ReadIntPtr(buffer);
                return sidPtr == IntPtr.Zero ? null : new SecurityIdentifier(sidPtr).Value;
            }
            catch
            {
                return null;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle Pipe, out uint ServerProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle Pipe, out uint ClientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(
        SafeProcessHandle ProcessHandle,
        uint DesiredAccess,
        out SafeAccessTokenHandle TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle TokenHandle,
        int TokenInformationClass,
        IntPtr TokenInformation,
        uint TokenInformationLength,
        out uint ReturnLength);

    public void Dispose()
    {
        CancellationTokenSource? cts;
        Task? serverTask;
        Mutex? mutex;
        bool ownsMutex;

        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            cts = _serverCts;
            serverTask = _serverTask;
            mutex = _mutex;
            ownsMutex = _ownsMutex;
            _serverCts = null;
            _serverTask = null;
            _mutex = null;
            _ownsMutex = false;
        }

        try { cts?.Cancel(); } catch { }
        if (serverTask is not null)
        {
            try { serverTask.Wait(TimeSpan.FromSeconds(1)); } catch { }
        }

        cts?.Dispose();
        if (mutex is not null)
        {
            if (ownsMutex)
            {
                try { mutex.ReleaseMutex(); } catch { }
            }

            mutex.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        CancellationTokenSource? cts;
        Task? serverTask;
        Mutex? mutex;
        bool ownsMutex;

        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            cts = _serverCts;
            serverTask = _serverTask;
            mutex = _mutex;
            ownsMutex = _ownsMutex;
            _serverCts = null;
            _serverTask = null;
            _mutex = null;
            _ownsMutex = false;
        }

        try { cts?.Cancel(); } catch { }
        if (serverTask is not null)
        {
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
        }

        cts?.Dispose();
        if (mutex is not null)
        {
            if (ownsMutex)
            {
                try { mutex.ReleaseMutex(); } catch { }
            }

            mutex.Dispose();
        }
    }
}
