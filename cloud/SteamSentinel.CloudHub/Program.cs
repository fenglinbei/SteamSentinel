using System.Net;
using Microsoft.Net.Http.Headers;
using SteamSentinel.CloudHub;

WebApplicationBuilder builder = WebApplication.CreateBuilder(args);

// 确保客户端原始 IP 绝不进入 ASP.NET Core 默认请求日志
builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);
builder.Logging.AddFilter("Microsoft.Hosting.Lifetime", LogLevel.Information);

builder.Services.Configure<CloudHubOptions>(builder.Configuration.GetSection("CloudHub"));
builder.Services.PostConfigure<CloudHubOptions>(options =>
{
    string? envRoot = Environment.GetEnvironmentVariable("CLOUDHUB_DATA_ROOT");
    if (!string.IsNullOrWhiteSpace(envRoot))
    {
        options.DataRoot = envRoot;
    }
});

builder.Services.AddSingleton<CloudHubService>();
builder.Services.AddHostedService<RetentionCleanupService>();

builder.WebHost.ConfigureKestrel(serverOptions =>
{
    serverOptions.AddServerHeader = false;
    serverOptions.Limits.MaxRequestBodySize = CloudHubService.MaxTicketBodyBytes;
});

string? configuredUrls = builder.Configuration["urls"] ?? Environment.GetEnvironmentVariable("ASPNETCORE_URLS");
if (string.IsNullOrWhiteSpace(configuredUrls))
{
    builder.WebHost.UseUrls("http://127.0.0.1:19520");
}

WebApplication app = builder.Build();

// 触发目录与密钥初始化
_ = app.Services.GetRequiredService<CloudHubService>();

// 所有 /admin* 请求硬校验仅允许纯本机回环直连且不带反代转发头
app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/admin", StringComparison.OrdinalIgnoreCase))
    {
        IPAddress? remoteIp = context.Connection.RemoteIpAddress;
        if (remoteIp is null ||
            !IPAddress.IsLoopback(remoteIp) ||
            context.Request.Headers.ContainsKey("X-Real-IP") ||
            context.Request.Headers.ContainsKey("X-Forwarded-For") ||
            context.Request.Headers.ContainsKey("Forwarded"))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }
    }

    await next();
});

app.MapGet("/v1/health", (CloudHubService service) =>
    Results.Ok(new
    {
        status = "ok",
        latestRuleVersion = service.GetLatestRuleVersion(),
        utcNow = DateTimeOffset.UtcNow
    }));

app.MapGet("/v1/updates/manifest.sjson", (HttpContext context, CloudHubService service) =>
{
    (bool exists, byte[]? bytes, string? etag) = service.TryReadManifest();
    if (!exists || bytes is null || etag is null)
    {
        return Results.NotFound();
    }

    context.Response.Headers[HeaderNames.ETag] = etag;
    context.Response.Headers[HeaderNames.CacheControl] = "public, max-age=60, must-revalidate";
    if (CloudHubService.MatchesIfNoneMatch(context.Request.Headers.IfNoneMatch.ToString(), etag))
    {
        return Results.StatusCode(StatusCodes.Status304NotModified);
    }

    return Results.File(bytes, "application/json; charset=utf-8");
});

app.MapGet("/v1/updates/rules/{*fileName}", (string? fileName, HttpContext context, CloudHubService service) =>
{
    (bool validName, bool exists, byte[]? bytes, string? etag) = service.TryReadRuleFile(fileName);
    if (!validName)
    {
        return Results.BadRequest(new { error = "invalid_rule_file_name" });
    }

    if (!exists || bytes is null || etag is null)
    {
        return Results.NotFound();
    }

    context.Response.Headers[HeaderNames.ETag] = etag;
    context.Response.Headers[HeaderNames.CacheControl] = "public, max-age=300, must-revalidate";
    if (CloudHubService.MatchesIfNoneMatch(context.Request.Headers.IfNoneMatch.ToString(), etag))
    {
        return Results.StatusCode(StatusCodes.Status304NotModified);
    }

    return Results.File(bytes, "application/octet-stream");
});

app.MapGet("/v1/tickets/challenge", (CloudHubService service) =>
{
    (string challenge, int difficultyBits, DateTimeOffset expiresAtUtc) = service.IssueChallenge();
    return Results.Ok(new
    {
        challenge,
        difficultyBits,
        expiresAtUtc
    });
});

app.MapPost("/v1/tickets", async (HttpContext context, CloudHubService service, CancellationToken cancellationToken) =>
{
    (byte[]? body, bool tooLarge) = await CloudHubService.ReadBoundedBodyAsync(
        context.Request,
        CloudHubService.MaxTicketBodyBytes,
        cancellationToken);
    if (tooLarge || body is null)
    {
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }

    IPAddress clientIp = CloudHubService.ResolveClientIp(context);
    TicketSubmitResult result = service.SubmitTicket(body, clientIp);
    return result.StatusCode switch
    {
        201 => Results.Json(new
        {
            ticketCode = result.TicketCode,
            expiresInDays = result.ExpiresInDays
        }, statusCode: StatusCodes.Status201Created),
        429 => WriteRateLimited(context, result.RetryAfterSeconds, result.ErrorCode!),
        _ => Results.BadRequest(new { error = result.ErrorCode })
    };
});

app.MapPost("/v1/pulse", async (HttpContext context, CloudHubService service, CancellationToken cancellationToken) =>
{
    (byte[]? body, bool tooLarge) = await CloudHubService.ReadBoundedBodyAsync(
        context.Request,
        CloudHubService.MaxPulseBodyBytes,
        cancellationToken);
    if (tooLarge || body is null)
    {
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
    }

    IPAddress clientIp = CloudHubService.ResolveClientIp(context);
    PulseSubmitResult result = service.SubmitPulse(body, clientIp);
    return result.StatusCode switch
    {
        202 => Results.Accepted(value: new { status = "accepted" }),
        429 => WriteRateLimited(context, result.RetryAfterSeconds, result.ErrorCode!),
        _ => Results.BadRequest(new { error = result.ErrorCode })
    };
});

RouteGroupBuilder adminGroup = app.MapGroup("/admin/v1")
    .AddEndpointFilter(async (filterContext, next) =>
    {
        HttpContext http = filterContext.HttpContext;
        IPAddress? remoteIp = http.Connection.RemoteIpAddress;
        if (remoteIp is null ||
            !IPAddress.IsLoopback(remoteIp) ||
            http.Request.Headers.ContainsKey("X-Real-IP") ||
            http.Request.Headers.ContainsKey("X-Forwarded-For") ||
            http.Request.Headers.ContainsKey("Forwarded"))
        {
            return Results.NotFound();
        }

        return await next(filterContext);
    });

adminGroup.MapGet("/tickets/{code}", (string code, CloudHubService service) =>
{
    (bool validCode, bool exists, byte[]? jsonBytes) = service.TryReadTicket(code);
    if (!validCode)
    {
        return Results.BadRequest(new { error = "invalid_ticket_code" });
    }

    if (!exists || jsonBytes is null)
    {
        return Results.NotFound();
    }

    return Results.File(jsonBytes, "application/json; charset=utf-8");
});

adminGroup.MapDelete("/tickets/{code}", (string code, CloudHubService service) =>
{
    (bool validCode, bool deleted, string? normalizedCode) = service.TryDeleteTicket(code);
    if (!validCode)
    {
        return Results.BadRequest(new { error = "invalid_ticket_code" });
    }

    if (!deleted)
    {
        return Results.NotFound();
    }

    return Results.Ok(new { deleted = true, ticketCode = normalizedCode });
});

adminGroup.MapGet("/pulse/summary", (int? days, CloudHubService service) =>
{
    int effectiveDays = days ?? 7;
    if (effectiveDays is < 1 or > 30)
    {
        return Results.BadRequest(new { error = "invalid_days_range" });
    }

    return Results.Ok(service.BuildPulseSummary(effectiveDays));
});

app.Run();

static IResult WriteRateLimited(HttpContext context, int retryAfterSeconds, string errorCode)
{
    context.Response.Headers[HeaderNames.RetryAfter] = Math.Max(1, retryAfterSeconds).ToString();
    return Results.Json(new { error = errorCode }, statusCode: StatusCodes.Status429TooManyRequests);
}
