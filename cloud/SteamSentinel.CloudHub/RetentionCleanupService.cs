using Microsoft.Extensions.Options;

namespace SteamSentinel.CloudHub;

/// <summary>后台定时清理过期工单（14天）与历史匿名脉冲文件（30天）。</summary>
public sealed class RetentionCleanupService : BackgroundService
{
    private readonly CloudHubService _service;
    private readonly CloudHubOptions _options;
    private readonly ILogger<RetentionCleanupService> _logger;

    public RetentionCleanupService(
        CloudHubService service,
        IOptions<CloudHubOptions> options,
        ILogger<RetentionCleanupService> logger)
    {
        _service = service;
        _options = options.Value;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        int intervalMinutes = Math.Clamp(_options.CleanupIntervalMinutes, 1, 1440);
        RunSweep();

        using PeriodicTimer timer = new(TimeSpan.FromMinutes(intervalMinutes));
        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            RunSweep();
        }
    }

    private void RunSweep()
    {
        try
        {
            (int deletedTickets, int deletedPulse) = _service.PurgeExpiredArtifacts();
            if (deletedTickets > 0 || deletedPulse > 0)
            {
                _logger.LogInformation(
                    "已清理过期数据：工单 {DeletedTickets} 份，脉冲日志 {DeletedPulse} 份。",
                    deletedTickets,
                    deletedPulse);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "执行数据留存清理周期时发生异常。");
        }
    }
}
