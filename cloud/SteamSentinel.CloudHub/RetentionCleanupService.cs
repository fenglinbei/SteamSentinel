using Microsoft.Extensions.Options;

namespace SteamSentinel.CloudHub;

/// <summary>后台定时清理过期工单、加密样本、残留临时文件和匿名脉冲日志。</summary>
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
            var (deletedTickets, deletedPulse, deletedSamples, deletedSampleTemps) = _service.PurgeExpiredArtifacts();
            if (deletedTickets > 0 || deletedPulse > 0 || deletedSamples > 0 || deletedSampleTemps > 0)
            {
                _logger.LogInformation(
                    "已清理过期工单 {DeletedTickets} 份，脉冲日志 {DeletedPulse} 份，样本 {DeletedSamples} 份，样本临时文件 {DeletedSampleTemps} 份。",
                    deletedTickets,
                    deletedPulse,
                    deletedSamples,
                    deletedSampleTemps);
            }
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "执行数据留存清理周期时发生异常。");
        }
    }
}
