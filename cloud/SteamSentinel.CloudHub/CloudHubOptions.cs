namespace SteamSentinel.CloudHub;

/// <summary>CloudHub 服务端运行配置选项。</summary>
public sealed class CloudHubOptions
{
    public const string DefaultDataRoot = "/var/lib/steamsentinel-cloudhub";

    public string DataRoot { get; set; } = DefaultDataRoot;

    public int ChallengeDifficultyBits { get; set; } = 18;

    public int ChallengeLifetimeMinutes { get; set; } = 5;

    public int TicketRateLimitPerHour { get; set; } = 5;

    public int PulseRateLimitPerHour { get; set; } = 60;

    public int TicketRetentionDays { get; set; } = 14;

    public int PulseRetentionDays { get; set; } = 30;

    public int CleanupIntervalMinutes { get; set; } = 60;

    public int ReplayCacheCapacity { get; set; } = 100_000;
}
