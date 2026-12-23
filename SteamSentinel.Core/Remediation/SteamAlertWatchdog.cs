namespace SteamSentinel.Core.Remediation;

/// <summary>Reviewed byte identities, not names or a user supplied report, identify this family.</summary>
public static class SteamAlertWatchdog
{
    public const string ScriptHostKind = "SteamAlertScriptHost";
    public const string WatchdogRole = "STEAMALERT-WATCHDOG";
    public const string UpdaterRole = "STEAMALERT-UPDATER";
    public const string LauncherRole = "STEAMALERT-LAUNCHER";
    public const string PayloadRole = "STEAMALERT-RESIDENT";
    public const string LoaderRole = "STEAMALERT-MOD-LOADER";

    public const string WatchdogHash = "94FCA6D53A1D7DF49E0AAA6C8388950B1527DF7439969FE3F16FB64832E12699";
    public const string UpdaterHash = "35233E36BF0F03B4CEA2F2DCD296E927CCD014F35ACCB126D2BAF9861D49BBA8";
    public const string LauncherHash = "3CFBC8C910FB4F24E88380948655873486DD3D0A505F451816FD9A50C362940F";
    public const string ResidentHash = "54799E1B7B90961F29284226210CD6029CAB87EC82635B3FB7AB99D0BDB72FE2";
    public const string WatchdogResourceHash = "4D68A9C6F0C2802339BC572CF3E4EFF0462C01D1E894CFF9E8B578F9C2736FFF";
    public const string UpdaterResourceHash = "0EC69EF47D19F52DA69B88FCA57191F5323D3CFD7DE9F3A933313A44EA090150";
    public const string LauncherResourceHash = "DFD442A5B61AF0607A94F5E2AEFF69E8F68F3B89264C424A91BFEA6D2184FD4B";
    public const string DeskMateWatchdogHash = "C539EB8BBCEFF7C58B8F42F5F81D55F4BF9569361ED023DABA6D2A64DC8A3817";
    public const string DeskMateWatchdogNoBomHash = "CA8C0D8722793F841CDDD9CE94973D3AB67C73A0CD38D0C488A917C9991DF541";
    public const string DeskMateWatchdog20261213Hash = "6DF3B37FEF13B3178EB941A428DB2089C8A90AE42BEA6ED22E55327D6444F850";
    public const string DeskMateWatchdog20261213NoBomHash = "A9D71FC248A1264F05CCDCBDB97D5A6957CB6FB5D45BA508AF05F54945551800";
    public const string DeskMateResidentHash = "9E97E5464CC047C7E99620C577C676331213F9536CD2E8D6B09B99D52752E05F";
    public const string DeskMateResident20261213Hash = "11A80486B230171222159F4DC2F802F0AD839BE3CCD4F9692E227975E05960BD";
    public const string LnkSetupHash = "260D4B8024BF847DDC12AEF30030CC8631E0BBB977E06911870B6323A6A3DE41";
    public const string IfeoSetupHash = "93782B92BD3DDE097CDCAAABD4F4BF4118151A0989E4500B1855784951B0E0BA";
    public const string IfeoLoaderHash = "E72629FEDDC97E6CD145FC5D6788E43E548BD60F0768B43BC05E80B30E722F8C";
    public const string RimWorldModLoader20261203Hash = "A75A6F906859059EED9E34B5CD3651483A983257C06D9DA1FF3B7D94BC25BF67";
    public const string ApplicationFrameHost20261203Hash = "9D5380FAAC3D4AC7F8F4FD4FDBB7409645F8BD8699448F7790E9D6E406EDA901";

    private static readonly IReadOnlyDictionary<string, string> Roles = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        [WatchdogHash] = WatchdogRole,
        [UpdaterHash] = UpdaterRole,
        [LauncherHash] = LauncherRole,
        [WatchdogResourceHash] = WatchdogRole,
        [UpdaterResourceHash] = UpdaterRole,
        [LauncherResourceHash] = LauncherRole,
        [DeskMateWatchdogHash] = WatchdogRole,
        [DeskMateWatchdogNoBomHash] = WatchdogRole,
        [DeskMateWatchdog20261213Hash] = WatchdogRole,
        [DeskMateWatchdog20261213NoBomHash] = WatchdogRole,
        [ResidentHash] = PayloadRole,
        [DeskMateResidentHash] = PayloadRole,
        [DeskMateResident20261213Hash] = PayloadRole,
        [LnkSetupHash] = PayloadRole,
        [IfeoSetupHash] = PayloadRole,
        [IfeoLoaderHash] = PayloadRole,
        [ApplicationFrameHost20261203Hash] = PayloadRole,
        [RimWorldModLoader20261203Hash] = LoaderRole,
        ["86E0D69C3F7A0B376D88BFDF9DBEFDDA314541A8389FB66E399E4DD2A06C290B"] = PayloadRole,
        ["20510416665705F7D3B55DE60F22B6072295B8A5BFB51139FE972E916B53F272"] = LoaderRole
    };

    public static string? RoleForHash(string? hash) => hash is not null && Roles.TryGetValue(hash, out string? role) ? role : null;
    public static bool IsScriptHash(string? hash) => RoleForHash(hash) is WatchdogRole or UpdaterRole or LauncherRole;
    public static bool IsFamilyHash(string? hash) => RoleForHash(hash) is not null;
}
