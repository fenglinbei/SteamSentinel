using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Rules;

namespace SteamSentinel.Core.Scanning;

/// <summary>Only links observed identity/containment. Coexistence never establishes interception or a writer.</summary>
public static class TrustProxyCorrelator
{
    public const string SourceKind = "trust-proxy-diagnostics";
    public const int MaximumRelations = 16384;

    public static void Apply(ScanReport report, TrustProxyDiagnosticReport diagnostic, RuleSet? rules = null)
    {
        report.TrustProxyDiagnostics = diagnostic;
        diagnostic.Relations.Clear();
        HashSet<string> storeIds = diagnostic.CertificateStores.Select(s => s.Id).ToHashSet(StringComparer.Ordinal);
        ILookup<string, CertificateObservation> certificatesByHash = diagnostic.Certificates
            .Where(c => c.DerSha256.Length > 0).ToLookup(c => c.DerSha256, StringComparer.OrdinalIgnoreCase);
        bool truncated = false;
        bool AddRelation(DiagnosticRelation relation)
        {
            if (diagnostic.Relations.Count < MaximumRelations) { diagnostic.Relations.Add(relation); return true; }
            truncated = true;
            return false;
        }
        foreach (CertificateObservation certificate in diagnostic.Certificates)
        {
            if (storeIds.Contains(certificate.StoreObservationId))
                if (!AddRelation(new(certificate.StoreObservationId, certificate.Id, "StoreContainsCertificate", MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.01")))) break;
            foreach (string hash in certificate.ChainCertificateSha256.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                foreach (CertificateObservation member in certificatesByHash[hash].Where(c => c.Id != certificate.Id))
                    if (!AddRelation(new(certificate.Id, member.Id, "OfflineChainCertificateMatch", MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.02")))) break;
                if (truncated) break;
            }
            if (truncated) break;
        }
        foreach (IGrouping<string, CertificateObservation> duplicates in certificatesByHash)
        {
            if (truncated) break;
            CertificateObservation[] occurrences = duplicates.ToArray();
            for (int i = 1; i < occurrences.Length; i++)
                if (!AddRelation(new(occurrences[0].Id, occurrences[i].Id, "SameCertificateDer", MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.03")))) break;
        }
        if (truncated) diagnostic.Checks.Add(new()
        {
            NameText = MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.04"),
            Status = DiagnosticReadStatus.LimitReached,
            DetailText = MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.05", (MaximumRelations))
        });

        foreach (ProxyConfigurationObservation proxy in diagnostic.Proxies)
            AddCheck(diagnostic, proxy.Id, proxy.Source, proxy.Status, proxy.DetailText);
        foreach (CertificateStoreObservation store in diagnostic.CertificateStores)
            AddCheck(diagnostic, store.Id, $"{store.Scope}/{store.StoreName}", store.Status, store.DetailText);
        foreach (CertificateObservation certificate in diagnostic.Certificates.Where(c => c.ChainStatus != DiagnosticReadStatus.Complete))
            AddCheck(diagnostic, certificate.Id, MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.06"), certificate.ChainStatus, certificate.ChainDetailText);

        IEnumerable<ProxyConfigurationObservation> configured = diagnostic.Proxies.Where(p =>
            !string.IsNullOrWhiteSpace(p.AutoConfigUrl) || p.ProxyEnabled == true ||
            p.Source == "WinINetCurrentConnection" && !string.IsNullOrWhiteSpace(p.ProxyServer));
        foreach (IGrouping<string, ProxyConfigurationObservation> group in configured.GroupBy(ProxyTarget, StringComparer.Ordinal))
        {
            ProxyConfigurationObservation[] sources = group.ToArray();
            report.Findings.Add(new()
            {
                RuleId = "NETWORK-PROXY-PRESENT",
                Category = FindingCategory.Network,
                Severity = FindingSeverity.Information,
                Score = 5,
                TitleText = MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.07"),
                Target = group.Key,
                DescriptionText = MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.08"),
                EvidenceLines = sources.Select(p => MessageText.Create("Backend.Core.TrustProxyCorrelator.ProxyEvidence", p.Source, p.Scope, p.Location,
                    p.ProxyEnabled.HasValue ? (MessageText)p.ProxyEnabled.Value.ToString() : MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.09"),
                    p.ProxyServer is null ? MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.10") : p.ProxyServerText,
                    p.AutoConfigUrl is null ? MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.11") : p.AutoConfigUrlText)),
                HandlingReason = FindingHandlingReason.InsufficientEvidence,
                HandlingDetailsText = MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.12"),
                CanRemediate = false,
                IsKnownMalware = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly],
                SourceKind = SourceKind,
                DiagnosticObservationIds = sources.Select(p => p.Id).ToList()
            });
        }

        // These names are review hints, not a malware rule or permission to remove a certificate.
        foreach (IGrouping<string, CertificateObservation> group in diagnostic.Certificates.Where(HasReviewName)
            .GroupBy(c => c.DerSha256, StringComparer.OrdinalIgnoreCase))
        {
            CertificateObservation[] certificates = group.ToArray();
            report.Findings.Add(new()
            {
                RuleId = "CERTIFICATE-NAME-REVIEW",
                Category = FindingCategory.Certificate,
                Severity = FindingSeverity.Information,
                Score = 5,
                TitleText = MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.13"),
                Target = certificates[0].Subject,
                Sha256 = certificates[0].DerSha256,
                DescriptionText = MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.14"),
                EvidenceLines = certificates.Select(c => MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.15", c.Id, c.StoreObservationId, c.DerSha256, c.Subject, c.Issuer)),
                HandlingReason = FindingHandlingReason.InsufficientEvidence,
                HandlingDetailsText = MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.16"),
                CanRemediate = false,
                IsKnownMalware = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly],
                SourceKind = SourceKind,
                DiagnosticObservationIds = certificates.Select(c => c.Id).ToList()
            });
        }

        AddUnknownRootCaHints(report, diagnostic, rules);

        foreach (DiagnosticCheck check in diagnostic.Checks.Where(IsIncomplete))
        {
            report.Coverage = ScanCoverage.Partial;
            report.Findings.Add(new()
            {
                RuleId = "TRUST-PROXY-COVERAGE",
                Category = FindingCategory.Coverage,
                Severity = FindingSeverity.Information,
                TitleText = MessageText.Create("Backend.Core.TrustProxyCorrelator.Apply.17"),
                Target = check.Name,
                DescriptionText = check.DetailText,
                Evidence = check.Status.ToString(),
                HandlingReason = FindingHandlingReason.IncompleteInspection,
                HandlingDetailsText = check.DetailText,
                SourceKind = SourceKind,
                DiagnosticObservationIds = [check.ObservationId ?? check.Id]
            });
        }
    }

    public static bool IsIncomplete(DiagnosticCheck check) => check.Required &&
        check.Status is not (DiagnosticReadStatus.Complete or DiagnosticReadStatus.NotPresent);

    private static void AddCheck(TrustProxyDiagnosticReport diagnostic, string id, MessageText name, DiagnosticReadStatus status, MessageText detail)
    {
        if (!diagnostic.Checks.Any(c => c.ObservationId == id))
            diagnostic.Checks.Add(new() { ObservationId = id, NameText = name, Status = status, DetailText = detail });
    }

    private static string ProxyTarget(ProxyConfigurationObservation proxy) => !string.IsNullOrWhiteSpace(proxy.AutoConfigUrl)
        ? proxy.AutoConfigUrl : !string.IsNullOrWhiteSpace(proxy.ProxyServer) ? proxy.ProxyServer : proxy.Location;

    private static bool HasReviewName(CertificateObservation certificate) => new[] { "mitmproxy", "help.steampowered.com", "store.steampowered.com" }
        .Any(name => certificate.Subject.Contains(name, StringComparison.OrdinalIgnoreCase) || certificate.Issuer.Contains(name, StringComparison.OrdinalIgnoreCase));

    public const string UnknownRootCaRuleId = "CERTIFICATE-UNKNOWN-ROOT-CA";

    /// <summary>
    /// 常见公共根 CA / Windows 内置根证书的组织或名称片段（按单词边界、忽略大小写匹配主题）。
    /// 仅用于抑制「未知自签根证书」信息级提示，不代表任何信任或放行决策；严禁加入 Ysnet、mitmproxy、steampowered.com 等。
    /// </summary>
    private static readonly string[] PublicRootCaNameFragments =
    [
        // Microsoft / Windows 自带根（含早期 Authenticode、时间戳与 Xbox Live IPsec 签发 CA）
        "Microsoft", "MSFT", "Root Agency", "XBL Client IPsec Issuing CA", "XBL Server IPsec Issuing CA",
        // 国际主流公共 CA
        "DigiCert", "VeriSign", "Symantec", "GeoTrust", "thawte", "RapidSSL", "GlobalSign", "Sectigo", "COMODO",
        "USERTrust", "AAA Certificate", "AddTrust", "UTN-USERFirst", "Entrust", "Go Daddy", "GoDaddy", "Starfield",
        "Baltimore", "Amazon", "Google Trust Services", "GTS Root", "Internet Security Research Group", "ISRG",
        "Digital Signature Trust", "IdenTrust", "QuoVadis", "Certum", "Unizeto", "Asseco", "Buypass", "Actalis",
        "SwissSign", "T-TeleSec", "Deutsche Telekom", "D-TRUST", "Certigna", "Dhimyotis", "Apple", "Cisco",
        "Cloudflare", "SSL.com", "SSL Corporation", "TeliaSonera", "Telia", "TrustCor", "Trustwave", "SecureTrust",
        "XRamp", "AffirmTrust", "Equifax", "Network Solutions", "Certainly", "DFN-Verein", "NAVER", "Viking Cloud",
        "emSign", "eMudhra", "E-Tugra", "HARICA", "Hellenic Academic", "Hongkong Post", "Izenpe", "Microsec",
        "NetLock", "OISTE", "WISeKey", "SECOM", "Security Communication", "Atos", "certSIGN", "Disig", "Camerfirma",
        "Firmaprofesional", "ACCV", "Staat der Nederlanden", "KISA", "Autoridad de Certificacion", "Certplus",
        // 大中华区常见根
        "Chunghwa", "TWCA", "TAIWAN-CA", "Government Root Certification Authority", "GDCA", "CFCA",
        "China Financial Certification Authority", "WoSign", "CNNIC", "vTrus", "iTrusChina", "UniTrust", "BJCA", "SHECA"
    ];

    private static readonly Lazy<IReadOnlyList<KnownLocalCaHintRule>> EmbeddedLocalCaHints = new(() =>
    {
        try
        {
            RuleSet embedded = RuleLoader.LoadEmbedded();
            return ActiveLocalCaHints(embedded);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or System.Text.Json.JsonException or ArgumentException)
        {
            return [];
        }
    }, LazyThreadSafetyMode.ExecutionAndPublication);

    private static IReadOnlyList<KnownLocalCaHintRule> ActiveLocalCaHints(RuleSet rules) => rules.KnownLocalCaHints
        .Where(hint => hint is not null &&
                       !string.IsNullOrWhiteSpace(hint.SubjectContains) &&
                       !rules.RevokedRuleIds.Contains(hint.Id, StringComparer.OrdinalIgnoreCase))
        .ToList();

    /// <summary>
    /// 对位于 Root 存储区、自签且声明为 CA、不属于常见公共根 / 已知本地 CA 提示 / 名称复核规则的证书，
    /// 生成只读 Information 级提示。绝不提供删除动作。
    /// </summary>
    private static void AddUnknownRootCaHints(ScanReport report, TrustProxyDiagnosticReport diagnostic, RuleSet? rules)
    {
        Dictionary<string, CertificateStoreObservation> rootStores = diagnostic.CertificateStores
            .Where(store => store.StoreName.Equals("Root", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(store.Id))
            .GroupBy(store => store.Id, StringComparer.Ordinal)
            .ToDictionary(group => group.Key, group => group.First(), StringComparer.Ordinal);
        if (rootStores.Count == 0) return;

        IReadOnlyList<KnownLocalCaHintRule> hints = rules is not null ? ActiveLocalCaHints(rules) : EmbeddedLocalCaHints.Value;
        IEnumerable<CertificateObservation> candidates = diagnostic.Certificates.Where(certificate =>
            rootStores.ContainsKey(certificate.StoreObservationId) &&
            certificate.IsCertificateAuthority == true &&
            certificate.SubjectEqualsIssuer &&
            !string.IsNullOrWhiteSpace(certificate.Subject) &&
            !HasReviewName(certificate) &&
            !MatchesKnownLocalCaHint(certificate, hints) &&
            !IsCommonPublicRootCa(certificate.Subject));

        foreach (IGrouping<string, CertificateObservation> group in candidates
            .GroupBy(c => string.IsNullOrEmpty(c.DerSha256) ? c.Id : c.DerSha256, StringComparer.OrdinalIgnoreCase))
        {
            CertificateObservation[] certificates = group.ToArray();
            CertificateObservation first = certificates[0];
            string storeLabel = string.Join(", ", certificates
                .Select(c => rootStores[c.StoreObservationId])
                .Select(store => $"{store.Scope}/{store.StoreName}")
                .Distinct(StringComparer.OrdinalIgnoreCase));
            report.Findings.Add(new()
            {
                RuleId = UnknownRootCaRuleId,
                Category = FindingCategory.Certificate,
                Severity = FindingSeverity.Information,
                Score = 5,
                TitleText = MessageText.Create("V051.Detect.Cert.UnknownRootCaTitle"),
                Target = first.Subject,
                Sha256 = string.IsNullOrEmpty(first.DerSha256) ? null : first.DerSha256,
                DescriptionText = MessageText.Create("V051.Detect.Cert.UnknownRootCaDesc"),
                EvidenceText = MessageText.Create("V051.Detect.Cert.UnknownRootCaEvidence", first.Subject, first.Sha1Thumbprint, storeLabel),
                HandlingReason = FindingHandlingReason.InsufficientEvidence,
                CanRemediate = false,
                IsKnownMalware = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly],
                SourceKind = SourceKind,
                DiagnosticObservationIds = certificates.Select(c => c.Id).ToList()
            });
        }
    }

    private static bool MatchesKnownLocalCaHint(CertificateObservation certificate, IReadOnlyList<KnownLocalCaHintRule> hints) =>
        hints.Any(hint => certificate.Subject.Contains(hint.SubjectContains.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>按单词边界判断主题是否属于常见公共根 CA（避免「Entrust」误匹配「Ysnet Trust」之类的子串碰撞）。</summary>
    internal static bool IsCommonPublicRootCa(string? subject)
    {
        if (string.IsNullOrWhiteSpace(subject)) return false;
        foreach (string fragment in PublicRootCaNameFragments)
        {
            int start = 0;
            while (start <= subject.Length - fragment.Length)
            {
                int index = subject.IndexOf(fragment, start, StringComparison.OrdinalIgnoreCase);
                if (index < 0) break;
                int end = index + fragment.Length;
                bool leftBoundary = index == 0 || !char.IsLetterOrDigit(subject[index - 1]);
                bool rightBoundary = end >= subject.Length || !char.IsLetterOrDigit(subject[end]);
                if (leftBoundary && rightBoundary) return true;
                start = index + 1;
            }
        }

        return false;
    }
}
