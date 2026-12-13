using System.Text.Json.Serialization;

namespace SteamSentinel.CloudHub;

/// <summary>诊断工单上报请求载荷。</summary>
public sealed class TicketSubmissionRequest
{
    [JsonPropertyName("challenge")]
    public string? Challenge { get; set; }

    [JsonPropertyName("nonce")]
    public string? Nonce { get; set; }

    [JsonPropertyName("envelope")]
    public DiagnosticEnvelopePayload? Envelope { get; set; }
}

/// <summary>客户端上传的 SSDIAG1 加密信封契约。</summary>
public sealed class DiagnosticEnvelopePayload
{
    [JsonPropertyName("magic")]
    public string? Magic { get; set; }

    [JsonPropertyName("keyId")]
    public string? KeyId { get; set; }

    [JsonPropertyName("wrappedKeyBase64")]
    public string? WrappedKeyBase64 { get; set; }

    [JsonPropertyName("nonceBase64")]
    public string? NonceBase64 { get; set; }

    [JsonPropertyName("tagBase64")]
    public string? TagBase64 { get; set; }

    [JsonPropertyName("ciphertextBase64")]
    public string? CiphertextBase64 { get; set; }
}

/// <summary>Opt-in 匿名诊断/启发式脉冲事件载荷。</summary>
public sealed class PulseEventRequest
{
    [JsonPropertyName("schemaVersion")]
    public int SchemaVersion { get; set; }

    [JsonPropertyName("appVersion")]
    public string? AppVersion { get; set; }

    [JsonPropertyName("osBuild")]
    public string? OsBuild { get; set; }

    [JsonPropertyName("eventKind")]
    public string? EventKind { get; set; }

    [JsonPropertyName("reasonCode")]
    public string? ReasonCode { get; set; }

    [JsonPropertyName("hresult")]
    public string? HResult { get; set; }

    [JsonPropertyName("workshopAppId")]
    public string? WorkshopAppId { get; set; }

    [JsonPropertyName("workshopItemId")]
    public string? WorkshopItemId { get; set; }

    [JsonPropertyName("fileSha256")]
    public string? FileSha256 { get; set; }

    [JsonPropertyName("ruleIds")]
    public List<string>? RuleIds { get; set; }
}
