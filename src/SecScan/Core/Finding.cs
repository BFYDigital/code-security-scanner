namespace SecScan.Core;

public enum Severity
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4
}

public enum Confidence
{
    Low = 0,
    Medium = 1,
    High = 2
}

public static class SeverityParser
{
    public static Severity Parse(string? value, Severity fallback = Severity.Medium) =>
        value?.Trim().ToLowerInvariant() switch
        {
            "critical" or "kritik" => Severity.Critical,
            "high" or "yuksek" or "yüksek" => Severity.High,
            "medium" or "moderate" or "orta" => Severity.Medium,
            "low" or "dusuk" or "düşük" => Severity.Low,
            "info" or "informational" or "bilgi" => Severity.Info,
            _ => fallback
        };

    public static Confidence ParseConfidence(string? value, Confidence fallback = Confidence.Medium) =>
        value?.Trim().ToLowerInvariant() switch
        {
            "high" => Confidence.High,
            "medium" => Confidence.Medium,
            "low" => Confidence.Low,
            _ => fallback
        };
}

public sealed class Finding
{
    public required string RuleId { get; init; }
    public required string Title { get; init; }
    public required Severity Severity { get; set; }
    public Confidence Confidence { get; init; } = Confidence.Medium;
    /// <summary>SAST, SCA, CONFIG, DAST</summary>
    public required string Category { get; init; }
    public string? File { get; init; }
    public int Line { get; init; }
    public string? Snippet { get; init; }
    public required string Message { get; set; }
    public string? Remediation { get; init; }
    public string? Cwe { get; init; }
    public string? Owasp { get; init; }
    public List<string> References { get; init; } = new();
    /// <summary>Free-form tags such as CVE ids, "KEV", endpoint name.</summary>
    public List<string> Tags { get; init; } = new();
    /// <summary>True when the finding sits in a method nothing in the scanned code calls (dead code).</summary>
    public bool Unused { get; set; }
    /// <summary>The unused method, as "Class.Method".</summary>
    public string? UnusedMember { get; set; }

    public string Location => File is null ? "-" : Line > 0 ? $"{File}:{Line}" : File;

    public string Fingerprint => $"{RuleId}|{File}|{Line}|{Message}";
}

public sealed class EndpointInfo
{
    public required string Controller { get; init; }
    public required string Action { get; init; }
    public required string HttpMethod { get; init; }
    public required string Route { get; init; }
    /// <summary>"anonymous", "authenticated", "policy:..." or "roles:..."</summary>
    public required string Auth { get; init; }
    public bool AuthCommentedOut { get; init; }
    public required string File { get; init; }
    public int Line { get; init; }
    public List<string> Parameters { get; init; } = new();

    public bool RequiresAuth => Auth != "anonymous";
}
