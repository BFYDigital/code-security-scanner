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
    public required string Title { get; set; }
    public required Severity Severity { get; set; }
    public Confidence Confidence { get; init; } = Confidence.Medium;
    /// <summary>SAST, SCA, CONFIG, DAST</summary>
    public required string Category { get; init; }
    public string? File { get; set; }
    public int Line { get; init; }
    public string? Snippet { get; set; }
    public required string Message { get; set; }
    /// <summary>Kaleme özgü metin (bugün <see cref="Message"/> ile aynı); JSON'da <c>Detail</c> alanı.</summary>
    public string? Detail { get; set; }
    /// <summary>"Ad.Alani.Tip.Uye"; yalnız .cs bulguları (ScanRunner doldurur).</summary>
    public string? Member { get; set; }
    /// <summary>Yalnız uç bulgularında: GET, POST, … veya ANY.</summary>
    public string? HttpMethod { get; set; }
    /// <summary>Proje kimliği (ProjectIndex); SCA bulgularında dosya alanı olduğu gibi.</summary>
    public string? Project { get; set; }
    /// <summary>Dosya .cs ve hiçbir proje tarafından derlenmiyor (ScanRunner doldurur); triage önemi bir kademe düşürür.</summary>
    public bool NotInProject { get; set; }
    public PackageInfo? Package { get; set; }
    /// <summary>Kural ailesi (StableIds.Assign yazar).</summary>
    public string? RuleFamily { get; set; }
    /// <summary>Kararlı grup kimliği, "G-" + 16 onaltılık hane (StableIds.Assign yazar).</summary>
    public string? GroupId { get; set; }
    /// <summary>Kararlı kalem kimliği, "I-" + 16 onaltılık hane (StableIds.Assign yazar).</summary>
    public string? ItemId { get; set; }
    public string? Remediation { get; set; }
    public string? Cwe { get; set; }
    public string? Owasp { get; set; }
    public List<string> References { get; init; } = new();
    /// <summary>Free-form tags such as CVE ids, "KEV", endpoint name.</summary>
    public List<string> Tags { get; init; } = new();
    /// <summary>True when the finding sits in a method nothing in the scanned code calls (dead code).</summary>
    public bool Unused { get; set; }
    /// <summary>The unused method, as "Class.Method".</summary>
    public string? UnusedMember { get; set; }

    /// <summary>Derin kopya (liste alanları dahil); kimlik ve metin alanları da kopyalanır.</summary>
    public Finding Copy() => new()
    {
        RuleId = RuleId, Title = Title, Severity = Severity, Confidence = Confidence, Category = Category,
        File = File, Line = Line, Snippet = Snippet, Message = Message, Detail = Detail, Member = Member,
        HttpMethod = HttpMethod, Project = Project, NotInProject = NotInProject, Package = Package, RuleFamily = RuleFamily,
        GroupId = GroupId, ItemId = ItemId, Remediation = Remediation, Cwe = Cwe, Owasp = Owasp,
        References = new List<string>(References), Tags = new List<string>(Tags),
        Unused = Unused, UnusedMember = UnusedMember
    };

    [System.Text.Json.Serialization.JsonIgnore]
    public string Location => File is null ? "-" : Line > 0 ? $"{File}:{Line}" : File;

    [System.Text.Json.Serialization.JsonIgnore]
    public string Fingerprint => $"{RuleId}|{File}|{Line}|{Message}";
}

/// <param name="Scope">"prod", "dev", "test" veya "unknown" (kapsam bilgisi yoksa).</param>
/// <param name="FixedVersion">Advisory'yi kapatan en küçük sürüm; bilinmiyorsa null.</param>
/// <param name="Epss">En yüksek EPSS olasılığı (0..1); veri yoksa null.</param>
public sealed record PackageInfo(string Ecosystem, string Name, string Version, bool Direct, string? AdvisoryId,
    string Scope = "unknown", bool Approximate = false, string? FixedVersion = null, double? Epss = null,
    bool Kev = false, bool Malicious = false);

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
    /// <summary>Proje kimliği (ProjectIndex); ScanRunner doldurur.</summary>
    public string? Project { get; set; }
    /// <summary>Dosya hiçbir proje tarafından derlenmiyor.</summary>
    public bool NotInProject { get; set; }

    public bool RequiresAuth => Auth != "anonymous";
}
