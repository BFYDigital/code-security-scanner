using SecScan.Core;
using SecScan.Reporting;
using SecScan.Rules;

namespace SecScan.Triage;

public sealed class TriageOptions
{
    public Severity MinSeverity { get; set; } = Severity.Info;
    /// <summary>Kart metinleri; null ise <see cref="RawResult.Rules"/> kullanılır (yeniden yüklenen kurallarla rapor için).</summary>
    public IReadOnlyDictionary<string, RuleText>? RuleTexts { get; set; }
}

/// <summary>Ham sonucu rapora dönüştürür. Kaynak dosyaya dokunmaz; yalnız <see cref="RawResult"/> ile çalışır.</summary>
public static class Triage
{
    public static ScanResult Run(RawResult raw, TriageOptions o) => Build(raw, o).Result;

    public static ReportModel Build(RawResult raw, TriageOptions o)
    {
        var texts = o.RuleTexts ?? new Dictionary<string, RuleText>(raw.Rules, StringComparer.OrdinalIgnoreCase);
        var copies = raw.Findings.Select(f => f.Copy()).ToList();
        // Projede olmayan .cs dosyasındaki bulgunun önemi bir kademe düşer (bilgi değişmez); ham dosya olduğu gibi kalır.
        foreach (var f in copies)
            if (f.NotInProject && f.Severity > Severity.Info) f.Severity--;

        var result = new ScanResult
        {
            Source = raw.Source, Target = raw.Target, StartedAt = raw.StartedAt,
            Duration = TimeSpan.FromSeconds(raw.DurationSeconds), RuleFiles = raw.RuleFiles, MinSeverity = o.MinSeverity
        };
        result.Warnings.AddRange(raw.Warnings);
        result.Endpoints.AddRange(raw.Endpoints);

        foreach (var id in SecScan.Rules.RuleTexts.Apply(copies, texts))
        {
            var msg = $"Kural metni bulunamadı: {id} (başlık olarak kimlik kullanıldı)";
            Log.Warn(msg);
            result.Warnings.Add(msg);
        }

        StableIds.Assign(copies, id => texts.TryGetValue(id, out var t) ? t.Family : id);

        foreach (var f in copies)
            (f.Severity >= o.MinSeverity ? result.Findings : result.HiddenByMinSeverity).Add(f);
        var groups = Grouping.Build(result.Findings, texts);
        return ReportModel.Create(result, raw.Projects, groups);
    }

    /// <summary>Eşik veya üzeri bulgu var mı; <c>--min-severity</c> ile gizlenenler de sayılır.</summary>
    public static bool FailsOn(ScanResult r, Severity threshold) =>
        r.Findings.Any(f => f.Severity >= threshold) || r.HiddenByMinSeverity.Any(f => f.Severity >= threshold);
}
