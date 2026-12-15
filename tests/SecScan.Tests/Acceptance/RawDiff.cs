using System.Text;
using SecScan.Core;
using SecScan.Triage;

namespace SecScan.Tests.Acceptance;

public sealed record DiffItem(string RuleId, string? File, int Line, string ItemId, Severity Before, Severity After);

public sealed class RawDiffReport
{
    public List<DiffItem> Added { get; } = new();
    public List<DiffItem> Removed { get; } = new();
    public List<DiffItem> SeverityChanged { get; } = new();

    public string ToMarkdown()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"## Önce/sonra farkı — {DateTime.Now:yyyy-MM-dd HH:mm}");
        sb.AppendLine();
        sb.AppendLine($"Eklenen: {Added.Count} · kaybolan: {Removed.Count} · önemi değişen: {SeverityChanged.Count}");
        Section(sb, "Eklenen", Added, i => $"{i.After}");
        Section(sb, "Kaybolan", Removed, i => $"{i.Before}");
        Section(sb, "Önemi değişen", SeverityChanged, i => $"{i.Before} → {i.After}");
        return sb.ToString();
    }

    private static void Section(StringBuilder sb, string title, List<DiffItem> items, Func<DiffItem, string> detail)
    {
        if (items.Count == 0) return;
        sb.AppendLine();
        sb.AppendLine($"### {title}");
        foreach (var g in items.GroupBy(i => i.RuleId).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            sb.AppendLine();
            sb.AppendLine($"**{g.Key}** ({g.Count()})");
            foreach (var i in g.OrderBy(i => i.File, StringComparer.Ordinal).ThenBy(i => i.Line))
                sb.AppendLine($"- {i.File ?? "(dosya yok)"}:{i.Line} — {detail(i)}");
        }
    }
}

/// <summary>İki ham sonucu ayıklanmış (kimlikli, önemi düşürülmüş) haliyle <c>ItemId</c> üzerinden karşılaştırır.</summary>
public static class RawDiff
{
    public static RawDiffReport Compare(RawResult before, RawResult after)
    {
        var b = Items(before);
        var a = Items(after);
        var report = new RawDiffReport();
        foreach (var (id, f) in a)
        {
            if (!b.TryGetValue(id, out var old)) report.Added.Add(Item(f, f.Severity, f.Severity));
            else if (old.Severity != f.Severity) report.SeverityChanged.Add(Item(f, old.Severity, f.Severity));
        }
        foreach (var (id, f) in b)
            if (!a.ContainsKey(id)) report.Removed.Add(Item(f, f.Severity, f.Severity));
        return report;
    }

    private static Dictionary<string, Finding> Items(RawResult raw)
    {
        var result = Triage.Triage.Run(raw, new TriageOptions { MinSeverity = Severity.Info });
        return result.Findings.Concat(result.HiddenByMinSeverity)
            .Where(f => f.ItemId is not null)
            .GroupBy(f => f.ItemId!).ToDictionary(g => g.Key, g => g.First());
    }

    private static DiffItem Item(Finding f, Severity before, Severity after) =>
        new(f.RuleId, f.File, f.Line, f.ItemId!, before, after);
}

public static class AcceptanceRawIo
{
    /// <summary>Ham sonucu <paramref name="rawOutputDir"/> altına yazar ve <paramref name="compareWith"/> varsa onunla farkı döndürür.</summary>
    public static RawDiffReport? WriteAndCompare(RawResult raw, string? rawOutputDir, string? compareWith)
    {
        if (rawOutputDir is not null && compareWith is not null
            && string.Equals(Path.GetFullPath(compareWith), Path.GetFullPath(Path.Combine(rawOutputDir, RawStore.FileName)), StringComparison.Ordinal))
            throw new InvalidOperationException("compare-with, raw-output'un yazacağı dosyayla aynı; taban çizgisi ezilirdi. Farklı bir yol verin.");
        // Önce taban çizgisini oku, sonra yaz.
        var baseline = compareWith is null ? null : RawStore.ReadAnySupported(compareWith);
        if (rawOutputDir is not null) RawStore.Write(raw, rawOutputDir);
        return baseline is null ? null : RawDiff.Compare(baseline, raw);
    }
}
