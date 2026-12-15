using System.Globalization;
using System.Text;
using SecScan.Core;
using SecScan.Reporting;
using SecScan.Triage;

namespace SecScan.Tests.Acceptance;

public sealed record Top10Entry(string Title, string RuleId, string Project);

public sealed record ItemResult(int No, string Status, string? MatchedRule, int? SeverityDelta)
{
    public bool Matched => Status == AcceptanceMetrics.Covered;
}

public sealed class AcceptanceReport
{
    public List<ItemResult> Items { get; } = new();
    public List<string> NegativeViolations { get; } = new();
    public SortedDictionary<string, int> CriticalHighCodeGroupsByProject { get; } = new(StringComparer.Ordinal);
    /// <summary>Uygulama bölümü başına kritik+yüksek kod kartı (bölümün kendi ve kendi kütüphaneleri; paylaşılan kütüphane ve paket kartları sayılmaz). Anahtar: raporun görünen uygulama adı.</summary>
    public SortedDictionary<string, int> CriticalHighCodeCardsByApplication { get; } = new(StringComparer.Ordinal);
    /// <summary>Öncelikli 10 listesi (ekip 10/10 incelemesi için).</summary>
    public List<Top10Entry> Top10 { get; } = new();
    public int CodeGroups { get; set; }
    public int ScaDirectGroups { get; set; }
    public int ScaIndirectGroups { get; set; }
    public TimeSpan Duration { get; set; }

    public string ToMarkdown()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"## Kabul ölçümü — {DateTime.Now:yyyy-MM-dd HH:mm}");
        sb.AppendLine();
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture,
            $"Süre: {Duration.TotalSeconds:0} sn · kod grubu: {CodeGroups} · doğrudan paket grubu: {ScaDirectGroups} · dolaylı paket grubu: {ScaIndirectGroups}"));
        sb.AppendLine();
        if (Items.Count > 0)
        {
            sb.AppendLine($"Karşılanan: {Items.Count(i => i.Matched)}/{Items.Count(i => i.Status != AcceptanceMetrics.Pending)} (bekleyen elle kontrol: {Items.Count(i => i.Status == AcceptanceMetrics.Pending)})");
            sb.AppendLine();
            sb.AppendLine("| No | Durum | Kural | Önem farkı |");
            sb.AppendLine("|---|---|---|---|");
            foreach (var i in Items)
                sb.AppendLine($"| {i.No} | {i.Status} | {i.MatchedRule ?? "—"} | {(i.SeverityDelta is { } d ? d.ToString("+0;-0;0", CultureInfo.InvariantCulture) : "—")} |");
            sb.AppendLine();
        }
        sb.AppendLine($"Negatif kalem ihlali: {(NegativeViolations.Count == 0 ? "yok" : string.Join(", ", NegativeViolations))}");
        sb.AppendLine();
        if (CriticalHighCodeCardsByApplication.Count > 0)
        {
            sb.AppendLine("| Uygulama | Kritik+yüksek kod kartı |");
            sb.AppendLine("|---|---|");
            foreach (var (app, count) in CriticalHighCodeCardsByApplication)
                sb.AppendLine($"| {app} | {count} |");
            sb.AppendLine();
        }
        if (Top10.Count > 0)
        {
            sb.AppendLine("Öncelikli 10 (ekip incelemesi için)");
            sb.AppendLine();
            sb.AppendLine("| Sıra | Kart | Kural | Proje |");
            sb.AppendLine("|---|---|---|---|");
            var n = 0;
            foreach (var t in Top10)
                sb.AppendLine($"| {++n} | {t.Title} | {t.RuleId} | {t.Project} |");
            sb.AppendLine();
        }
        sb.AppendLine("| Proje | Kritik+yüksek kod grubu |");
        sb.AppendLine("|---|---|");
        foreach (var (project, count) in CriticalHighCodeGroupsByProject)
            sb.AppendLine($"| {project} | {count} |");
        return sb.ToString();
    }
}

/// <summary>Bir taramanın sonucunu kabul beklentileriyle karşılaştırır (8. bölümdeki ölçütler).</summary>
public static class AcceptanceMetrics
{
    public const string Covered = "karşılandı";
    public const string NotCovered = "karşılanmadı";
    public const string Pending = "bekleniyor";
    public const string NoProject = "(projede yok)";

    public static AcceptanceReport Measure(Expectations e, IReadOnlyList<Finding> findings, string sourceRoot, TimeSpan duration)
    {
        var report = new AcceptanceReport { Duration = duration };

        foreach (var item in e.Items)
        {
            if (item.Manual is not null && item.Rules.Count == 0)
            {
                report.Items.Add(new ItemResult(item.No, Pending, null, null));
                continue;
            }
            var best = Matching(findings, item.Rules, item.File).MaxBy(f => f.Severity);
            if (best is null)
            {
                report.Items.Add(new ItemResult(item.No, NotCovered, null, null));
                continue;
            }
            int? delta = item.Severity is null ? null : (int)best.Severity - (int)SeverityParser.Parse(item.Severity);
            report.Items.Add(new ItemResult(item.No, Covered, best.RuleId, delta));
        }

        foreach (var n in e.Negatives)
            if (Matching(findings, n.Rules, n.File).Any()) report.NegativeViolations.Add(n.Name);

        var codeGroups = findings
            .Where(f => f.Category is "SAST" or "CONFIG")
            .GroupBy(f => (Project: f.Project ?? NoProject, f.RuleId))
            .Select(g => (g.Key.Project, Severity: g.Max(f => f.Severity)))
            .ToList();
        report.CodeGroups = codeGroups.Count;
        foreach (var g in codeGroups.Where(g => g.Severity >= Severity.High))
            report.CriticalHighCodeGroupsByProject[g.Project] = report.CriticalHighCodeGroupsByProject.GetValueOrDefault(g.Project) + 1;

        var sca = findings.Where(f => f.Category == "SCA")
            .GroupBy(f => (Package: f.Title.Split(':').Last().Trim().Split(' ')[0], Direct: f.Message.Contains("doğrudan")))
            .ToList();
        report.ScaDirectGroups = sca.Count(g => g.Key.Direct);
        report.ScaIndirectGroups = sca.Count(g => !g.Key.Direct);
        return report;
    }

    /// <summary>Yeni kart düzeni ölçümleri: bulgu tabanlı ölçümlere ek olarak uygulama başına kart sayısı ve öncelikli 10.</summary>
    public static AcceptanceReport Measure(Expectations e, ReportModel model, string sourceRoot, TimeSpan duration)
    {
        var report = Measure(e, model.Result.Findings, sourceRoot, duration);
        var labels = new Reporter.Labels(model);
        var pkgs = model.Packages.Main.Concat(model.Packages.Secondary).ToDictionary(p => p.Group.GroupId, StringComparer.Ordinal);
        foreach (var app in model.Applications)
        {
            // Paylaşılan kütüphane ve paket kartları uygulamaya sayılmaz; yalnız bölümün kendi ve kendi kütüphanelerinin kod kartları.
            var count = app.Groups.Concat(app.OwnLibraries.SelectMany(l => l.Groups))
                .Count(g => g.Category != ReportModel.ScaCategory && g.Severity >= Severity.High);
            if (count > 0) report.CriticalHighCodeCardsByApplication[labels.Of(app.App.Id)] = count;
        }
        foreach (var g in model.Top10)
            report.Top10.Add(new Top10Entry(Reporter.Title(g, pkgs.GetValueOrDefault(g.GroupId)), g.RuleId, labels.Of(g.Project)));
        return report;
    }

    private static IEnumerable<Finding> Matching(IEnumerable<Finding> findings, List<string> rules, string? fileGlob)
    {
        var glob = fileGlob is null ? null : Glob.ToRegex(fileGlob);
        return findings.Where(f => rules.Contains(f.RuleId, StringComparer.OrdinalIgnoreCase)
                                   && (glob is null || (f.File is not null && glob.IsMatch(f.File))));
    }
}
