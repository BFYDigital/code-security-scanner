using SecScan.Core;
using SecScan.Rules;

namespace SecScan.Triage;

public sealed class FindingGroup
{
    public required string GroupId { get; init; }
    public required string RuleId { get; init; }
    public required string RuleFamily { get; init; }
    public required string Project { get; init; }
    public required string Category { get; init; }
    public required RuleText Text { get; init; }
    public Severity Severity { get; init; }
    public Confidence Confidence { get; init; }
    public SortedDictionary<Severity, int> Distribution { get; init; } = new();
    public int PlaceCount { get; init; }
    public int FileCount { get; init; }
    /// <summary>Kullanılmayan metotlardaki kalem sayısı.</summary>
    public int UnusedCount { get; init; }
    /// <summary>Kartın tüm kalemleri kullanılmayan kodda; önem değişmez, kart bölümünün sonuna iner.</summary>
    public bool Unused => PlaceCount > 0 && UnusedCount == PlaceCount;
    public List<GroupItem> Items { get; init; } = new();
}

public sealed class GroupItem
{
    public required string ItemId { get; init; }
    public string? File { get; init; }
    public int Line { get; init; }
    public string? Snippet { get; init; }
    public Severity Severity { get; init; }
    public bool NotInProject { get; init; }
    /// <summary>Kalemin tüm bulguları, taranan kodda çağıranı olmayan bir metotta.</summary>
    public bool Unused { get; init; }
    public string? UnusedMember { get; init; }
    public List<string> Details { get; init; } = new();
    public List<Finding> Findings { get; init; } = new();
}

/// <summary>Süzülmüş bulgu listesini kural×proje gruplarına ve tekilleştirilmiş kalemlere çevirir (saf işlev; G/Ç yok).</summary>
public static class Grouping
{
    private const string Root = ".";

    public static List<FindingGroup> Build(IReadOnlyList<Finding> findings, IReadOnlyDictionary<string, RuleText> rules)
    {
        var groups = new List<FindingGroup>();
        // Kimliksiz bulgu sessizce düşmez: ayıklama her bulguya kimlik atar, yoksa bu bir programlama hatasıdır.
        foreach (var f in findings)
            if (f.GroupId == null || f.ItemId == null)
                throw new InvalidOperationException($"Bulgunun grup/kalem kimliği yok: {f.RuleId} {f.File}:{f.Line}");
        foreach (var byGroup in findings.GroupBy(f => f.GroupId!, StringComparer.Ordinal))
        {
            var items = byGroup.GroupBy(f => f.ItemId!, StringComparer.Ordinal)
                .Select(BuildItem)
                .OrderBy(i => i.Unused)
                .ThenByDescending(i => i.Severity)
                .ThenBy(i => i.File ?? "", StringComparer.Ordinal)
                .ThenBy(i => i.Line)
                .ThenBy(i => i.ItemId, StringComparer.Ordinal)
                .ToList();
            if (items.Count == 0) continue;

            var all = items.SelectMany(i => i.Findings).ToList();
            var top = all.OrderByDescending(f => f.Severity).ThenBy(f => f.RuleId, StringComparer.Ordinal)
                .ThenBy(f => f.File ?? "", StringComparer.Ordinal).ThenBy(f => f.Line).First();
            var distribution = new SortedDictionary<Severity, int>();
            foreach (var i in items) distribution[i.Severity] = distribution.GetValueOrDefault(i.Severity) + 1;

            var project = top.Project;
            groups.Add(new FindingGroup
            {
                GroupId = byGroup.Key,
                RuleId = top.RuleId,
                RuleFamily = top.RuleFamily ?? top.RuleId,
                Project = string.IsNullOrEmpty(project) ? Root : project,
                Category = top.Category,
                Text = rules.TryGetValue(top.RuleId, out var t) ? t
                    : new RuleText(top.RuleId, top.RuleId, null, null, null, null, null, null, new List<string>(), top.RuleFamily ?? top.RuleId),
                Severity = items.Max(i => i.Severity),
                Confidence = all.Max(f => f.Confidence),
                Distribution = distribution,
                PlaceCount = items.Count,
                FileCount = items.Where(i => i.File != null).Select(i => i.File!).Distinct(StringComparer.Ordinal).Count(),
                UnusedCount = items.Count(i => i.Unused),
                Items = items
            });
        }
        // Tüm yerleri kullanılmayan kodda olan kartlar, önemi değişmeden sona iner.
        return groups.OrderBy(g => g.Unused).ThenByDescending(g => g.Severity).ThenByDescending(g => g.Confidence)
            .ThenByDescending(g => g.PlaceCount).ThenBy(g => g.GroupId, StringComparer.Ordinal).ToList();
    }

    private static GroupItem BuildItem(IGrouping<string, Finding> g)
    {
        var members = g.OrderByDescending(f => f.Severity).ThenBy(f => f.File ?? "", StringComparer.Ordinal)
            .ThenBy(f => f.Line).ThenBy(f => f.Detail ?? "", StringComparer.Ordinal).ToList();
        var top = members[0];
        return new GroupItem
        {
            ItemId = g.Key,
            File = top.File,
            Line = top.Line,
            Snippet = top.Snippet,
            Severity = top.Severity,
            NotInProject = members.All(f => f.NotInProject),
            Unused = members.All(f => f.Unused),
            UnusedMember = members.All(f => f.Unused) ? top.UnusedMember : null,
            Details = members.Select(f => f.Detail).Where(d => !string.IsNullOrWhiteSpace(d)).Select(d => d!)
                .Distinct(StringComparer.Ordinal).OrderBy(d => d, StringComparer.Ordinal).ToList(),
            Findings = members
        };
    }
}
