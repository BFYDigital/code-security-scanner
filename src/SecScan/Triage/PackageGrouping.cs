using SecScan.Core;
using SecScan.Sca;

namespace SecScan.Triage;

/// <summary>SCA gruplarını paket kartlarına çevirir ve ana/ikincil bölüme yerleştirir (saf işlev).</summary>
public static class PackageGrouping
{
    /// <summary>EPSS bu değer veya üzeriyse paket (dolaylı/dev olsa da) ana bölümde kalır.</summary>
    public const double EpssMainThreshold = 0.10;

    public static PackageSection Place(IReadOnlyList<FindingGroup> scaGroups)
    {
        var section = new PackageSection();
        foreach (var g in scaGroups)
        {
            var card = Build(g);
            var pkgs = g.Items.SelectMany(i => i.Findings).Select(f => f.Package).Where(p => p is not null).Select(p => p!).ToList();
            var threat = pkgs.Any(p => p.Kev || p.Malicious || (p.Epss ?? 0) >= EpssMainThreshold);
            var quiet = !card.Direct || card.Scope is "dev" or "test";
            (quiet && !threat ? section.Secondary : section.Main).Add(card);
        }
        return section;
    }

    private static PackageGroup Build(FindingGroup g)
    {
        var findings = g.Items.SelectMany(i => i.Findings).ToList();
        var pkgs = findings.Where(f => f.Package is not null).Select(f => f.Package!).ToList();
        var cmp = Comparer<string>.Create(VersionComparer.Compare);
        var versions = pkgs.Select(p => p.Version).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(v => v, cmp).ToList();

        // Öneri yalnız advisory'li kayıtlardan; EOL gibi advisory'siz kayıtlar düzeltme sürümü gerektirmez.
        var advisories = pkgs.Where(p => p.AdvisoryId is not null).ToList();
        var unknown = advisories.Any(p => string.IsNullOrEmpty(p.FixedVersion));
        string? recommended = null;
        if (!unknown && advisories.Count > 0)
            recommended = advisories.Select(p => p.FixedVersion!).OrderBy(v => v, cmp).Last();

        return new PackageGroup
        {
            Group = g,
            Versions = versions,
            RecommendedVersion = recommended,
            RecommendedUnknown = unknown,
            Scope = pkgs.Count == 0 ? "unknown" : PackageScope.Merge(pkgs.Select(p => p.Scope)),
            // Paketsiz kayıtlar (çatı/imaj EOL) dolaylı sayılmaz.
            Direct = pkgs.Count == 0 || pkgs.Any(p => p.Direct)
        };
    }
}
