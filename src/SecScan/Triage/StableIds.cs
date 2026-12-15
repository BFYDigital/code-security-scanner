using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using SecScan.Core;

namespace SecScan.Triage;

/// <summary>Satır numarasından bağımsız, makineler arası aynı kalan grup ve kalem kimlikleri.</summary>
internal static class StableIds
{
    private const char Sep = '\u001f';
    private static readonly Regex Spaces = new(@"\s+", RegexOptions.Compiled);

    public static void Assign(IReadOnlyList<Finding> findings, Func<string, string> familyOf)
    {
        var groups = new Dictionary<string, List<(Finding F, int Index)>>(StringComparer.Ordinal);
        var itemKeys = new string[findings.Count];

        for (var i = 0; i < findings.Count; i++)
        {
            var f = findings[i];
            f.RuleFamily = familyOf(f.RuleId);
            var (groupKey, itemKey) = Keys(f);
            f.GroupId = "G-" + Hash(groupKey);
            itemKeys[i] = itemKey;
            if (!groups.TryGetValue(itemKey, out var list)) groups[itemKey] = list = new();
            list.Add((f, i));
        }

        foreach (var (key, list) in groups)
        {
            var ordered = list.OrderBy(x => x.F.Line).ThenBy(x => x.Index).ToList();
            for (var n = 0; n < ordered.Count; n++)
                ordered[n].F.ItemId = "I-" + Hash(n == 0 ? key : key + Sep + "#" + n);
        }
    }

    private static (string Group, string Item) Keys(Finding f)
    {
        var project = Path(f.Project);
        // Paketsiz SCA kaydı (çatı/imaj EOL): farklı kurallar tek kartta birleşmesin diye kural × proje.
        if (f.Category == "SCA" && f.Package is null)
            return (Join(f.RuleId, project), Join(f.RuleId, Path(f.File), Norm(f.Snippet)));
        if (f.Category == "SCA")
        {
            var p = f.Package;
            var eco = Lower(p?.Ecosystem);
            var name = Path(p?.Name);
            return (Join("sca", eco, name, project), Join(eco, name, project, p?.AdvisoryId ?? f.RuleId));
        }
        if (f.HttpMethod != null)
            return (Join(f.RuleId, project), Join(f.RuleId, project, f.Member ?? "", f.HttpMethod));
        if (f.Category == "CONFIG")
            return (Join(f.RuleId, project), Join(f.RuleId, Path(f.File), Norm(f.Snippet)));
        return (Join(f.RuleId, project), Join(f.RuleId, project, Path(f.File), f.Member ?? "", Norm(f.Snippet)));
    }

    private static string Join(params string[] parts) => string.Join(Sep, parts);
    private static string Lower(string? s) => (s ?? "").ToLowerInvariant();
    private static string Path(string? s) => Lower(s).Replace('\\', '/');
    private static string Norm(string? s) => Spaces.Replace(s ?? "", " ").Trim();

    private static string Hash(string canonical) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)))[..16].ToLowerInvariant();
}
