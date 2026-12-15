using SecScan.Core;

namespace SecScan.Rules;

/// <summary>Yerleşik, desen, taint ve DAST kurallarının ortak metin görünümü.</summary>
public sealed record RuleText(string Id, string Title, string? Description, string? Impact, string? Remediation,
    string? Caution, string? Cwe, string? Owasp, List<string> References, string Family);

public static class RuleTexts
{
    /// <summary>
    /// Bulguların yalnız boş alanlarını kural metninden doldurur (kaleme özgü başlık/düzeltme korunur) ve
    /// <see cref="Finding.Detail"/> boşsa <see cref="Finding.Message"/> ile doldurur.
    /// Metni bulunamayan kimlikleri (başlığı doldurulamayanları) döndürür; bu bulguların başlığı kimliktir.
    /// </summary>
    public static IReadOnlyList<string> Apply(IEnumerable<Finding> findings, RuleSet rules) =>
        Apply(findings, rules.TextOf);

    /// <summary>Aynı anlamlar, hazır metin sözlüğüyle (ham sonuçtaki veya yeniden yüklenen kurallardaki metinler).</summary>
    public static IReadOnlyList<string> Apply(IEnumerable<Finding> findings, IReadOnlyDictionary<string, RuleText> texts) =>
        Apply(findings, id => texts.TryGetValue(id, out var t) ? t : null);

    private static IReadOnlyList<string> Apply(IEnumerable<Finding> findings, Func<string, RuleText?> textOf)
    {
        var missing = new List<string>();
        foreach (var f in findings)
        {
            f.Detail ??= f.Message;
            var t = textOf(f.RuleId);
            if (t is null)
            {
                if (string.IsNullOrWhiteSpace(f.Title))
                {
                    f.Title = f.RuleId;
                    if (!missing.Contains(f.RuleId, StringComparer.OrdinalIgnoreCase)) missing.Add(f.RuleId);
                }
                continue;
            }
            if (string.IsNullOrWhiteSpace(f.Title)) f.Title = t.Title;
            if (string.IsNullOrWhiteSpace(f.Remediation)) f.Remediation = t.Remediation;
            if (string.IsNullOrWhiteSpace(f.Cwe)) f.Cwe = t.Cwe;
            if (string.IsNullOrWhiteSpace(f.Owasp)) f.Owasp = t.Owasp;
            if (f.References.Count == 0) f.References.AddRange(t.References);
        }
        return missing;
    }
}
