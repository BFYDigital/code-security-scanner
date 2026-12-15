using System.Text.RegularExpressions;

namespace SecScan.Analyzers;

/// <summary>
/// Bulgu snippet'lerindeki gizli değerleri maskeler. Kaynak kodda (C#, Razor) yalnız gerçek değerler (tırnak içindeki
/// literal veya bir string içindeki bağlantı cümlesi parçası) maskelenir; değişken adları ve ifadeler görünür kalır.
/// Yapılandırma dosyalarında (.env, YAML, XML, JSON) değerler tırnaksız da olabildiğinden anahtardan sonraki her değer maskelenir.
/// </summary>
public static class SecretMasker
{
    private static readonly Regex SecretValue = new(
        @"(?<=(?:password|pwd|secret|token|key|apikey|api_key)\s*[""']?\s*[:=]\s*[""']?)[^""';\s,}]{2,}",
        RegexOptions.IgnoreCase);

    private static readonly HashSet<string> CodeExtensions = new(StringComparer.OrdinalIgnoreCase) { ".cs", ".cshtml", ".razor" };

    /// <summary>Kaynak kod satırı: yalnız literal değerler.</summary>
    public static string Mask(string line) => SecretValue.Replace(line, m => IsLiteral(line, m) ? "****" : m.Value);

    /// <summary>Dosya türüne göre maskeler; kaynak kod dışındaki her dosyada anahtardan sonraki tüm değerler gizlenir.</summary>
    public static string Mask(string line, string relativePath) =>
        CodeExtensions.Contains(Path.GetExtension(relativePath)) ? Mask(line) : SecretValue.Replace(line, "****");

    private static bool IsLiteral(string line, Match m)
    {
        if (m.Value.StartsWith('{')) return false; // interpolasyon deliği: değer bir ifade
        var i = m.Index;
        if (i > 0 && line[i - 1] is '"' or '\'') return true;
        return line.AsSpan(0, i).Count('"') % 2 == 1;
    }
}
