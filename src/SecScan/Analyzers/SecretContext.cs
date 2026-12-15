using System.Text.RegularExpressions;
using SecScan.Core;

namespace SecScan.Analyzers;

/// <summary>
/// Sır kurallarında (secret: true) önemi bağlama göre verir (7.6): üretim yapılandırmasında gerçek görünen değer
/// kritiktir; yer tutucular raporlanmaz. Ham satır maskelenmeden önce verilir, değer hiçbir yere yazılmaz.
/// </summary>
public static class SecretContext
{
    private static readonly Regex ConnPassword = new(@"\b(?:Password|Pwd)\s*=\s*(?<v>[^;""'<]*)", RegexOptions.IgnoreCase);
    private static readonly Regex KeyValue = new(@"""[^""]*""\s*:\s*""(?<v>[^""]*)""|\bvalue\s*=\s*""(?<v>[^""]*)""", RegexOptions.IgnoreCase);

    private static readonly Regex Placeholder = new(
        @"^(changeme|change_me|xxx+|\*+|<.*>|\$\{.*\}|#\{.*\}#?|\{\{.*\}\}|__.*__|your.*|%.*%)$",
        RegexOptions.IgnoreCase);

    private static readonly Regex LocalServer = new(
        @"\b(?:Server|Data Source|Host|Addr|Address)\s*=\s*(?:tcp:)?(?:localhost|\.|\(local\)|\(localdb\)[^;""]*|127\.0\.0\.1)\s*(?:[;,\\""]|$)|\bIntegrated Security\s*=\s*(?:true|sspi|yes)\b|\bTrusted_Connection\s*=\s*(?:true|yes)\b",
        RegexOptions.IgnoreCase);

    private static readonly HashSet<string> ProductionFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "appsettings.json", "appsettings.Production.json", "web.config", "app.config"
    };

    private static readonly Regex BuildOutputCopy = new(
        @"(^|/)(bin|publish)/.*\.(config|json)$|(^|/)obj/.*/TransformWebConfig/.*web\.config$|\.(dll|exe)\.config$",
        RegexOptions.IgnoreCase);

    /// <param name="matchedText">Kuralın eşleştiği parça; değer buradan okunur (aynı satırdaki başka anahtarlardan değil).</param>
    /// <returns>Raporlanacak önem; değer yer tutucuysa <c>null</c>.</returns>
    public static Severity? Evaluate(string relativePath, string rawLine, string matchedText, Severity baseSeverity)
    {
        var value = ExtractValue(matchedText);
        if (value is not null && IsPlaceholder(value)) return null;
        var real = !LocalServer.IsMatch(rawLine);
        return IsProductionConfig(relativePath) && real ? Severity.Critical : baseSeverity;
    }

    public static bool IsProductionConfig(string relativePath) =>
        ProductionFiles.Contains(Path.GetFileName(relativePath)) || BuildOutputCopy.IsMatch(relativePath.Replace('\\', '/'));

    private static string? ExtractValue(string line)
    {
        var conn = ConnPassword.Match(line);
        if (conn.Success) return conn.Groups["v"].Value.Trim();
        var kv = KeyValue.Match(line);
        return kv.Success ? kv.Groups["v"].Value.Trim() : null;
    }

    private static bool IsPlaceholder(string value) => value.Length == 0 || Placeholder.IsMatch(value);
}
