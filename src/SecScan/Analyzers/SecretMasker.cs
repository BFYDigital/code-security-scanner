using System.Text;
using System.Text.RegularExpressions;

namespace SecScan.Analyzers;

/// <summary>
/// Bulgu snippet'lerindeki gizli değerleri maskeler. Kaynak kodda (C#, Razor) yalnız gerçek değerler (tırnak içindeki
/// literal veya bağlantı cümlesi parçası) maskelenir; değişken adları ve ifadeler görünür kalır. Diğer dosyalarda
/// anahtardan sonraki her değer maskelenir. Değer, ayraç karakterinde değil gerçekten bittiği yerde (kapanan tırnak,
/// bağlantı cümlesinde ';', tırnaksız yapılandırmada satır sonu) biter: virgül veya boşluk içeren parolanın devamı da gizlenir.
/// Anahtar adına ve bilinen biçimlere dayanır; adı sır olduğunu belli etmeyen bir değeri tanıyamaz.
/// </summary>
public static class SecretMasker
{
    private const string Hidden = "****";

    /// <summary>Adın herhangi bir yerinde geçebilen sözcükler (JwtSecretValue, SentryDsn); "key" yalnız adın sonunda aranır.</summary>
    private const string Words =
        @"password|passwd|pwd|passphrase|parola|sifre|şifre|secret|token|(?:api|private|signing|security|server|jwt|access)[_-]?key|(?-i:Dsn|DSN|\bdsn)";

    private static readonly Regex SensitiveName = new($"(?:{Words})|key$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    // Baştaki geriye bakış, uzun kesintisiz metinlerde her karakterden yeniden başlamayı önler.
    private static readonly Regex Assignment = new(
        $@"(?<![\w.\-])(?<name>[\w.\-]*(?:{Words})[\w.\-]*|[\w.\-]*key)(?<q>\\""|""""|[""'])?\]?\s*(?<op>==|!=|=>|:=|=|:)\s*",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static readonly Regex XmlPair = new(
        @"\b(?:key|name)\s*=\s*([""'])(?<name>[^""']*)\1[^<>]*?\b(?:value|connectionString)\s*=\s*([""'])(?<v>.*?)\2",
        RegexOptions.IgnoreCase);

    private static readonly Regex XmlElement = new(@"<(?<name>[\w.:\-]+)(?:\s[^<>]*)?>(?<v>[^<]+)", RegexOptions.IgnoreCase);

    private static readonly Regex KnownSecret = new(@"AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{20,}|AIza[0-9A-Za-z_\-]{35}");

    private static readonly Regex SecurityKeyArgument = new(@"SecurityKey\(\s*(?:[\w.]+\(\s*)?(?=[$@]*"")");

    private static readonly HashSet<string> CodeExtensions = new(StringComparer.OrdinalIgnoreCase) { ".cs", ".cshtml", ".razor" };
    private static readonly HashSet<string> XmlExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".config", ".xml", ".csproj", ".props", ".targets", ".html", ".htm", ".aspx", ".ascx", ".master" };
    /// <summary>Tırnaksız değerin bir ifade olduğu diller: değer boşluk, virgül veya '}' ile biter.</summary>
    private static readonly HashSet<string> ExpressionExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".json", ".js", ".ts", ".tsx", ".jsx", ".vue", ".py", ".java", ".go", ".php", ".sql", ".ps1", ".html", ".htm" };

    /// <summary>Kaynak kod satırı: yalnız literal değerler.</summary>
    public static string Mask(string line) => Apply(line, CodeSpans(line));

    /// <summary>Dosya türüne göre maskeler; kaynak kod dışındaki her dosyada anahtardan sonraki tüm değerler gizlenir.</summary>
    public static string Mask(string line, string relativePath)
    {
        var ext = Path.GetExtension(relativePath);
        return CodeExtensions.Contains(ext) ? Mask(line) : Apply(line, ConfigSpans(line, ext));
    }

    private static string Apply(string line, IEnumerable<(int Start, int End)> spans)
    {
        var all = spans.Concat(KnownSecret.Matches(line).Select(m => (Start: m.Index, End: m.Index + m.Length)))
            .Where(s => s.End > s.Start).OrderBy(s => s.Start).ToList();
        if (all.Count == 0) return line;
        var sb = new StringBuilder(line.Length);
        var pos = 0;
        foreach (var (start, end) in all)
        {
            if (start >= pos) sb.Append(line, pos, start - pos).Append(Hidden);
            pos = Math.Max(pos, end);
        }
        return sb.Append(line, pos, line.Length - pos).ToString();
    }

    // ------------------------------------------------------------------ kaynak kod

    /// <param name="Open">Ön ek ($, @) dahil literalin başı.</param>
    private readonly record struct Literal(int Open, int Start, int End, bool Interpolated);

    private static IEnumerable<(int, int)> CodeSpans(string s)
    {
        var literals = Literals(s);
        foreach (Match m in Assignment.Matches(s))
        {
            var p = m.Index + m.Length;
            var host = literals.FirstOrDefault(l => l.Start <= m.Index && m.Index < l.End);
            var opEnd = m.Groups["op"].Index + m.Groups["op"].Length;
            if (host.End > 0 && opEnd <= host.End)
            {
                // Anahtar ve değer aynı metnin içinde: bağlantı cümlesi, gömülü JSON, sorgu dizesi.
                if (p >= host.End || s[p] == '{') continue; // '{': interpolasyon deliği ya da log şablonu
                foreach (var quote in new[] { "\\\"", "\"\"", "'" })
                    if (string.CompareOrdinal(s, p, quote, 0, quote.Length) == 0)
                    {
                        p += quote.Length;
                        yield return (p, Find(s, quote, p, host.End));
                        p = -1;
                        break;
                    }
                if (p >= 0) yield return (p, Find(s, ";", p, host.End));
            }
            else if (literals.FirstOrDefault(l => l.Open == p && l.End > 0) is { End: > 0 } value)
            {
                if (!(value.Interpolated && value.End > value.Start && s[value.Start] == '{')) yield return (value.Start, value.End);
            }
            else if (p < s.Length && s[p] == '\'')
                yield return (p + 1, Find(s, "'", p + 1, s.Length));
            else if (IsConnectionStringPart(s, m, p))
                yield return (p, Math.Min(Find(s, ";", p, s.Length), Find(s, "\"", p, s.Length)));
        }
        foreach (Match m in SecurityKeyArgument.Matches(s))
            if (literals.FirstOrDefault(l => l.Open == m.Index + m.Length) is { End: > 0 } value) yield return (value.Start, value.End);
    }

    /// <summary>Önceki satırda başlayan çok satırlı metindeki <c>;Password=değer</c>; atamadan farkı '=' çevresinde boşluk olmamasıdır.</summary>
    private static bool IsConnectionStringPart(string s, Match m, int p) =>
        m.Value.EndsWith("=", StringComparison.Ordinal) && p < s.Length && s[p] != '{'
        && m.Groups["name"].Value.ToLowerInvariant() is "password" or "pwd"
        && s.AsSpan(0, m.Index).TrimEnd().EndsWith(";");

    /// <summary>Satırdaki C# metinleri: normal, verbatim, interpolasyonlu ve ham (<c>"""</c>). Kapanmayan metin satır sonuna kadar sürer.</summary>
    private static List<Literal> Literals(string s)
    {
        var result = new List<Literal>();
        for (var i = 0; i < s.Length; i++)
        {
            if (s[i] == '\'' && i + 2 < s.Length)
            {
                // Karakter sabiti ('"', '\\') metin başlatmaz.
                var close = s[i + 1] == '\\' ? i + 3 : i + 2;
                if (close < s.Length && s[close] == '\'') i = close;
                continue;
            }
            if (s[i] != '"') continue;

            var open = i;
            while (open > 0 && s[open - 1] is '$' or '@') open--;
            var verbatim = s.AsSpan(open, i - open).Contains('@');
            var interpolated = s.AsSpan(open, i - open).Contains('$');
            var run = 1;
            while (i + run < s.Length && s[i + run] == '"') run++;

            int start, end;
            if (!verbatim && run >= 3)
            {
                start = i + run;
                end = Find(s, new string('"', run), start, s.Length);
                i = end + run - 1;
            }
            else
            {
                start = i + 1;
                for (end = start; end < s.Length; end++)
                {
                    if (verbatim && s[end] == '"' && end + 1 < s.Length && s[end + 1] == '"') end++;
                    else if (!verbatim && s[end] == '\\') end++;
                    else if (s[end] == '"' || (!verbatim && s[end] is '\r' or '\n')) break;
                }
                end = Math.Min(end, s.Length);
                i = end;
            }
            result.Add(new Literal(open, start, end, interpolated));
        }
        return result;
    }

    // ------------------------------------------------------------------ yapılandırma ve diğer dosyalar

    private static IEnumerable<(int, int)> ConfigSpans(string s, string ext)
    {
        var xml = XmlExtensions.Contains(ext);
        if (xml)
        {
            foreach (var m in XmlPair.Matches(s).Concat(XmlElement.Matches(s)))
                if (SensitiveName.IsMatch(m.Groups["name"].Value) && m.Groups["v"].Value.Trim().Length > 0)
                    yield return (m.Groups["v"].Index, m.Groups["v"].Index + m.Groups["v"].Length);
        }

        var enclosing = EnclosingQuotes(s, escapes: !xml);
        foreach (Match m in Assignment.Matches(s))
        {
            // <add key="Ad" …>: "key" burada özniteliğin kendisi, değer "value" içinde.
            if (xml && m.Groups["name"].Value.Equals("key", StringComparison.OrdinalIgnoreCase)) continue;
            var p = m.Index + m.Length;
            if (p >= s.Length) continue;

            var outer = enclosing[m.Index];
            var inside = outer != '\0' && (!m.Groups["q"].Success || m.Groups["q"].Value != outer.ToString());
            var limit = inside ? EndOfQuoted(s, m.Index, outer, !xml) : s.Length;
            if (p >= limit) continue;

            if (string.CompareOrdinal(s, p, "\\\"", 0, 2) == 0) yield return (p + 2, Find(s, "\\\"", p + 2, limit));
            else if (s[p] is '"' or '\'') yield return (p + 1, Math.Min(limit, EndOfQuoted(s, p + 1, s[p], !xml)));
            else if (inside || xml || m.Groups["op"].Value == "=" && s.AsSpan(0, m.Index).IndexOfAny(';', '=') >= 0)
                yield return (p, EndOfConnectionValue(s, p, limit, xml));
            else if (ExpressionExtensions.Contains(ext) && m.Groups["op"].Value != "=" || IsExpressionFile(ext))
            {
                var end = p;
                while (end < s.Length && s[end] is not ('"' or '\'' or ';' or ',' or '}') && !char.IsWhiteSpace(s[end])) end++;
                if (end - p >= 2 && s[p..end] is not ("true" or "false" or "null")) yield return (p, end);
            }
            else yield return (p, s.AsSpan().TrimEnd().Length);
        }
    }

    private static bool IsExpressionFile(string ext) =>
        ExpressionExtensions.Contains(ext) && !ext.Equals(".json", StringComparison.OrdinalIgnoreCase);

    /// <summary>Bağlantı cümlesi değeri ';' ile biter; XML'de <c>&amp;amp;</c> gibi varlıkların ';' karakteri değerin parçasıdır.</summary>
    private static int EndOfConnectionValue(string s, int p, int limit, bool xml)
    {
        for (var i = p; i < limit; i++)
        {
            if (s[i] == ';' || (xml && s[i] == '<')) return i;
            if (!xml || s[i] != '&') continue;
            var j = i + 1;
            while (j < limit && (char.IsLetterOrDigit(s[j]) || s[j] == '#')) j++;
            if (j < limit && j > i + 1 && s[j] == ';') i = j;
        }
        return s.AsSpan(0, limit).TrimEnd().Length is var t && t > p ? t : limit;
    }

    /// <summary>Her konum için içinde bulunulan tırnak ('\0': tırnak dışı). Sözcük içindeki kesme işareti tırnak sayılmaz.</summary>
    private static char[] EnclosingQuotes(string s, bool escapes)
    {
        var map = new char[s.Length];
        var current = '\0';
        for (var i = 0; i < s.Length; i++)
        {
            map[i] = current;
            if (escapes && s[i] == '\\')
            {
                if (++i < s.Length) map[i] = current;
                continue;
            }
            if (current != '\0') { if (s[i] == current) current = '\0'; }
            else if (s[i] == '"' || (s[i] == '\'' && (i == 0 || !char.IsLetterOrDigit(s[i - 1])))) current = s[i];
        }
        return map;
    }

    private static int EndOfQuoted(string s, int from, char quote, bool escapes)
    {
        for (var i = from; i < s.Length; i++)
        {
            if (escapes && s[i] == '\\') i++;
            else if (s[i] == quote) return i;
        }
        return s.Length;
    }

    /// <summary><paramref name="value"/> metninin ilk yeri; yoksa <paramref name="limit"/>.</summary>
    private static int Find(string s, string value, int from, int limit)
    {
        if (from >= limit) return limit;
        var i = s.IndexOf(value, from, limit - from, StringComparison.Ordinal);
        return i < 0 ? limit : i;
    }
}
