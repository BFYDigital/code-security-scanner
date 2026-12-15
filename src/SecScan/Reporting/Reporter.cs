using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecScan.Core;
using SecScan.Triage;

namespace SecScan.Reporting;

public sealed class ScanResult
{
    public string Source { get; init; } = "";
    public string? Target { get; init; }
    public DateTime StartedAt { get; init; } = DateTime.Now;
    public TimeSpan Duration { get; set; }
    public List<Finding> Findings { get; } = new();
    public List<EndpointInfo> Endpoints { get; } = new();
    public int RuleFiles { get; set; }
    /// <summary>Tarama/ayıklama uyarıları (örn. metni bulunamayan kurallar); yalnız doluysa rapora yazılır.</summary>
    public List<string> Warnings { get; } = new();
    /// <summary>--min-severity eşiği nedeniyle gösterilmeyen bulgular.</summary>
    public List<Finding> HiddenByMinSeverity { get; } = new();
    public Severity MinSeverity { get; set; } = Severity.Info;

    /// <summary>Önce kullanılan koddaki, sonra kullanılmayan metotlardaki bulgular; her biri önem sırasıyla.</summary>
    public IEnumerable<Finding> Ordered => Findings
        .OrderBy(f => f.Unused)
        .ThenByDescending(f => f.Severity)
        .ThenByDescending(f => f.Confidence)
        .ThenBy(f => f.Category)
        .ThenBy(f => f.File)
        .ThenBy(f => f.Line);

    public int Count(Severity s) => Findings.Count(f => f.Severity == s);
    public int CountUnused(Severity s) => Findings.Count(f => f.Severity == s && f.Unused);
    public int UnusedCount => Findings.Count(f => f.Unused);
}

public static class Reporter
{
    /// <summary>HTML kartında açık gösterilen kalem sayısı; gerisi iç içe "… +K yer daha" altında.</summary>
    public const int HtmlOpenItems = 20;
    /// <summary>Markdown kartında listelenen yer sayısı.</summary>
    public const int MarkdownPlaces = 5;

    private const string NotInProjectLabel = "projede yok";
    private const string UnusedLabel = "KULLANILMIYOR";
    private const string UnusedNote =
        "Bulundukları metodu taranan kodda çağıran yok. Önem dereceleri değişmez: metot kullanılmaya başlanırsa açık devreye girer. " +
        "En güvenli çözüm metodu silmektir; silinemiyorsa açığı yine kapatın. Başka bir çözümden veya yansıma (reflection) ile çağrılan metotlar burada görünebilir.";
    private const string SecondaryTitle = "Dolaylı ve geliştirme bağımlılıkları";
    private const string SecondaryNote = "package.json'daki ayrıma dayanır; paketlenen ön yüzde yanılabilir";
    private const string RootLabel = "(kök klasör)";

    public static List<string> Write(ReportModel model, string outputDir, IEnumerable<string> formats)
    {
        Directory.CreateDirectory(outputDir);
        var written = new List<string>();
        foreach (var fmt in formats.Select(f => f.ToLowerInvariant()).Distinct())
        {
            var (file, content) = fmt switch
            {
                "html" => ("secscan-report.html", Html(model)),
                "md" or "markdown" => ("secscan-report.md", Markdown(model)),
                "json" => ("secscan-report.json", Json(model)),
                _ => (null, null)
            };
            if (file is null) continue;
            var path = Path.Combine(outputDir, file);
            File.WriteAllText(path, content, new UTF8Encoding(false));
            written.Add(Path.GetFullPath(path));
        }
        return written;
    }

    // ---- ortak yardımcılar ----

    private static string HiddenLine(ScanResult r) =>
        $"--min-severity {r.MinSeverity.ToString().ToLowerInvariant()} nedeniyle {r.HiddenByMinSeverity.Count} bulgu gösterilmedi.";

    private static string NotInProjectLine(int n) => $"projede olmayan dosyalardan {n} bulgu (önemi düşürüldü)";

    private static string UnusedLine(int n) => $"{n} bulgu kullanılmayan kodda. {UnusedNote}";

    /// <summary>Karışık kartta kullanılmayan kalem sayısı; kartın tamamı kullanılmıyorsa etiket; yoksa null.</summary>
    private static string? UnusedSummary(FindingGroup g) =>
        g.UnusedCount == 0 ? null : g.Unused ? UnusedLabel : $"{g.UnusedCount} yer kullanılmayan kodda";

    private static string SevTr(Severity s) => s switch
    {
        Severity.Critical => "KRİTİK", Severity.High => "YÜKSEK", Severity.Medium => "ORTA", Severity.Low => "DÜŞÜK", _ => "BİLGİ"
    };

    private static string Emoji(Severity s) => s switch
    {
        Severity.Critical => "🔴", Severity.High => "🟠", Severity.Medium => "🟡", Severity.Low => "🔵", _ => "⚪"
    };

    private static string Dist(IReadOnlyDictionary<Severity, int> d)
    {
        var parts = d.Where(kv => kv.Value > 0).OrderByDescending(kv => kv.Key).Select(kv => $"{kv.Value} {SevTr(kv.Key)}").ToList();
        return parts.Count == 0 ? "—" : string.Join(" · ", parts);
    }

    private static string Places(FindingGroup g) => $"{g.PlaceCount} yer · {g.FileCount} dosya";

    private static Finding? TopFinding(FindingGroup g) => g.Items.SelectMany(i => i.Findings).FirstOrDefault();

    private static string? NonEmpty(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;

    /// <summary>Kartın düzeltme metni: paket kartında pakete özgü (bulgudaki) metin, kod kartında kural metni öncelikli.</summary>
    private static string? Fix(FindingGroup g)
    {
        var item = NonEmpty(TopFinding(g)?.Remediation);
        var rule = NonEmpty(g.Text.Remediation);
        return g.Category == ReportModel.ScaCategory ? item ?? rule : rule ?? item;
    }

    private static string? Cwe(FindingGroup g) => NonEmpty(g.Text.Cwe) ?? NonEmpty(TopFinding(g)?.Cwe);
    private static string? Owasp(FindingGroup g) => NonEmpty(g.Text.Owasp) ?? NonEmpty(TopFinding(g)?.Owasp);
    private static IReadOnlyList<string> Refs(FindingGroup g) =>
        g.Text.References.Count > 0 ? g.Text.References : (IReadOnlyList<string>?)TopFinding(g)?.References ?? Array.Empty<string>();

    /// <summary>
    /// Referans yalnız mutlak http/https adresiyse bağlantı olur. Referanslar OSV'den ve taranan reponun kendi kural dosyalarından
    /// gelebildiğinden <c>javascript:</c>, <c>data:</c> vb. adresler bağlantıya çevrilmez, düz metin gösterilir.
    /// </summary>
    internal static bool IsWebLink(string url) =>
        Uri.TryCreate(url.Trim(), UriKind.Absolute, out var u)
        && (u.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) || u.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        && url.TrimStart().StartsWith(u.Scheme + ":", StringComparison.OrdinalIgnoreCase);

    private static string MdRef(string url) => IsWebLink(url) && !url.Any(c => c is '<' or '>' || char.IsWhiteSpace(c)) ? $"<{url}>" : Code(url);

    private static string HtmlRef(string url) =>
        IsWebLink(url) ? $"<a href=\"{H(url.Trim())}\" target=\"_blank\" rel=\"noopener\">{H(url)}</a>" : $"<span class=\"ref\">{H(url)}</span>";

    /// <summary>Kart başlığı: kural başlığı; paket kartında paket adı, paketsiz SCA kaydında (çatı/imaj) bulgunun kendi başlığı.</summary>
    internal static string Title(FindingGroup g, PackageGroup? pkg)
    {
        if (pkg is null) return g.Text.Title;
        var p = g.Items.SelectMany(i => i.Findings).Select(f => f.Package).FirstOrDefault(x => x is not null);
        return p is not null ? $"{p.Name} ({p.Ecosystem})" : TopFinding(g)?.Title ?? g.Text.Title;
    }

    private static string PackageLine(PackageGroup p)
    {
        var parts = new List<string>();
        if (p.Versions.Count > 0) parts.Add("sürüm: " + string.Join(", ", p.Versions));
        if (p.RecommendedVersion is not null) parts.Add("önerilen: " + p.RecommendedVersion);
        else if (p.RecommendedUnknown) parts.Add("önerilen sürüm bilinmiyor");
        if (!p.Direct) parts.Add("dolaylı");
        if (p.Scope is "dev" or "test") parts.Add(p.Scope == "dev" ? "geliştirme" : "test");
        return string.Join(" · ", parts);
    }

    /// <summary>Proje kimliğinden görünen ad: kök "(kök klasör)"; aynı adlı projelerde ada klasör eklenir.</summary>
    internal sealed class Labels
    {
        private readonly Dictionary<string, string> _byId = new(StringComparer.OrdinalIgnoreCase);

        public Labels(ReportModel m)
        {
            var all = m.Projects
                .Concat(m.Applications.Select(a => a.App))
                .Concat(m.Applications.SelectMany(a => a.OwnLibraries).Select(l => l.Library))
                .Concat(m.SharedLibraries.Select(l => l.Library))
                .Concat(m.TestProjects.Select(t => t.Project))
                .GroupBy(p => p.Id, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
            var dup = all.Where(p => p.Id != ProjectIndex.RootId).GroupBy(p => p.Name, StringComparer.OrdinalIgnoreCase)
                .Where(g => g.Count() > 1).Select(g => g.Key).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var p in all)
                _byId[p.Id] = p.Id == ProjectIndex.RootId ? RootLabel
                    : !dup.Contains(p.Name) ? p.Name
                    : $"{p.Name} ({(string.IsNullOrEmpty(p.Dir) ? p.Id : p.Dir)})";
        }

        public string Of(string? id) =>
            string.IsNullOrEmpty(id) || id == ProjectIndex.RootId ? RootLabel : _byId.TryGetValue(id, out var l) ? l : id;
    }

    private static Dictionary<string, PackageGroup> PackagesById(ReportModel m) =>
        m.Packages.Main.Concat(m.Packages.Secondary).ToDictionary(p => p.Group.GroupId, StringComparer.Ordinal);

    /// <summary>Uygulama bölümü ve özet satırı (Summary, Applications ile aynı sırada üretilir).</summary>
    private static IEnumerable<(AppSection App, AppSummary? Sum)> AppRows(ReportModel m) =>
        m.Applications.Select((a, i) => (a, m.Summary.Count == m.Applications.Count ? m.Summary[i] : null));

    // ---- Markdown ----

    public static string Markdown(ReportModel m)
    {
        var r = m.Result;
        var labels = new Labels(m);
        var pkgs = PackagesById(m);
        var seenRules = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sb = new StringBuilder();
        sb.AppendLine("# SecScan Güvenlik Raporu").AppendLine();
        sb.AppendLine($"- **Kaynak:** `{r.Source}`");
        if (r.Target is not null) sb.AppendLine($"- **Hedef (DAST):** {r.Target}");
        sb.AppendLine($"- **Tarih:** {r.StartedAt:yyyy-MM-dd HH:mm}  |  **Süre:** {r.Duration.TotalSeconds:0.0} sn  |  **Kural dosyası:** {r.RuleFiles}");
        sb.AppendLine($"- **Bulgu:** {r.Findings.Count}  |  **Kart:** {m.Groups.Count}").AppendLine();

        foreach (var w in m.Warnings) sb.AppendLine($"> ⚠ {w}").AppendLine();
        if (r.HiddenByMinSeverity.Count > 0) sb.AppendLine($"> {HiddenLine(r)}").AppendLine();
        if (m.NotInProjectFindings > 0) sb.AppendLine($"> {NotInProjectLine(m.NotInProjectFindings)}").AppendLine();

        // Kullanılmayan kod sütunu ve notu yalnız böyle bir bulgu varsa yazılır.
        var unused = r.UnusedCount > 0;
        if (unused) sb.AppendLine($"> {UnusedLine(r.UnusedCount)}").AppendLine();

        sb.AppendLine(unused ? "| Önem | Bulgu | Kart | Kullanılmayan kodda (bulgu) |" : "| Önem | Bulgu | Kart |").AppendLine(unused ? "|---|---|---|---|" : "|---|---|---|");
        foreach (var s in Enum.GetValues<Severity>().Reverse())
            sb.AppendLine($"| {Emoji(s)} {SevTr(s)} | {r.Count(s)} | {m.Groups.Count(g => g.Severity == s)} |{(unused ? $" {r.CountUnused(s)} |" : "")}");
        sb.AppendLine();

        sb.AppendLine("## Özet").AppendLine();
        sb.AppendLine("| Uygulama | Kendi kodu (kart) | Paylaşılan kütüphanelerden (kart) |").AppendLine("|---|---|---|");
        foreach (var (app, sum) in AppRows(m))
            sb.AppendLine($"| {Md(labels.Of(app.App.Id))} | {(sum is null ? "—" : Dist(sum.Own))} | {(sum is null ? "—" : Dist(sum.Shared))} |");
        sb.AppendLine();

        sb.AppendLine("## Öncelikli 10").AppendLine();
        if (m.Top10.Count == 0) sb.AppendLine("_Bulgu yok._");
        var n = 0;
        foreach (var g in m.Top10)
            sb.AppendLine($"{++n}. {Emoji(g.Severity)} {SevTr(g.Severity)} **{Md(Title(g, pkgs.GetValueOrDefault(g.GroupId)))}** — `{g.RuleId}` · {Md(labels.Of(g.Project))} · {g.PlaceCount} yer");
        sb.AppendLine();

        void Cards(IEnumerable<FindingGroup> groups, string empty)
        {
            var any = false;
            foreach (var g in groups) { MdCard(sb, g, pkgs.GetValueOrDefault(g.GroupId), labels, seenRules); any = true; }
            if (!any) sb.AppendLine($"_{empty}_").AppendLine();
        }

        foreach (var (app, _) in AppRows(m))
        {
            sb.AppendLine($"## Uygulama: {Md(labels.Of(app.App.Id))}").AppendLine();
            if (app.Groups.Count > 0 || app.OwnLibraries.Count == 0) Cards(app.Groups, "Bu uygulamada bulgu yok.");
            foreach (var lib in app.OwnLibraries)
            {
                sb.AppendLine($"### kütüphane: {Md(labels.Of(lib.Library.Id))}").AppendLine();
                Cards(lib.Groups, "Bulgu yok.");
            }
        }

        sb.AppendLine("## Paylaşılan kütüphaneler").AppendLine();
        if (m.SharedLibraries.Count == 0) sb.AppendLine("_Paylaşılan kütüphanelerde bulgu yok._").AppendLine();
        foreach (var lib in m.SharedLibraries)
        {
            sb.AppendLine($"### {Md(labels.Of(lib.Library.Id))} ({UsersText(lib, labels)})").AppendLine();
            Cards(lib.Groups, "Bulgu yok.");
        }

        sb.AppendLine("## Test projeleri").AppendLine();
        if (m.TestProjects.Count == 0) sb.AppendLine("_Test projelerinde bulgu yok._").AppendLine();
        foreach (var t in m.TestProjects)
        {
            sb.AppendLine($"### {Md(labels.Of(t.Project.Id))}").AppendLine();
            Cards(t.Groups, "Bulgu yok.");
        }

        sb.AppendLine("## Paketler").AppendLine();
        Cards(m.Packages.Main.Select(p => p.Group), "Ana bağımlılıklarda bulgu yok.");
        if (m.Packages.Secondary.Count > 0)
        {
            sb.AppendLine($"### {SecondaryTitle} ({m.Packages.Secondary.Count}) — {SecondaryNote}").AppendLine();
            Cards(m.Packages.Secondary.Select(p => p.Group), "");
        }

        sb.AppendLine("## Saldırı Yüzeyi (Endpoint Envanteri)").AppendLine();
        if (r.Endpoints.Count == 0) sb.AppendLine("_Endpoint bulunamadı._");
        else
        {
            sb.AppendLine("| Metot | Route | Yetki | Proje | Konum |").AppendLine("|---|---|---|---|---|");
            foreach (var e in r.Endpoints.OrderBy(e => e.Route))
                sb.AppendLine($"| {e.HttpMethod} | `/{Md(e.Route)}` | {(e.AuthCommentedOut ? "❌ //[Authorize] KAPALI" : e.RequiresAuth ? Md(e.Auth) : "⚠ anonim")} | {Md(labels.Of(e.Project))} | `{Md(e.File)}:{e.Line}`{(e.NotInProject ? " " + NotInProjectLabel : "")} |");
        }
        return sb.ToString();
    }

    private static string UsersText(LibrarySection lib, Labels labels) =>
        lib.UsingApplications.Count == 0 ? "hiçbir uygulama kullanmıyor" : "kullanan: " + string.Join(", ", lib.UsingApplications.Select(labels.Of));

    private static void MdCard(StringBuilder sb, FindingGroup g, PackageGroup? pkg, Labels labels, HashSet<string> seenRules)
    {
        sb.AppendLine($"#### {Emoji(g.Severity)} {SevTr(g.Severity)} · {Md(Title(g, pkg))}").AppendLine();
        sb.AppendLine($"- **Kural:** `{g.RuleId}` · **Kategori:** {g.Category} · **Güven:** {g.Confidence} · **{Places(g)}** · {Dist(g.Distribution)}{(UnusedSummary(g) is { } us ? $" · **{us}**" : "")}");
        if (pkg is not null)
        {
            sb.AppendLine($"- **Proje:** {Md(labels.Of(g.Project))}");
            var line = PackageLine(pkg);
            if (line.Length > 0) sb.AppendLine($"- **Paket:** {line}");
        }
        sb.AppendLine();

        var fix = Fix(g);
        if (seenRules.Add(g.RuleId))
        {
            if (NonEmpty(g.Text.Description) is { } d) sb.AppendLine(OneLine(d)).AppendLine();
            if (NonEmpty(g.Text.Impact) is { } i) sb.AppendLine($"**Etki:** {OneLine(i)}").AppendLine();
            if (fix is not null) sb.AppendLine($"**Çözüm:** {OneLine(fix)}").AppendLine();
            if (NonEmpty(g.Text.Caution) is { } c) sb.AppendLine($"**Düzeltirken dikkat:** {OneLine(c)}").AppendLine();
            if (Cwe(g) is not null || Owasp(g) is not null) sb.AppendLine($"- **Sınıf:** {string.Join(" ", new[] { Cwe(g), Owasp(g) }.Where(x => x is not null))}");
            var refs = Refs(g);
            if (refs.Count > 0) sb.AppendLine("- **Referanslar:** " + string.Join(" · ", refs.Select(MdRef)));
            sb.AppendLine();
        }
        else
        {
            // Aynı kuralın metni ilk kartında; paket kartında düzeltme pakete özgü olduğundan yine yazılır.
            if (pkg is not null && fix is not null) sb.AppendLine($"**Çözüm:** {OneLine(fix)}").AppendLine();
            sb.AppendLine($"_Açıklama ve çözüm: `{g.RuleId}` kuralının ilk kartında._").AppendLine();
        }

        foreach (var item in g.Items.Take(MarkdownPlaces))
        {
            var loc = item.File is null ? "(dosya yok)" : item.Line > 0 ? $"{item.File}:{item.Line}" : item.File;
            var tags = new List<string>();
            if (item.Severity != g.Severity) tags.Add(SevTr(item.Severity));
            if (item.NotInProject) tags.Add(NotInProjectLabel);
            if (item.Unused) tags.Add(item.UnusedMember is null ? UnusedLabel : $"{UnusedLabel}: {Code(item.UnusedMember)}");
            var detail = item.Details.Count == 0 ? "" : " — " + Clip(OneLine(string.Join("; ", item.Details)), 160);
            sb.AppendLine($"- {Code(loc)}{(tags.Count > 0 ? " · " + string.Join(" · ", tags) : "")}{detail}");
        }
        if (g.Items.Count > MarkdownPlaces) sb.AppendLine($"- … +{g.Items.Count - MarkdownPlaces} yer daha");
        sb.AppendLine();

        // Örnek kod: yalnız ilk yerin parçası (boyutu sınırlı tutmak için).
        if (NonEmpty(g.Items[0].Snippet) is { } snippet)
        {
            var fence = new string('`', Math.Max(3, LongestRun(snippet, '`') + 1));
            sb.AppendLine(fence).AppendLine(snippet).AppendLine(fence).AppendLine();
        }
    }

    private static string Md(string s) => s.Replace("|", "\\|").Replace("\r", " ").Replace("\n", " ");

    private static string OneLine(string s) => string.Join(" ", s.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));

    private static string Clip(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    private static string Code(string s)
    {
        s = OneLine(s);
        return s.Contains('`') ? $"`` {s} ``" : $"`{s}`";
    }

    private static int LongestRun(string s, char c)
    {
        int best = 0, run = 0;
        foreach (var ch in s) { run = ch == c ? run + 1 : 0; best = Math.Max(best, run); }
        return best;
    }

    // ---- HTML ----

    /// <summary>HTML kaçışı: yalnız &amp; &lt; &gt; " ' (Türkçe harfler olduğu gibi kalır; WebUtility 160-255 aralığını sayısal varlığa çevirir).</summary>
    private static string H(string? s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new StringBuilder(s.Length + 16);
        foreach (var ch in s)
            sb.Append(ch switch { '&' => "&amp;", '<' => "&lt;", '>' => "&gt;", '"' => "&quot;", '\'' => "&#39;", _ => ch.ToString() });
        return sb.ToString();
    }

    public static string Html(ReportModel m)
    {
        var r = m.Result;
        var labels = new Labels(m);
        var pkgs = PackagesById(m);
        var sb = new StringBuilder();
        sb.Append(HtmlHead);
        sb.Append($"<header><h1>🛡️ SecScan Güvenlik Raporu</h1><div class=\"meta\">Kaynak: {H(r.Source)}");
        if (r.Target is not null) sb.Append($" &nbsp;|&nbsp; Hedef: {H(r.Target)}");
        sb.Append($" &nbsp;|&nbsp; {r.StartedAt:yyyy-MM-dd HH:mm} &nbsp;|&nbsp; {r.Duration.TotalSeconds:0.0} sn &nbsp;|&nbsp; {r.Findings.Count} bulgu · {m.Groups.Count} kart</div></header><main>");

        // 1. Üst özet
        sb.Append("<section id=\"summary\">");
        foreach (var w in m.Warnings) sb.Append($"<p class=\"warn\">⚠ {H(w)}</p>");
        if (r.HiddenByMinSeverity.Count > 0) sb.Append($"<p class=\"warn\">{H(HiddenLine(r))}</p>");
        if (m.NotInProjectFindings > 0) sb.Append($"<p class=\"warn\">{H(NotInProjectLine(m.NotInProjectFindings))}</p>");
        if (r.UnusedCount > 0) sb.Append($"<p class=\"unote\">{H(UnusedLine(r.UnusedCount))}</p>");
        sb.Append("<div class=\"cards\">");
        foreach (var s in Enum.GetValues<Severity>().Reverse())
        {
            var u = r.CountUnused(s);
            sb.Append($"<div class=\"card {s}\" data-sev=\"{s}\"><b>{m.Groups.Count(g => g.Severity == s)}</b>{SevTr(s)}<small>{r.Count(s)} bulgu</small>{(u > 0 ? $"<small>{u} kullanılmayan kodda</small>" : "")}</div>");
        }
        sb.Append("</div>");
        sb.Append("<table class=\"sum\"><tr><th>Uygulama</th><th>Kendi kodu (kart)</th><th>Paylaşılan kütüphanelerden (kart)</th></tr>");
        var appIndex = 0;
        foreach (var (app, sum) in AppRows(m))
            sb.Append($"<tr><td><a href=\"#app-{++appIndex}\">{H(labels.Of(app.App.Id))}</a></td><td>{(sum is null ? "—" : Dist(sum.Own))}</td><td>{(sum is null ? "—" : Dist(sum.Shared))}</td></tr>");
        sb.Append("</table><h2>Öncelikli 10</h2><ol id=\"top10\">");
        foreach (var g in m.Top10)
            sb.Append($"<li><a href=\"#{H(g.GroupId)}\"><span class=\"badge b-{g.Severity}\">{SevTr(g.Severity)}</span> {H(Title(g, pkgs.GetValueOrDefault(g.GroupId)))}</a> <span class=\"rid\">{H(g.RuleId)}</span> · {H(labels.Of(g.Project))} · {g.PlaceCount} yer</li>");
        sb.Append("</ol></section>");

        // Filtreler
        sb.Append("<div class=\"toolbar\"><input id=\"q\" placeholder=\"Ara: kural, dosya, mesaj, CVE…\"><select id=\"proj\"><option value=\"\">Tüm projeler</option>");
        foreach (var (id, label) in m.Groups.Select(g => g.Project).Distinct(StringComparer.Ordinal).Select(id => (id, labels.Of(id)))
                     .OrderBy(x => x.Item2, StringComparer.Ordinal))
            sb.Append($"<option value=\"{H(id)}\">{H(label)}</option>");
        sb.Append("</select><select id=\"cat\"><option value=\"\">Tüm kategoriler</option>");
        foreach (var c in m.Groups.Select(g => g.Category).Distinct().OrderBy(c => c, StringComparer.Ordinal)) sb.Append($"<option>{H(c)}</option>");
        sb.Append("</select>");
        if (r.UnusedCount > 0) sb.Append("<label><input type=\"checkbox\" id=\"hideUnused\"> Kullanılmayan kodu gizle</label>");
        sb.Append("</div>");

        // 2. Uygulamalar
        appIndex = 0;
        foreach (var (app, _) in AppRows(m))
        {
            sb.Append($"<section class=\"app\" data-project=\"{H(app.App.Id)}\" id=\"app-{++appIndex}\"><h2>Uygulama: {H(labels.Of(app.App.Id))}</h2>");
            foreach (var g in app.Groups) HtmlCard(sb, g, null, labels);
            if (app.Groups.Count == 0 && app.OwnLibraries.Count == 0) sb.Append("<p class=\"none\">Bu uygulamada bulgu yok.</p>");
            foreach (var lib in app.OwnLibraries)
            {
                sb.Append($"<div class=\"lib\" data-project=\"{H(lib.Library.Id)}\"><h3>kütüphane: {H(labels.Of(lib.Library.Id))}</h3>");
                foreach (var g in lib.Groups) HtmlCard(sb, g, null, labels);
                sb.Append("</div>");
            }
            sb.Append("</section>");
        }

        // 3. Paylaşılan kütüphaneler, test projeleri (kapalı)
        sb.Append("<section id=\"shared-libs\"><h2>Paylaşılan kütüphaneler</h2>");
        if (m.SharedLibraries.Count == 0) sb.Append("<p class=\"none\">Paylaşılan kütüphanelerde bulgu yok.</p>");
        foreach (var lib in m.SharedLibraries)
        {
            sb.Append($"<div class=\"lib\" data-project=\"{H(lib.Library.Id)}\"><h3>{H(labels.Of(lib.Library.Id))} <span class=\"users\">{H(UsersText(lib, labels))}</span></h3>");
            foreach (var g in lib.Groups) HtmlCard(sb, g, null, labels);
            sb.Append("</div>");
        }
        sb.Append("</section>");

        sb.Append($"<section id=\"test-projects\"><details><summary class=\"h2\">Test projeleri ({m.TestProjects.Sum(t => t.Groups.Count)} kart)</summary>");
        if (m.TestProjects.Count == 0) sb.Append("<p class=\"none\">Test projelerinde bulgu yok.</p>");
        foreach (var t in m.TestProjects)
        {
            sb.Append($"<div class=\"lib\" data-project=\"{H(t.Project.Id)}\"><h3>{H(labels.Of(t.Project.Id))}</h3>");
            foreach (var g in t.Groups) HtmlCard(sb, g, null, labels);
            sb.Append("</div>");
        }
        sb.Append("</details></section>");

        // 4. Paketler
        sb.Append($"<section id=\"packages\"><h2>Paketler ({m.Packages.Main.Count + m.Packages.Secondary.Count} kart)</h2>");
        if (m.Packages.Main.Count == 0) sb.Append("<p class=\"none\">Ana bağımlılıklarda bulgu yok.</p>");
        foreach (var p in m.Packages.Main) HtmlCard(sb, p.Group, p, labels);
        if (m.Packages.Secondary.Count > 0)
        {
            sb.Append($"<details class=\"secondary\"><summary class=\"h3\">{SecondaryTitle} ({m.Packages.Secondary.Count}) <span class=\"note\">{SecondaryNote}</span></summary>");
            foreach (var p in m.Packages.Secondary) HtmlCard(sb, p.Group, p, labels);
            sb.Append("</details>");
        }
        sb.Append("</section>");

        // 5. Endpoint envanteri (kapalı, en sonda)
        sb.Append($"<section id=\"endpoints\"><details><summary class=\"h2\">Saldırı Yüzeyi ({r.Endpoints.Count} endpoint)</summary>");
        if (r.Endpoints.Count == 0) sb.Append("<p class=\"none\">Endpoint bulunamadı.</p>");
        else
        {
            sb.Append("<table><tr><th>Metot</th><th>Route</th><th>Yetki</th><th>Proje</th><th>Konum</th></tr>");
            foreach (var e in r.Endpoints.OrderBy(e => e.RequiresAuth).ThenBy(e => e.Route))
            {
                var auth = e.AuthCommentedOut ? "<span class=\"anon\">❌ //[Authorize] KAPALI</span>"
                    : e.RequiresAuth ? H(e.Auth) : "<span class=\"anon\">⚠ anonim</span>";
                var nip = e.NotInProject ? $" <span class=\"nip\">{NotInProjectLabel}</span>" : "";
                sb.Append($"<tr><td>{H(e.HttpMethod)}</td><td><code>/{H(e.Route)}</code></td><td>{auth}</td><td>{H(labels.Of(e.Project))}</td><td><code>{H(e.File)}:{e.Line}</code>{nip}</td></tr>");
            }
            sb.Append("</table>");
        }
        sb.Append("</details></section>");

        sb.Append(HtmlScript);
        return sb.ToString();
    }

    private static void HtmlCard(StringBuilder sb, FindingGroup g, PackageGroup? pkg, Labels labels)
    {
        sb.Append($"<details class=\"g {g.Severity}{(g.Unused ? " unused" : "")}\" id=\"{H(g.GroupId)}\" data-sev=\"{g.Severity}\" data-project=\"{H(g.Project)}\" data-cat=\"{H(g.Category)}\"><summary>");
        sb.Append($"<span class=\"badge b-{g.Severity}\">{SevTr(g.Severity)}</span><strong>{H(Title(g, pkg))}</strong><span class=\"rid\">{H(g.RuleId)}</span>");
        if (pkg is not null)
        {
            sb.Append($"<span class=\"cat\">{H(labels.Of(g.Project))}</span>");
            var line = PackageLine(pkg);
            if (line.Length > 0) sb.Append($"<span class=\"ver\">{H(line)}</span>");
        }
        sb.Append($"<span class=\"cnt\">{Places(g)}</span><span class=\"dist\">{Dist(g.Distribution)}</span>");
        if (UnusedSummary(g) is { } us) sb.Append($"<span class=\"unused-b\">{us}</span>");
        sb.Append("</summary><div class=\"body\">");

        if (NonEmpty(g.Text.Description) is { } d) sb.Append($"<p>{H(d)}</p>");
        if (NonEmpty(g.Text.Impact) is { } i) sb.Append($"<p class=\"impact\"><b>Etki:</b> {H(i)}</p>");
        if (Fix(g) is { } fix) sb.Append($"<p class=\"fix\"><b>Çözüm:</b> {H(fix)}</p>");
        if (NonEmpty(g.Text.Caution) is { } c) sb.Append($"<div class=\"caution\"><h4>Düzeltirken dikkat</h4><p>{H(c)}</p></div>");
        var cls = new[] { Cwe(g), Owasp(g) }.Where(x => x is not null).Select(H).ToList();
        sb.Append($"<p class=\"meta\">Güven: {g.Confidence}{string.Concat(cls.Select(x => " · " + x))}</p>");
        var refs = Refs(g);
        if (refs.Count > 0)
            sb.Append("<p class=\"meta\">" + string.Join(" · ", refs.Select(HtmlRef)) + "</p>");

        sb.Append("<div class=\"items\">");
        HtmlItems(sb, g, g.Items.Take(HtmlOpenItems));
        if (g.Items.Count > HtmlOpenItems)
        {
            sb.Append($"<details class=\"more\"><summary>… +{g.Items.Count - HtmlOpenItems} yer daha</summary>");
            HtmlItems(sb, g, g.Items.Skip(HtmlOpenItems));
            sb.Append("</details>");
        }
        sb.Append("</div></div></details>");
    }

    /// <summary>Dosya → kalem listesi; dosyalar kalem sırasındaki ilk görünüşe göre.</summary>
    private static void HtmlItems(StringBuilder sb, FindingGroup g, IEnumerable<GroupItem> items)
    {
        foreach (var file in items.GroupBy(i => i.File ?? "", StringComparer.Ordinal))
        {
            sb.Append($"<div class=\"file{(file.All(i => i.Unused) ? " unused" : "")}\"><code>{H(file.Key.Length == 0 ? "(dosya yok)" : file.Key)}</code><ul>");
            foreach (var item in file)
            {
                sb.Append($"<li{(item.Unused ? " class=\"unused\"" : "")} data-item=\"{H(item.ItemId)}\">");
                if (item.Line > 0) sb.Append($"<span class=\"ln\">satır {item.Line}</span>");
                if (item.Severity != g.Severity) sb.Append($"<span class=\"badge b-{item.Severity}\">{SevTr(item.Severity)}</span>");
                if (item.NotInProject) sb.Append($"<span class=\"nip\">{NotInProjectLabel}</span>");
                if (item.Unused) sb.Append($"<span class=\"unused-b\">{UnusedLabel}{(item.UnusedMember is null ? "" : ": " + H(item.UnusedMember))}</span>");
                foreach (var d in item.Details) sb.Append($"<div class=\"det\">{H(d)}</div>");
                if (NonEmpty(item.Snippet) is { } s) sb.Append($"<pre>{H(s)}</pre>");
                sb.Append("</li>");
            }
            sb.Append("</ul></div>");
        }
    }

    private const string HtmlHead = """
<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>SecScan Raporu</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--c:#b00020;--h:#e65100;--m:#f9a825;--l:#1565c0;--i:#607d8b}
body{font-family:Segoe UI,system-ui,sans-serif;margin:0;background:#f5f6f8;color:#1d1d1f}
header{background:#14213d;color:#fff;padding:20px 32px}header h1{margin:0 0 6px;font-size:22px}
header .meta{color:inherit;opacity:.8;font-size:13px}
main{padding:20px 32px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.card{background:#fff;border-radius:8px;padding:12px 18px;min-width:110px;box-shadow:0 1px 3px #0002;cursor:pointer;border-top:4px solid #999;user-select:none}
.card.off{opacity:.35}.card b{font-size:26px;display:block}.card small{display:block;font-size:11px;color:#666}
.Critical{border-color:var(--c)}.High{border-color:var(--h)}.Medium{border-color:var(--m)}.Low{border-color:var(--l)}.Info{border-color:var(--i)}
.toolbar{margin:8px 0 14px;display:flex;gap:10px;flex-wrap:wrap;position:sticky;top:0;background:#f5f6f8;padding:8px 0;z-index:1}
.toolbar input,.toolbar select{padding:7px 10px;border:1px solid #ccc;border-radius:6px;font-size:14px}
.toolbar input{flex:1;min-width:260px}
.warn{background:#fff8e1;border-left:4px solid #f9a825;padding:8px 12px;border-radius:4px;font-size:13px}
details.g{background:#fff;border-radius:8px;margin:8px 0;box-shadow:0 1px 2px #0001;border-left:5px solid #999}
details.g>summary{padding:10px 14px;cursor:pointer;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.badge{font-size:11px;font-weight:700;color:#fff;padding:3px 7px;border-radius:4px}
.b-Critical{background:var(--c)}.b-High{background:var(--h)}.b-Medium{background:var(--m);color:#222}.b-Low{background:var(--l)}.b-Info{background:var(--i)}
.cat{font-size:11px;background:#e3e7ee;padding:2px 6px;border-radius:4px}.rid{font-family:Consolas,monospace;font-size:12px;color:#555}
.ver{font-size:12px;color:#333}.cnt{font-size:12px;color:#555;margin-left:auto}.dist{font-size:11px;color:#777}
.body{padding:4px 18px 14px}.body pre{background:#1e1e1e;color:#dcdcdc;padding:10px;border-radius:6px;overflow:auto;font-size:12.5px;margin:6px 0}
.fix{background:#e8f5e9;border-left:4px solid #2e7d32;padding:8px 12px;border-radius:4px}
.impact{color:#5d1a1a}.caution{background:#fff3e0;border-left:4px solid #e65100;padding:4px 12px;border-radius:4px}.caution h4{margin:6px 0 2px;font-size:13px}
.meta{font-size:12px;color:#555}
.file{margin:8px 0}.file>code{font-size:12.5px;font-weight:600}.file ul{margin:4px 0;padding-left:20px}.file li{margin:4px 0}
.ln{font-family:Consolas,monospace;font-size:12px;color:#333;margin-right:6px}.det{font-size:13px;margin:2px 0}
.nip{font-size:11px;background:#eceff1;color:#455a64;border:1px solid #b0bec5;padding:1px 6px;border-radius:4px;margin:0 4px}
.unused-b{font-size:11px;font-weight:700;color:#555;background:#e0e0e0;border:1px dashed #888;padding:1px 6px;border-radius:4px;margin:0 4px}
details.g.unused{opacity:.85;background:#fafafa}.unote{background:#f3f3f3;border-left:4px solid #888;padding:8px 12px;border-radius:4px;font-size:13px;color:#444}
.toolbar label{display:flex;align-items:center;gap:5px;font-size:14px}.toolbar label input{flex:none;min-width:0}body.hide-unused .unused{display:none!important}
details.more>summary,details.secondary>summary{cursor:pointer;color:#1565c0;margin:6px 0}
.note{font-size:12px;color:#666;font-weight:400}.users{font-size:12px;color:#666;font-weight:400}.none{color:#666;font-size:13px}
summary.h2{font-size:1.5em;font-weight:700;margin:28px 0 8px;cursor:pointer}summary.h3{font-size:1.15em;font-weight:700}
section.app,#shared-libs,#packages{margin-top:10px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}th,td{border:1px solid #e1e4e8;padding:6px 8px;text-align:left}
th{background:#eef1f5}td code{font-size:12px}.anon{color:var(--c);font-weight:600}
#top10 li{margin:4px 0}#top10 a{color:inherit;text-decoration:none}
h2{margin-top:28px}
</style></head><body>
""";

    private const string HtmlScript = """
</main><script>
const off=new Set(),q=document.getElementById('q'),cat=document.getElementById('cat'),proj=document.getElementById('proj'),hu=document.getElementById('hideUnused');
function apply(){const t=q.value.toLowerCase(),c=cat.value,p=proj.value;document.querySelectorAll('details.g').forEach(d=>{
const ok=!off.has(d.dataset.sev)&&(!c||d.dataset.cat===c)&&(!p||d.dataset.project===p)&&(!t||d.textContent.toLowerCase().includes(t));d.style.display=ok?'':'none';});}
document.querySelectorAll('.card').forEach(c=>c.onclick=()=>{const s=c.dataset.sev;off.has(s)?off.delete(s):off.add(s);c.classList.toggle('off');apply();});
q.oninput=apply;cat.onchange=apply;proj.onchange=apply;if(hu)hu.onchange=()=>document.body.classList.toggle('hide-unused',hu.checked);
function openHash(){const id=decodeURIComponent(location.hash.slice(1)),el=id&&document.getElementById(id);if(!el)return;
for(let e=el;e;e=e.parentElement)if(e.tagName==='DETAILS')e.open=true;el.scrollIntoView();}
window.addEventListener('hashchange',openHash);openHash();
</script></body></html>
""";

    // ---- JSON ----

    public static string Json(ReportModel m)
    {
        var r = m.Result;
        return JsonSerializer.Serialize(new
        {
            r.Source, r.Target, r.StartedAt, DurationSeconds = r.Duration.TotalSeconds,
            Summary = Enum.GetValues<Severity>().ToDictionary(s => s.ToString(), r.Count),
            UnusedSummary = Enum.GetValues<Severity>().ToDictionary(s => s.ToString(), r.CountUnused),
            Findings = r.Ordered.Select(f => new
            {
                f.RuleId, f.Title, f.Severity, f.Confidence, f.Category, f.File, f.Line, f.Snippet, f.Message,
                f.Remediation, f.Cwe, f.Owasp, f.References, f.Tags, f.Location, f.Fingerprint,
                f.GroupId, f.ItemId, Project = string.IsNullOrEmpty(f.Project) ? ProjectIndex.RootId : f.Project,
                Suppressed = false, SuppressedReason = (string?)null, f.Detail, f.NotInProject, f.RuleFamily, f.Unused, f.UnusedMember
            }),
            Endpoints = r.Endpoints.Select(e => new
            {
                e.Controller, e.Action, e.HttpMethod, e.Route, e.Auth, e.AuthCommentedOut, e.File, e.Line, e.Parameters, e.RequiresAuth,
                e.Project, e.NotInProject
            }),
            Groups = m.Groups.Select(g => new
            {
                g.GroupId, g.RuleId, g.RuleFamily, g.Project, g.Category, g.Text.Title, g.Text.Description, g.Text.Impact,
                Remediation = Fix(g), g.Text.Caution, g.Severity, g.Confidence,
                Distribution = g.Distribution.OrderByDescending(kv => kv.Key).ToDictionary(kv => kv.Key.ToString(), kv => kv.Value),
                g.PlaceCount, g.FileCount, g.UnusedCount, ItemIds = g.Items.Select(i => i.ItemId)
            }),
            Projects = m.Projects.Select(p => new { p.Id, p.Name, Role = p.Role.ToString().ToLowerInvariant(), p.UsingApplications }),
            SuppressedSummary = new { MinSeverity = r.HiddenByMinSeverity.Count }
        }, new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() }, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
    }
}
