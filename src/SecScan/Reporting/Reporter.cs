using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SecScan.Core;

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

    /// <summary>Findings in live code first, then those in unused methods; each by severity.</summary>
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
    public static List<string> Write(ScanResult result, string outputDir, IEnumerable<string> formats)
    {
        Directory.CreateDirectory(outputDir);
        var written = new List<string>();
        foreach (var fmt in formats.Select(f => f.ToLowerInvariant()).Distinct())
        {
            var (file, content) = fmt switch
            {
                "html" => ("secscan-report.html", Html(result)),
                "md" or "markdown" => ("secscan-report.md", Markdown(result)),
                "json" => ("secscan-report.json", Json(result)),
                _ => (null, null)
            };
            if (file is null) continue;
            var path = Path.Combine(outputDir, file);
            File.WriteAllText(path, content, new UTF8Encoding(false));
            written.Add(Path.GetFullPath(path));
        }
        return written;
    }

    private static string SevTr(Severity s) => s switch
    {
        Severity.Critical => "KRİTİK", Severity.High => "YÜKSEK", Severity.Medium => "ORTA", Severity.Low => "DÜŞÜK", _ => "BİLGİ"
    };

    private static string Emoji(Severity s) => s switch
    {
        Severity.Critical => "🔴", Severity.High => "🟠", Severity.Medium => "🟡", Severity.Low => "🔵", _ => "⚪"
    };

    public static string Markdown(ScanResult r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# SecScan Güvenlik Raporu").AppendLine();
        sb.AppendLine($"- **Kaynak:** `{r.Source}`");
        if (r.Target is not null) sb.AppendLine($"- **Hedef (DAST):** {r.Target}");
        sb.AppendLine($"- **Tarih:** {r.StartedAt:yyyy-MM-dd HH:mm}  |  **Süre:** {r.Duration.TotalSeconds:0.0} sn  |  **Kural dosyası:** {r.RuleFiles}").AppendLine();

        sb.AppendLine("| Önem | Adet | Kullanılmayan kodda |").AppendLine("|---|---|---|");
        foreach (var s in Enum.GetValues<Severity>().Reverse()) sb.AppendLine($"| {Emoji(s)} {SevTr(s)} | {r.Count(s)} | {r.CountUnused(s)} |");
        sb.AppendLine();

        var ordered = r.Ordered.ToList();
        var i = 0;
        void Table(string title, IEnumerable<Finding> list, string? note = null)
        {
            sb.AppendLine($"## {title}").AppendLine();
            if (note is not null) sb.AppendLine(note).AppendLine();
            sb.AppendLine("| # | Önem | Kategori | Kural | Başlık | Konum |").AppendLine("|---|---|---|---|---|---|");
            foreach (var f in list)
                sb.AppendLine($"| {++i} | {Emoji(f.Severity)} {SevTr(f.Severity)} | {f.Category} | `{f.RuleId}` | {Md(f.Title)} | `{Md(f.Location)}`{(f.Unused ? $" ({Md(f.UnusedMember ?? "")})" : "")} |");
            sb.AppendLine();
        }
        Table("Bulgular", ordered.Where(f => !f.Unused));
        if (r.UnusedCount > 0)
            Table($"Kullanılmayan Koddaki Bulgular ({r.UnusedCount})", ordered.Where(f => f.Unused), UnusedNote);

        i = 0;
        foreach (var f in ordered)
        {
            sb.AppendLine($"### {++i}. {Emoji(f.Severity)} {Md(f.Title)}{(f.Unused ? " — ⚪ KULLANILMIYOR" : "")}").AppendLine();
            sb.AppendLine($"- **Kural:** `{f.RuleId}`  |  **Önem:** {SevTr(f.Severity)}  |  **Güven:** {f.Confidence}  |  **Kategori:** {f.Category}");
            sb.AppendLine($"- **Konum:** `{f.Location}`");
            if (f.Unused) sb.AppendLine($"- **Kullanılmayan metot:** `{f.UnusedMember}` (taranan kodda çağıranı yok)");
            if (f.Cwe is not null || f.Owasp is not null) sb.AppendLine($"- **Sınıf:** {f.Cwe} {f.Owasp}");
            if (f.Tags.Count > 0) sb.AppendLine($"- **Etiketler:** {string.Join(", ", f.Tags)}");
            sb.AppendLine().AppendLine(f.Message).AppendLine();
            if (!string.IsNullOrWhiteSpace(f.Snippet)) sb.AppendLine("```").AppendLine(f.Snippet).AppendLine("```").AppendLine();
            if (!string.IsNullOrWhiteSpace(f.Remediation)) sb.AppendLine($"**Çözüm:** {f.Remediation}").AppendLine();
            if (f.References.Count > 0) sb.AppendLine("**Referanslar:** " + string.Join(" · ", f.References.Select(x => $"<{x}>"))).AppendLine();
        }

        if (r.Endpoints.Count > 0)
        {
            sb.AppendLine("## Saldırı Yüzeyi (Endpoint Envanteri)").AppendLine();
            sb.AppendLine("| Metot | Route | Yetki | Konum |").AppendLine("|---|---|---|---|");
            foreach (var e in r.Endpoints.OrderBy(e => e.Route))
                sb.AppendLine($"| {e.HttpMethod} | `/{Md(e.Route)}` | {(e.AuthCommentedOut ? "❌ //[Authorize] KAPALI" : e.RequiresAuth ? Md(e.Auth) : "⚠ anonim")} | `{e.File}:{e.Line}` |");
        }
        return sb.ToString();
    }

    private const string UnusedNote =
        "Bu bulgular, taranan kodda hiçbir yerden çağrılmayan metotların içinde. Önem dereceleri aynıdır: " +
        "metot ileride kullanılırsa açık devreye girer. En güvenli çözüm metodu silmektir; silinemiyorsa açığı yine kapatın. " +
        "Not: başka bir çözümden/projeden veya yansıma (reflection) ile çağrılan metotlar burada görünebilir.";

    private static string Md(string s) => s.Replace("|", "\\|").Replace("\n", " ");

    private static string H(string? s) => WebUtility.HtmlEncode(s ?? "");

    public static string Html(ScanResult r)
    {
        var sb = new StringBuilder();
        sb.Append("""
<!doctype html><html lang="tr"><head><meta charset="utf-8"><title>SecScan Raporu</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--c:#b00020;--h:#e65100;--m:#f9a825;--l:#1565c0;--i:#607d8b}
body{font-family:Segoe UI,system-ui,sans-serif;margin:0;background:#f5f6f8;color:#1d1d1f}
header{background:#14213d;color:#fff;padding:20px 32px}header h1{margin:0 0 6px;font-size:22px}
header .meta{opacity:.8;font-size:13px}
main{padding:20px 32px}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.card{background:#fff;border-radius:8px;padding:12px 18px;min-width:110px;box-shadow:0 1px 3px #0002;cursor:pointer;border-top:4px solid #999;user-select:none}
.card.off{opacity:.35}.card b{font-size:26px;display:block}
.Critical{border-color:var(--c)}.High{border-color:var(--h)}.Medium{border-color:var(--m)}.Low{border-color:var(--l)}.Info{border-color:var(--i)}
.toolbar{margin:8px 0 14px;display:flex;gap:10px;flex-wrap:wrap}
.toolbar input,.toolbar select{padding:7px 10px;border:1px solid #ccc;border-radius:6px;font-size:14px}
.toolbar input{flex:1;min-width:260px}
details.f{background:#fff;border-radius:8px;margin:8px 0;box-shadow:0 1px 2px #0001;border-left:5px solid #999}
details.f summary{padding:10px 14px;cursor:pointer;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
.badge{font-size:11px;font-weight:700;color:#fff;padding:3px 7px;border-radius:4px}
.b-Critical{background:var(--c)}.b-High{background:var(--h)}.b-Medium{background:var(--m);color:#222}.b-Low{background:var(--l)}.b-Info{background:var(--i)}
.cat{font-size:11px;background:#e3e7ee;padding:2px 6px;border-radius:4px}.rid{font-family:Consolas,monospace;font-size:12px;color:#555}
.loc{font-family:Consolas,monospace;font-size:12px;color:#555;margin-left:auto}
.body{padding:4px 18px 14px}.body pre{background:#1e1e1e;color:#dcdcdc;padding:10px;border-radius:6px;overflow:auto;font-size:12.5px}
.fix{background:#e8f5e9;border-left:4px solid #2e7d32;padding:8px 12px;border-radius:4px}
.tags span{display:inline-block;background:#fdecea;color:#8a1c1c;font-size:11px;padding:2px 6px;border-radius:4px;margin:2px}
table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}th,td{border:1px solid #e1e4e8;padding:6px 8px;text-align:left}
th{background:#eef1f5}td code{font-size:12px}.anon{color:var(--c);font-weight:600}
h2{margin-top:28px}
.card small{display:block;font-size:11px;color:#777;margin-top:2px}
.unused-b{font-size:11px;font-weight:700;color:#555;background:#e0e0e0;border:1px dashed #888;padding:2px 6px;border-radius:4px}
details.f.unused{opacity:.85;background:#fafafa}
.unote{background:#f3f3f3;border-left:4px solid #888;padding:8px 12px;border-radius:4px;font-size:13px;color:#444}
.toolbar label{display:flex;align-items:center;gap:5px;font-size:14px}
</style></head><body>
""");
        sb.Append($"<header><h1>🛡️ SecScan Güvenlik Raporu</h1><div class=\"meta\">Kaynak: {H(r.Source)}");
        if (r.Target is not null) sb.Append($" &nbsp;|&nbsp; Hedef: {H(r.Target)}");
        sb.Append($" &nbsp;|&nbsp; {r.StartedAt:yyyy-MM-dd HH:mm} &nbsp;|&nbsp; {r.Duration.TotalSeconds:0.0} sn &nbsp;|&nbsp; {r.Findings.Count} bulgu</div></header><main>");

        sb.Append("<div class=\"cards\">");
        foreach (var s in Enum.GetValues<Severity>().Reverse())
        {
            var u = r.CountUnused(s);
            sb.Append($"<div class=\"card {s}\" data-sev=\"{s}\"><b>{r.Count(s)}</b>{SevTr(s)}{(u > 0 ? $"<small>{u} kullanılmayan kodda</small>" : "")}</div>");
        }
        sb.Append("</div>");

        var cats = r.Findings.Select(f => f.Category).Distinct().OrderBy(c => c);
        sb.Append("<div class=\"toolbar\"><input id=\"q\" placeholder=\"Ara: kural, dosya, mesaj, CVE…\"><select id=\"cat\"><option value=\"\">Tüm kategoriler</option>");
        foreach (var c in cats) sb.Append($"<option>{H(c)}</option>");
        sb.Append("</select>");
        if (r.UnusedCount > 0) sb.Append("<label><input type=\"checkbox\" id=\"hideUnused\"> Kullanılmayan kodu gizle</label>");
        sb.Append("</div><div id=\"list\">");

        var ordered = r.Ordered.ToList();
        var unusedHeaderWritten = false;
        if (r.UnusedCount > 0) sb.Append($"<h2>Bulgular ({ordered.Count(f => !f.Unused)})</h2>");
        foreach (var f in ordered)
        {
            if (f.Unused && !unusedHeaderWritten)
            {
                unusedHeaderWritten = true;
                sb.Append($"<div class=\"usec\"><h2>Kullanılmayan Koddaki Bulgular ({r.UnusedCount})</h2><p class=\"unote\">{H(UnusedNote)}</p></div>");
            }
            sb.Append($"<details class=\"f {f.Severity}{(f.Unused ? " unused" : "")}\" data-sev=\"{f.Severity}\" data-cat=\"{H(f.Category)}\" data-unused=\"{(f.Unused ? 1 : 0)}\"><summary>");
            sb.Append($"<span class=\"badge b-{f.Severity}\">{SevTr(f.Severity)}</span><span class=\"cat\">{H(f.Category)}</span>");
            if (f.Unused) sb.Append("<span class=\"unused-b\" title=\"Bu metodu taranan kodda çağıran yok\">KULLANILMIYOR</span>");
            sb.Append($"<strong>{H(f.Title)}</strong><span class=\"rid\">{H(f.RuleId)}</span><span class=\"loc\">{H(f.Location)}</span></summary><div class=\"body\">");
            if (f.Unused) sb.Append($"<p class=\"unote\"><b>{H(f.UnusedMember)}</b> metodunu taranan kodda çağıran yok. Önem derecesi değişmedi: metot kullanılmaya başlanırsa açık devreye girer. Kullanılmıyorsa silin.</p>");
            sb.Append($"<p>{H(f.Message)}</p>");
            if (!string.IsNullOrWhiteSpace(f.Snippet)) sb.Append($"<pre>{H(f.Snippet)}</pre>");
            sb.Append($"<p style=\"font-size:12px;color:#555\">Güven: {f.Confidence} {(f.Cwe is null ? "" : " · " + H(f.Cwe))} {(f.Owasp is null ? "" : " · " + H(f.Owasp))}</p>");
            if (f.Tags.Count > 0) sb.Append("<div class=\"tags\">" + string.Concat(f.Tags.Select(t => $"<span>{H(t)}</span>")) + "</div>");
            if (!string.IsNullOrWhiteSpace(f.Remediation)) sb.Append($"<p class=\"fix\"><b>Çözüm:</b> {H(f.Remediation)}</p>");
            if (f.References.Count > 0)
                sb.Append("<p style=\"font-size:12px\">" + string.Join(" · ", f.References.Select(x => $"<a href=\"{H(x)}\" target=\"_blank\" rel=\"noopener\">{H(x)}</a>")) + "</p>");
            sb.Append("</div></details>");
        }
        sb.Append("</div>");

        if (r.Endpoints.Count > 0)
        {
            sb.Append($"<h2>Saldırı Yüzeyi ({r.Endpoints.Count} endpoint)</h2><table><tr><th>Metot</th><th>Route</th><th>Yetki</th><th>Konum</th></tr>");
            foreach (var e in r.Endpoints.OrderBy(e => e.RequiresAuth).ThenBy(e => e.Route))
            {
                var auth = e.AuthCommentedOut ? "<span class=\"anon\">❌ //[Authorize] KAPALI</span>"
                    : e.RequiresAuth ? H(e.Auth) : "<span class=\"anon\">⚠ anonim</span>";
                sb.Append($"<tr><td>{e.HttpMethod}</td><td><code>/{H(e.Route)}</code></td><td>{auth}</td><td><code>{H(e.File)}:{e.Line}</code></td></tr>");
            }
            sb.Append("</table>");
        }

        sb.Append("""
</main><script>
const off=new Set();const q=document.getElementById('q'),cat=document.getElementById('cat'),hu=document.getElementById('hideUnused');
function apply(){const t=q.value.toLowerCase(),c=cat.value,h=hu&&hu.checked;document.querySelectorAll('details.f').forEach(d=>{
const ok=!off.has(d.dataset.sev)&&(!c||d.dataset.cat===c)&&!(h&&d.dataset.unused==='1')&&(!t||d.textContent.toLowerCase().includes(t));d.style.display=ok?'':'none';});
document.querySelectorAll('.usec').forEach(s=>s.style.display=h?'none':'');}
document.querySelectorAll('.card').forEach(c=>c.onclick=()=>{const s=c.dataset.sev;off.has(s)?off.delete(s):off.add(s);c.classList.toggle('off');apply();});
q.oninput=apply;cat.onchange=apply;if(hu)hu.onchange=apply;
</script></body></html>
""");
        return sb.ToString();
    }

    public static string Json(ScanResult r) => JsonSerializer.Serialize(new
    {
        r.Source, r.Target, r.StartedAt, DurationSeconds = r.Duration.TotalSeconds,
        Summary = Enum.GetValues<Severity>().ToDictionary(s => s.ToString(), r.Count),
        UnusedSummary = Enum.GetValues<Severity>().ToDictionary(s => s.ToString(), r.CountUnused),
        Findings = r.Ordered, r.Endpoints
    }, new JsonSerializerOptions { WriteIndented = true, Converters = { new JsonStringEnumConverter() }, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping });
}
