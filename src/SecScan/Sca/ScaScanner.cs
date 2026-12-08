using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SecScan.Core;
using SecScan.Rules;

namespace SecScan.Sca;

public sealed class ScaScanner
{
    private readonly RuleSet _rules;
    private readonly ThreatIntel _intel;

    public ScaScanner(RuleSet rules, ThreatIntel intel)
    {
        _rules = rules;
        _intel = intel;
    }

    public async Task<List<Finding>> ScanAsync(SourceFiles files)
    {
        var collector = new PackageCollector();
        collector.Collect(files);
        var findings = new List<Finding>();
        Log.Info($"  {collector.Packages.Count} paket bulundu ({collector.Packages.Count(p => p.Direct)} doğrudan).");

        findings.AddRange(CheckFrameworks(collector));
        findings.AddRange(CheckEol(collector.Packages));

        // Query each distinct package/version once, then fan out to every project using it.
        var distinct = collector.Packages
            .GroupBy(p => (p.Ecosystem, Name: p.Name.ToLowerInvariant(), p.Version))
            .Select(g => g.First())
            .ToList();
        var ids = await _intel.QueryOsvAsync(distinct);
        var kev = await _intel.GetKevAsync();

        var vulnFindings = new List<(Finding F, List<string> Cves)>();
        for (var i = 0; i < distinct.Count; i++)
        {
            var pkg = distinct[i];
            var users = collector.Packages
                .Where(p => p.Ecosystem == pkg.Ecosystem && p.Name.Equals(pkg.Name, StringComparison.OrdinalIgnoreCase) && p.Version == pkg.Version)
                .ToList();
            var direct = users.Any(u => u.Direct);
            var projects = string.Join(", ", users.Select(u => u.Project).Distinct());

            foreach (var id in ids[i].Distinct())
            {
                var vuln = await _intel.GetOsvVulnAsync(id);
                var aliases = vuln?["aliases"]?.AsArray().Select(a => a?.GetValue<string>()).Where(a => a is not null).Select(a => a!).ToList() ?? new();
                var cves = aliases.Where(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)).ToList();
                if (id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) cves.Add(id);

                var (sev, score) = SeverityOf(vuln);
                var fixedIn = FixedVersion(vuln, pkg);
                var summary = vuln?["summary"]?.GetValue<string>() ?? FirstLine(vuln?["details"]?.GetValue<string>()) ?? id;
                var tags = new List<string> { id };
                tags.AddRange(cves);
                var msg = $"{pkg.Name} {pkg.Version} ({(direct ? "doğrudan" : "geçişli")} bağımlılık) — {summary}";

                var kevHit = cves.Select(c => kev.GetValueOrDefault(c)).FirstOrDefault(k => k is not null);
                if (kevHit is not null)
                {
                    sev = Severity.Critical;
                    tags.Add("CISA-KEV");
                    msg += $" ⚠ CISA KEV: sahada aktif olarak istismar ediliyor (eklenme {kevHit.DateAdded}{(kevHit.Ransomware == "Known" ? ", fidye yazılımı kampanyalarında kullanıldı" : "")}).";
                }
                if (score is not null) msg += $" CVSS {score:0.0}.";

                var refs = new List<string> { $"https://osv.dev/vulnerability/{id}" };
                refs.AddRange(vuln?["references"]?.AsArray().Select(r => r?["url"]?.GetValue<string>()).Where(u => u is not null).Take(3).Select(u => u!) ?? Enumerable.Empty<string>());

                vulnFindings.Add((new Finding
                {
                    RuleId = "SCA-VULN",
                    Title = $"Zafiyetli bağımlılık: {pkg.Name} {pkg.Version}",
                    Severity = sev,
                    Confidence = Confidence.High,
                    Category = "SCA",
                    File = projects,
                    Message = msg,
                    Remediation = fixedIn is not null
                        ? $"{pkg.Name} paketini en az {fixedIn} sürümüne yükseltin{(direct ? "" : " (geçişli bağımlılık: üst paketi güncelleyin veya doğrudan PackageReference ile sabitleyin)")}."
                        : "Düzeltilmiş sürüm bilinmiyor; paketi alternatifle değiştirmeyi veya etkilenen özelliği devre dışı bırakmayı değerlendirin.",
                    Cwe = vuln?["database_specific"]?["cwe_ids"]?.AsArray().FirstOrDefault()?.GetValue<string>(),
                    Owasp = "A06:2021 Vulnerable and Outdated Components",
                    References = refs,
                    Tags = tags
                }, cves));
            }
        }

        var epss = await _intel.GetEpssAsync(vulnFindings.SelectMany(v => v.Cves));
        foreach (var (f, cves) in vulnFindings)
        {
            var best = cves.Select(c => epss.TryGetValue(c, out var s) ? s : (double?)null).Max();
            if (best is not null)
            {
                f.Tags.Add($"EPSS {best:P1}");
                f.Message += $" EPSS: önümüzdeki 30 günde istismar olasılığı %{best * 100:0.0}.";
            }
            findings.Add(f);
        }

        Log.Info($"  CISA KEV kataloğu: {kev.Count} kayıt; {vulnFindings.Count} paket zafiyeti eşleşti.");
        return findings;
    }

    private IEnumerable<Finding> CheckFrameworks(PackageCollector c)
    {
        foreach (var (project, tf, line) in c.Frameworks)
        {
            foreach (var eol in _rules.Frameworks)
            {
                if (!Regex.IsMatch(tf, eol.Pattern, RegexOptions.IgnoreCase)) continue;
                yield return new Finding
                {
                    RuleId = "SCA-EOL-FRAMEWORK",
                    Title = $"Desteği bitmiş hedef framework: {tf}",
                    Severity = SeverityParser.Parse(eol.Severity),
                    Confidence = Confidence.High,
                    Category = "SCA",
                    File = project,
                    Line = line,
                    Snippet = tf,
                    Message = eol.Message,
                    Remediation = "Desteklenen bir .NET sürümüne (LTS) yükseltin.",
                    Owasp = "A06:2021 Vulnerable and Outdated Components",
                    References = { "https://dotnet.microsoft.com/platform/support/policy/dotnet-core" }
                };
                break;
            }
        }
    }

    private IEnumerable<Finding> CheckEol(List<PackageRef> packages)
    {
        foreach (var pkg in packages.Where(p => p.Direct))
        {
            foreach (var eol in _rules.Packages)
            {
                if (!eol.Ecosystem.Equals(pkg.Ecosystem, StringComparison.OrdinalIgnoreCase)) continue;
                var match = eol.Name.Length > 2 && eol.Name.StartsWith('/') && eol.Name.EndsWith('/')
                    ? Regex.IsMatch(pkg.Name, eol.Name[1..^1], RegexOptions.IgnoreCase)
                    : eol.Name.Equals(pkg.Name, StringComparison.OrdinalIgnoreCase);
                if (!match) continue;
                if (eol.Below is not null && VersionComparer.Compare(pkg.Version, eol.Below) >= 0) continue;

                yield return new Finding
                {
                    RuleId = string.IsNullOrEmpty(eol.Id) ? "SCA-EOL-PACKAGE" : eol.Id,
                    Title = $"Desteği bitmiş / terk edilmiş paket: {pkg.Name} {pkg.Version}",
                    Severity = SeverityParser.Parse(eol.Severity),
                    Confidence = Confidence.High,
                    Category = "SCA",
                    File = pkg.Project,
                    Snippet = $"{pkg.Name} {pkg.Version}",
                    Message = eol.Message,
                    Remediation = eol.Replacement is null ? "Bakımı süren bir alternatife geçin." : $"Önerilen alternatif: {eol.Replacement}",
                    Owasp = "A06:2021 Vulnerable and Outdated Components",
                    References = eol.References
                };
                break;
            }
        }
    }

    private static (Severity, double?) SeverityOf(JsonNode? vuln)
    {
        double? score = null;
        foreach (var s in vuln?["severity"]?.AsArray() ?? new JsonArray())
        {
            var vector = s?["score"]?.GetValue<string>();
            if (vector is null) continue;
            score = Cvss.BaseScoreV3(vector) ?? score;
        }
        var text = vuln?["database_specific"]?["severity"]?.GetValue<string>();
        if (text is not null) return (SeverityParser.Parse(text), score);
        return score is not null ? (Cvss.FromScore(score.Value), score) : (Severity.Medium, null);
    }

    private static string? FixedVersion(JsonNode? vuln, PackageRef pkg)
    {
        var fixes = new List<string>();
        foreach (var a in vuln?["affected"]?.AsArray() ?? new JsonArray())
        {
            if (!string.Equals(a?["package"]?["name"]?.GetValue<string>(), pkg.Name, StringComparison.OrdinalIgnoreCase)) continue;
            foreach (var r in a?["ranges"]?.AsArray() ?? new JsonArray())
                foreach (var e in r?["events"]?.AsArray() ?? new JsonArray())
                    if (e?["fixed"]?.GetValue<string>() is { } f) fixes.Add(f);
        }
        return fixes.Where(f => VersionComparer.Compare(f, pkg.Version) > 0)
            .OrderBy(f => f, Comparer<string>.Create(VersionComparer.Compare))
            .FirstOrDefault();
    }

    private static string? FirstLine(string? s) => s?.Split('\n').FirstOrDefault()?.Trim();
}
