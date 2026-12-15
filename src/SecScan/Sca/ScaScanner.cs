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
        findings.AddRange(CheckImages(collector.Images));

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

            foreach (var id in ids[i].Distinct())
            {
                var vuln = await _intel.GetOsvVulnAsync(id);
                if (vuln?["withdrawn"] is not null) continue; // geri çekilmiş advisory
                var aliases = vuln?["aliases"]?.AsArray().Select(a => a?.GetValue<string>()).Where(a => a is not null).Select(a => a!).ToList() ?? new();
                var cves = aliases.Where(a => a.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)).ToList();
                if (id.StartsWith("CVE-", StringComparison.OrdinalIgnoreCase)) cves.Add(id);

                var (sev, scoreText) = SeverityOf(vuln);
                var fixedIn = FixedVersion(vuln, pkg);
                var summary = vuln?["summary"]?.GetValue<string>() ?? FirstLine(vuln?["details"]?.GetValue<string>()) ?? id;
                var kevHit = cves.Select(c => kev.GetValueOrDefault(c)).FirstOrDefault(k => k is not null);
                var (sev2, malicious) = ApplyThreat(sev, id, kevHit is not null);
                sev = sev2;

                var refs = new List<string> { $"https://osv.dev/vulnerability/{id}" };
                refs.AddRange(vuln?["references"]?.AsArray().Select(r => r?["url"]?.GetValue<string>()).Where(u => u is not null).Take(3).Select(u => u!) ?? Enumerable.Empty<string>());
                var cwe = vuln?["database_specific"]?["cwe_ids"]?.AsArray().FirstOrDefault()?.GetValue<string>();

                // Proje başına bir bulgu: mesajdaki doğrudan/geçişli ve yaklaşık sürüm notu o projeye göredir.
                foreach (var f in FanOut(pkg, users, user =>
                {
                    var tags = new List<string> { id };
                    tags.AddRange(cves);
                    var msg = $"{user.Name} {user.Version} ({(user.Direct ? "doğrudan" : "geçişli")} bağımlılık) — {summary}";
                    if (user.Approximate)
                    {
                        tags.Add("approximate-version");
                        msg += $" Not: kesin sürüm bilinmiyor (lock dosyası yok veya sürüm aralığı/floating); aralığın alt sınırı {user.Version} varsayıldı.";
                    }
                    if (malicious)
                    {
                        tags.Add("malicious-package");
                        msg += " ⚠ Kötü amaçlı paket olarak işaretlenmiş (OSV MAL).";
                    }
                    if (kevHit is not null)
                    {
                        tags.Add("CISA-KEV");
                        msg += $" ⚠ CISA KEV: sahada aktif olarak istismar ediliyor (eklenme {kevHit.DateAdded}{(kevHit.Ransomware == "Known" ? ", fidye yazılımı kampanyalarında kullanıldı" : "")}).";
                    }
                    if (scoreText is not null) msg += $" {scoreText}.";
                    return new Finding
                    {
                        RuleId = BuiltinRules.ScaVuln,
                        Title = $"Zafiyetli bağımlılık: {user.Name} {user.Version}",
                        Severity = sev,
                        Confidence = user.Approximate ? Confidence.Medium : Confidence.High,
                        Category = "SCA",
                        Package = new PackageInfo(user.Ecosystem, user.Name, user.Version, user.Direct, id,
                            user.Scope, user.Approximate, fixedIn, null, kevHit is not null, malicious),
                        Message = msg,
                        Remediation = fixedIn is not null
                            ? $"{user.Name} paketini en az {fixedIn} sürümüne yükseltin{(user.Direct ? "" : " (geçişli bağımlılık: üst paketi güncelleyin veya doğrudan PackageReference ile sabitleyin)")}."
                            : "Düzeltilmiş sürüm bilinmiyor; paketi alternatifle değiştirmeyi veya etkilenen özelliği devre dışı bırakmayı değerlendirin.",
                        Cwe = cwe,
                        Owasp = "A06:2021 Vulnerable and Outdated Components",
                        References = new List<string>(refs),
                        Tags = tags
                    };
                }))
                    vulnFindings.Add((f, cves));
            }
        }

        var epss = await _intel.GetEpssAsync(vulnFindings.SelectMany(v => v.Cves));
        foreach (var (f, cves) in vulnFindings)
        {
            var best = cves.Select(c => epss.TryGetValue(c, out var s) ? s : (double?)null).Max();
            if (best is not null)
            {
                f.Package = f.Package! with { Epss = best };
                f.Tags.Add($"EPSS {best:P1}");
                f.Message += $" EPSS: önümüzdeki 30 günde istismar olasılığı %{best * 100:0.0}.";
            }
            findings.Add(f);
        }

        Log.Info($"  CISA KEV kataloğu: {kev.Count} kayıt; {vulnFindings.Count} paket zafiyeti eşleşti.");
        return findings;
    }

    /// <summary>MAL- advisory'si kötü amaçlı paket sayılır; MAL- ve KEV önemi kritiğe çıkarır.</summary>
    internal static (Severity Severity, bool Malicious) ApplyThreat(Severity sev, string advisoryId, bool kev)
    {
        var malicious = advisoryId.StartsWith("MAL-", StringComparison.OrdinalIgnoreCase);
        return (malicious || kev ? Severity.Critical : sev, malicious);
    }

    /// <summary>
    /// Bir paket×advisory için proje başına bir bulgu üretir. <paramref name="build"/> o projeye göre özetlenmiş
    /// kullanıcı kaydını alır (Direct = projede herhangi bir doğrudan kayıt; Approximate = hepsi yaklaşık);
    /// File ve Project projenin manifest yoluna ayarlanır.
    /// </summary>
    internal static List<Finding> FanOut(PackageRef pkg, IReadOnlyList<PackageRef> users, Func<PackageRef, Finding> build)
    {
        var result = new List<Finding>();
        foreach (var byProject in users.GroupBy(u => u.Project, StringComparer.OrdinalIgnoreCase))
        {
            var list = byProject.ToList();
            var perProject = pkg with
            {
                Project = list[0].Project,
                Direct = list.Any(u => u.Direct),
                Approximate = list.All(u => u.Approximate),
                Scope = PackageScope.Merge(list.Select(u => u.Scope))
            };
            var f = build(perProject);
            f.File = perProject.Project;
            f.Project = perProject.Project;
            result.Add(f);
        }
        return result;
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
                    RuleId = BuiltinRules.ScaEolFramework,
                    Title = $"Desteği bitmiş hedef framework: {tf}",
                    Severity = SeverityParser.Parse(eol.Severity),
                    Confidence = Confidence.High,
                    Category = "SCA",
                    File = project,
                    Project = project,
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
                    RuleId = string.IsNullOrEmpty(eol.Id) ? BuiltinRules.ScaEolPackage : eol.Id,
                    Title = $"Desteği bitmiş / terk edilmiş paket: {pkg.Name} {pkg.Version}",
                    Severity = SeverityParser.Parse(eol.Severity),
                    Confidence = Confidence.High,
                    Category = "SCA",
                    File = pkg.Project,
                    Project = pkg.Project,
                    Package = new PackageInfo(pkg.Ecosystem, pkg.Name, pkg.Version, pkg.Direct, null),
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

    /// <summary>Önem: GHSA'nın kendi derecesi → CVSS v3.x → CVSS v4.0 (yaklaşık) → Medium.</summary>
    internal static (Severity, string?) SeverityOf(JsonNode? vuln)
    {
        double? v3 = null, v4 = null;
        foreach (var s in vuln?["severity"]?.AsArray() ?? new JsonArray())
        {
            var vector = s?["score"]?.GetValue<string>();
            if (vector is null) continue;
            v3 = Cvss.BaseScoreV3(vector) ?? v3;
            v4 = Cvss.ApproxScoreV4(vector) ?? v4;
        }
        var score = v3 ?? v4;
        var label = v3 is not null ? $"CVSS {v3:0.0}" : v4 is not null ? $"CVSS 4.0 ≈{v4:0.0} (v3 karşılığı, yaklaşık)" : null;
        var text = vuln?["database_specific"]?["severity"]?.GetValue<string>();
        if (text is not null) return (SeverityParser.Parse(text), label);
        return score is not null ? (Cvss.FromScore(score.Value), label) : (Severity.Medium, null);
    }

    private IEnumerable<Finding> CheckImages(List<ImageRef> images)
    {
        foreach (var img in images)
        {
            foreach (var eol in _rules.Images)
            {
                if (!Regex.IsMatch(img.Image, eol.Pattern, RegexOptions.IgnoreCase)) continue;
                yield return new Finding
                {
                    RuleId = string.IsNullOrEmpty(eol.Id) ? BuiltinRules.ScaEolImage : eol.Id,
                    Title = $"Desteği bitmiş / sabitlenmemiş container imajı: {img.Image}",
                    Severity = SeverityParser.Parse(eol.Severity),
                    Confidence = Confidence.High,
                    Category = "SCA",
                    File = img.File,
                    Line = img.Line,
                    Snippet = "FROM " + img.Image,
                    Message = eol.Message,
                    Remediation = eol.Replacement is null ? "Desteklenen bir imaj sürümüne geçin." : $"Önerilen: {eol.Replacement}",
                    Owasp = "A06:2021 Vulnerable and Outdated Components",
                    References = eol.References
                };
                break;
            }
        }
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
