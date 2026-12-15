using System.Text.RegularExpressions;
using SecScan.Core;
using SecScan.Rules;

namespace SecScan.Analyzers;

public sealed class PatternRuleAnalyzer
{
    private readonly RuleSet _rules;

    public PatternRuleAnalyzer(RuleSet rules) => _rules = rules;

    public IEnumerable<Finding> Analyze(SourceFiles files, string category)
    {
        var compiled = _rules.Rules
            .Where(r => r.Category.Equals(category, StringComparison.OrdinalIgnoreCase))
            .Select(Compile)
            .Where(c => c is not null)
            .Select(c => c!)
            .ToList();

        var results = new List<Finding>();
        // Kaynak bulgunun ham satırı yalnız bellekte tutulur (kopyayla karşılaştırmak için); hiçbir yere yazılmaz.
        var bySourceLine = new Dictionary<(string RuleId, string Raw), Finding>();

        foreach (var file in files.Files)
        {
            var rel = files.Relative(file);
            var applicable = compiled.Where(c => c.Files.Any(g => g.IsMatch(rel)) && !c.Excludes.Any(g => g.IsMatch(rel))).ToList();
            foreach (var (finding, raw) in ScanFile(files, file, rel, applicable, category))
            {
                results.Add(finding);
                bySourceLine.TryAdd((finding.RuleId, raw), finding);
            }
        }

        if (category.Equals("CONFIG", StringComparison.OrdinalIgnoreCase) && files.BuildOutputFiles.Count > 0)
        {
            var buildRules = compiled.Where(c => c.Rule.ScanBuildOutput).ToList();
            foreach (var file in files.BuildOutputFiles)
            {
                var rel = files.Relative(file);
                // Kopyaların adı kaynaktan farklıdır (App.config → App.dll.config); dosya deseni yerine yalnız dışlama uygulanır.
                var applicable = buildRules.Where(c => !c.Excludes.Any(g => g.IsMatch(rel))).ToList();
                foreach (var (finding, raw) in ScanFile(files, file, rel, applicable, category))
                {
                    if (bySourceLine.TryGetValue((finding.RuleId, raw), out var source))
                        source.Message += $" (ayrıca derleme çıktısında: {rel})";
                    else
                        results.Add(finding);
                }
            }
            results.AddRange(BuildOutputGroups(files));
        }

        return results;
    }

    private IEnumerable<(Finding Finding, string Raw)> ScanFile(SourceFiles files, string file, string rel, List<CompiledRule> applicable, string category)
    {
        if (applicable.Count == 0) yield break;

        var text = files.Read(file);
        var lines = text.Split('\n');

        foreach (var rule in applicable)
        {
            if (rule.MustContain.Any(r => !r.IsMatch(text))) continue;
            if (rule.MustNotContain.Any(r => r.IsMatch(text))) continue;

            foreach (var (line, snippet) in Matches(rule, text, lines))
            {
                var severity = rule.Rule.SeverityValue;
                if (rule.Rule.Secret)
                {
                    if (EvaluateSecret(rule, rel, snippet) is not { } contextual) continue;
                    severity = contextual;
                }
                else if (rule.NotPatterns.Any(r => r.IsMatch(snippet))) continue;
                if (Suppression.IsSuppressed(lines, line, rule.Rule.Id)) continue;

                yield return (new Finding
                {
                    RuleId = rule.Rule.Id,
                    Title = rule.Rule.Title,
                    Severity = severity,
                    Confidence = rule.Rule.ConfidenceValue,
                    Category = category.ToUpperInvariant(),
                    File = rel,
                    Line = line,
                    Snippet = Trim(SecretMasker.Mask(snippet, rel)),
                    Message = rule.Rule.Message,
                    Remediation = rule.Rule.Remediation,
                    Cwe = rule.Rule.Cwe,
                    Owasp = rule.Rule.Owasp,
                    References = rule.Rule.References
                }, snippet.Trim());
            }
        }
    }

    /// <summary>
    /// Sır kuralı: satırdaki her eşleşme ayrı değerlendirilir; dışlama desenleri ve yer tutucu kontrolü yalnız o eşleşmeye
    /// uygulanır. Böylece aynı satırdaki boş veya şablon değerli başka bir anahtar gerçek sırrı gizleyemez.
    /// </summary>
    private static Severity? EvaluateSecret(CompiledRule rule, string rel, string snippet)
    {
        foreach (var p in rule.Patterns)
            foreach (Match m in p.Matches(snippet))
            {
                if (rule.NotPatterns.Any(n => n.IsMatch(m.Value))) continue;
                if (SecretContext.Evaluate(rel, snippet, m.Value, rule.Rule.SeverityValue) is { } s) return s;
            }
        return null;
    }

    /// <summary>CFG-BUILD-001: projede (bin/obj/publish'in üst klasörü) git'te izlenen derleme çıktısı dosyaları, proje başına bir bulgu.</summary>
    private static IEnumerable<Finding> BuildOutputGroups(SourceFiles files)
    {
        foreach (var g in files.BuildOutputFiles.Select(files.Relative).GroupBy(ProjectOfBuildOutput).OrderBy(g => g.Key, StringComparer.Ordinal))
        {
            var list = g.OrderBy(f => f, StringComparer.Ordinal).ToList();
            yield return new Finding
            {
                RuleId = BuiltinRules.BuildOutputTracked,
                Title = "",
                Severity = Severity.Low,
                Confidence = Confidence.High,
                Category = "CONFIG",
                File = list[0],
                Message = $"{g.Key} projesinde derleme çıktısındaki {list.Count} yapılandırma dosyası git'te izleniyor; içlerindeki bağlantı cümleleri ve anahtarlar her derlemede yeniden repoya girer.",
            };
        }
    }

    private static string ProjectOfBuildOutput(string rel)
    {
        var parts = rel.Split('/');
        var i = Array.FindIndex(parts, p => p.Equals("bin", StringComparison.OrdinalIgnoreCase)
                                            || p.Equals("obj", StringComparison.OrdinalIgnoreCase)
                                            || p.Equals("publish", StringComparison.OrdinalIgnoreCase));
        return i <= 0 ? "." : string.Join('/', parts[..i]);
    }

    private static IEnumerable<(int Line, string Snippet)> Matches(CompiledRule rule, string text, string[] lines)
    {
        if (rule.Rule.Multiline)
        {
            foreach (var p in rule.Patterns)
            {
                foreach (Match m in p.Matches(text))
                {
                    var line = text.AsSpan(0, m.Index).Count('\n') + 1;
                    yield return (line, lines[line - 1]);
                }
            }
            yield break;
        }

        for (var i = 0; i < lines.Length; i++)
        {
            if (rule.Patterns.Any(p => p.IsMatch(lines[i])))
                yield return (i + 1, lines[i]);
        }
    }

    private static string Trim(string s)
    {
        s = s.Trim();
        return s.Length > 240 ? s[..240] + "…" : s;
    }

    private static CompiledRule? Compile(PatternRule r)
    {
        try
        {
            var opts = RegexOptions.Compiled | (r.CaseSensitive ? RegexOptions.None : RegexOptions.IgnoreCase);
            if (r.Multiline) opts |= RegexOptions.Singleline;
            Regex[] C(IEnumerable<string> p) => p.Select(x => new Regex(x, opts, TimeSpan.FromSeconds(2))).ToArray();
            return new CompiledRule(r,
                r.Files.Select(Glob.ToRegex).ToArray(),
                r.ExcludeFiles.Select(Glob.ToRegex).ToArray(),
                C(r.Patterns), C(r.NotPatterns), C(r.FileMustContain), C(r.FileMustNotContain));
        }
        catch (ArgumentException ex)
        {
            Log.Warn($"Kural {r.Id} geçersiz regex içeriyor: {ex.Message}");
            return null;
        }
    }

    private sealed record CompiledRule(PatternRule Rule, Regex[] Files, Regex[] Excludes, Regex[] Patterns,
        Regex[] NotPatterns, Regex[] MustContain, Regex[] MustNotContain);
}
