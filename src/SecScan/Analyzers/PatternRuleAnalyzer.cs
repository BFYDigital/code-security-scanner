using System.Text.RegularExpressions;
using SecScan.Core;
using SecScan.Rules;

namespace SecScan.Analyzers;

public sealed class PatternRuleAnalyzer
{
    private static readonly Regex SecretValue = new(
        @"(?<=(?:password|pwd|secret|token|key|apikey|api_key)\s*[""']?\s*[:=]\s*[""']?)[^""';\s,}]{2,}",
        RegexOptions.IgnoreCase);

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

        foreach (var file in files.Files)
        {
            var rel = files.Relative(file);
            var applicable = compiled.Where(c => c.Files.Any(g => g.IsMatch(rel)) && !c.Excludes.Any(g => g.IsMatch(rel))).ToList();
            if (applicable.Count == 0) continue;

            var text = files.Read(file);
            var lines = text.Split('\n');

            foreach (var rule in applicable)
            {
                if (rule.MustContain.Any(r => !r.IsMatch(text))) continue;
                if (rule.MustNotContain.Any(r => r.IsMatch(text))) continue;

                foreach (var (line, snippet) in Matches(rule, text, lines))
                {
                    if (rule.NotPatterns.Any(r => r.IsMatch(snippet))) continue;
                    if (Suppression.IsSuppressed(lines, line, rule.Rule.Id)) continue;

                    yield return new Finding
                    {
                        RuleId = rule.Rule.Id,
                        Title = rule.Rule.Title,
                        Severity = rule.Rule.SeverityValue,
                        Confidence = rule.Rule.ConfidenceValue,
                        Category = category.ToUpperInvariant(),
                        File = rel,
                        Line = line,
                        Snippet = Trim(SecretValue.Replace(snippet, "****")),
                        Message = rule.Rule.Message,
                        Remediation = rule.Rule.Remediation,
                        Cwe = rule.Rule.Cwe,
                        Owasp = rule.Rule.Owasp,
                        References = rule.Rule.References
                    };
                }
            }
        }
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
