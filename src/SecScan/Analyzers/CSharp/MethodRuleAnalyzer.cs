using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;
using SecScan.Rules;
using RuleSet = SecScan.Rules.RuleSet;

namespace SecScan.Analyzers.CSharp;

/// <summary>
/// YAML "method-rules" kurallarını Roslyn sözdizimi ağacı üzerinde değerlendirir. Metin yerine yapıya baktığı için
/// satır bölünmesi, araya giren yorum/öznitelik veya biçim farkı sonucu etkilemez; yorum satırındaki öznitelik sayılmaz.
/// </summary>
public sealed class MethodRuleAnalyzer
{
    private static readonly string[] VerbAttributes = { "HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "HttpHead", "HttpOptions" };
    private static readonly string[] Verbs = { "Get", "Post", "Put", "Delete", "Patch", "Head", "Options" };

    private readonly CSharpProject _project;
    private readonly RuleSet _rules;

    public MethodRuleAnalyzer(CSharpProject project, RuleSet rules)
    {
        _project = project;
        _rules = rules;
    }

    public IEnumerable<Finding> Analyze()
    {
        var compiled = _rules.MethodRules.Select(Compile).Where(c => c is not null).Select(c => c!).ToList();
        if (compiled.Count == 0) yield break;

        foreach (var (tree, rel) in _project.Trees)
        {
            var applicable = compiled.Where(c => c.Files.Any(g => g.IsMatch(rel)) && !c.Excludes.Any(g => g.IsMatch(rel))).ToList();
            if (applicable.Count == 0) continue;

            foreach (var method in tree.GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>())
            {
                foreach (var rule in applicable)
                {
                    if (!Matches(rule, method)) continue;

                    var line = method.Identifier.GetLocation().GetLineSpan().StartLinePosition.Line + 1;
                    var lines = _project.LinesOf(method);
                    if (Suppression.IsSuppressed(lines, line, rule.Rule.Id) || _project.IsSuppressed(method, rule.Rule.Id)) continue;

                    var snippet = line <= lines.Length ? lines[line - 1].Trim() : method.Identifier.Text;
                    var owner = (method.Parent as TypeDeclarationSyntax)?.Identifier.Text;
                    yield return new Finding
                    {
                        RuleId = rule.Rule.Id,
                        Title = rule.Rule.Title,
                        Severity = rule.Rule.SeverityValue,
                        Confidence = rule.Rule.ConfidenceValue,
                        Category = "SAST",
                        File = rel,
                        Line = line,
                        Snippet = snippet.Length > 240 ? snippet[..240] + "…" : snippet,
                        Message = rule.Rule.Message,
                        Remediation = rule.Rule.Remediation,
                        Cwe = rule.Rule.Cwe,
                        Owasp = rule.Rule.Owasp,
                        References = rule.Rule.References,
                        Tags = owner is null ? new() : new() { $"{owner}.{method.Identifier.Text}" }
                    };
                }
            }
        }
    }

    private static bool Matches(CompiledMethodRule r, MethodDeclarationSyntax m)
    {
        var cls = m.Parent as ClassDeclarationSyntax;
        switch (r.Rule.Scope)
        {
            case "action" when !CSharpProject.IsAction(m):
            case "controller" when cls is null || !CSharpProject.IsController(cls):
                return false;
        }

        if (r.Name is not null && !r.Name.IsMatch(m.Identifier.Text)) return false;

        var attrs = r.Rule.AttributeScope switch
        {
            "method" => AttrNames(m.AttributeLists),
            "class" => cls is null ? new List<string>() : AttrNames(cls.AttributeLists),
            _ => AttrNames(m.AttributeLists).Concat(cls is null ? Enumerable.Empty<string>() : AttrNames(cls.AttributeLists)).ToList()
        };
        if (!r.HasAttribute.All(rx => attrs.Any(rx.IsMatch))) return false;
        if (r.MissingAttribute.Any(rx => attrs.Any(rx.IsMatch))) return false;

        if (r.Rule.HttpMethods.Count > 0)
        {
            var verbs = HttpVerbsOf(m, cls);
            if (verbs is not null && !verbs.Overlaps(r.Rule.HttpMethods.Select(v => v.ToUpperInvariant()))) return false;
        }

        if (r.Rule.Parameter is not null && !m.ParameterList.Parameters.Any(p => ParameterMatches(r, p))) return false;

        if (r.BodyContains.Length > 0 || r.BodyNotContains.Length > 0)
        {
            var body = BodyText(m);
            if (!r.BodyContains.All(rx => rx.IsMatch(body))) return false;
            if (r.BodyNotContains.Any(rx => rx.IsMatch(body))) return false;
        }
        return true;
    }

    private static bool ParameterMatches(CompiledMethodRule r, ParameterSyntax p)
    {
        if (r.ParamName is not null && !r.ParamName.IsMatch(p.Identifier.Text)) return false;
        if (r.ParamType is not null && !r.ParamType.IsMatch(p.Type?.ToString() ?? "")) return false;
        var attrs = AttrNames(p.AttributeLists);
        if (!r.ParamHasAttribute.All(rx => attrs.Any(rx.IsMatch))) return false;
        return !r.ParamMissingAttribute.Any(rx => attrs.Any(rx.IsMatch));
    }

    /// <summary>Metodun kabul ettiği HTTP fiilleri; null = her fiil (fiil özniteliği yok).</summary>
    internal static HashSet<string>? HttpVerbsOf(MethodDeclarationSyntax m, ClassDeclarationSyntax? cls)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var a in CSharpProject.Attributes(m.AttributeLists))
        {
            var n = CSharpProject.AttrName(a);
            if (VerbAttributes.Contains(n)) set.Add(n[4..].ToUpperInvariant());
            else if (n == "AcceptVerbs" && a.ArgumentList is not null)
            {
                foreach (var arg in a.ArgumentList.Arguments)
                {
                    foreach (var tok in arg.Expression.DescendantNodesAndSelf())
                    {
                        if (tok is LiteralExpressionSyntax lit && lit.IsKind(SyntaxKind.StringLiteralExpression)) set.Add(lit.Token.ValueText.ToUpperInvariant());
                        else if (tok is MemberAccessExpressionSyntax ma) set.Add(ma.Name.Identifier.Text.ToUpperInvariant());
                    }
                }
            }
        }
        if (set.Count > 0) return set;

        // Web API 2 (ApiController) konvansiyonu: fiil öneki yoksa yalnız POST.
        if (cls?.BaseList?.Types.Any(t => t.ToString().EndsWith("ApiController", StringComparison.Ordinal)) == true)
        {
            var prefix = Verbs.FirstOrDefault(v => m.Identifier.Text.StartsWith(v, StringComparison.OrdinalIgnoreCase));
            return new HashSet<string>(StringComparer.OrdinalIgnoreCase) { (prefix ?? "Post").ToUpperInvariant() };
        }
        return null;
    }

    private static List<string> AttrNames(SyntaxList<AttributeListSyntax> lists) =>
        CSharpProject.Attributes(lists).Select(CSharpProject.AttrName).ToList();

    /// <summary>Yorumlar çıkarılmış metot gövdesi.</summary>
    private static string BodyText(MethodDeclarationSyntax m)
    {
        SyntaxNode? body = (SyntaxNode?)m.Body ?? m.ExpressionBody;
        if (body is null) return "";
        var sb = new System.Text.StringBuilder();
        foreach (var t in body.DescendantTokens())
        {
            sb.Append(t.Text);
            if (t.TrailingTrivia.Any(tr => tr.IsKind(SyntaxKind.WhitespaceTrivia) || tr.IsKind(SyntaxKind.EndOfLineTrivia))) sb.Append(' ');
        }
        return sb.ToString();
    }

    private static CompiledMethodRule? Compile(MethodRule r)
    {
        try
        {
            const RegexOptions o = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
            var t = TimeSpan.FromSeconds(2);
            Regex Partial(string rx) => new(rx, o, t);
            Regex Full(string rx) => new("^(?:" + rx + ")$", o, t);
            var pm = r.Parameter;
            return new CompiledMethodRule(r,
                r.Files.Select(Glob.ToRegex).ToArray(), r.ExcludeFiles.Select(Glob.ToRegex).ToArray(),
                r.Name is null ? null : Partial(r.Name),
                r.HasAttribute.Select(Full).ToArray(), r.MissingAttribute.Select(Full).ToArray(),
                pm?.Name is null ? null : Partial(pm.Name), pm?.Type is null ? null : Partial(pm.Type),
                (pm?.HasAttribute ?? new()).Select(Full).ToArray(), (pm?.MissingAttribute ?? new()).Select(Full).ToArray(),
                r.BodyContains.Select(Partial).ToArray(), r.BodyNotContains.Select(Partial).ToArray());
        }
        catch (ArgumentException ex)
        {
            Log.Warn($"Kural {r.Id} geçersiz regex içeriyor: {ex.Message}");
            return null;
        }
    }

    private sealed record CompiledMethodRule(MethodRule Rule, Regex[] Files, Regex[] Excludes, Regex? Name,
        Regex[] HasAttribute, Regex[] MissingAttribute, Regex? ParamName, Regex? ParamType,
        Regex[] ParamHasAttribute, Regex[] ParamMissingAttribute, Regex[] BodyContains, Regex[] BodyNotContains);
}
