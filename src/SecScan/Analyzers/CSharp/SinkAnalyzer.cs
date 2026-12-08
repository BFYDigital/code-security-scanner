using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;
using SecScan.Rules;
using RuleSet = SecScan.Rules.RuleSet;

namespace SecScan.Analyzers.CSharp;

/// <summary>Reports tainted data reaching dangerous APIs declared in YAML "sinks".</summary>
public sealed class SinkAnalyzer
{
    private readonly CSharpProject _project;
    private readonly TaintEngine _taint;
    private readonly RuleSet _rules;

    public SinkAnalyzer(CSharpProject project, TaintEngine taint, RuleSet rules)
    {
        _project = project;
        _taint = taint;
        _rules = rules;
    }

    public IEnumerable<Finding> Analyze()
    {
        var byMethod = _rules.Sinks.SelectMany(s => s.Methods.Select(m => (m, s))).ToLookup(x => x.m, x => x.s);
        var byCtor = _rules.Sinks.SelectMany(s => s.ObjectCreations.Select(m => (m, s))).ToLookup(x => x.m, x => x.s);
        var receiverRegex = new Dictionary<TaintSink, Regex?>();
        Regex? Rx(TaintSink s)
        {
            if (!receiverRegex.TryGetValue(s, out var r))
                receiverRegex[s] = r = string.IsNullOrEmpty(s.Receiver) ? null : new Regex(s.Receiver, RegexOptions.Compiled);
            return r;
        }

        foreach (var (tree, _) in _project.Trees)
        {
            foreach (var method in tree.GetRoot().DescendantNodes().OfType<BaseMethodDeclarationSyntax>())
            {
                var ctx = _taint.For(method);
                if (!ctx.HasAnyTaint) continue;
                var body = (SyntaxNode?)method.Body ?? method.ExpressionBody;
                if (body is null) continue;

                foreach (var node in body.DescendantNodes())
                {
                    IEnumerable<TaintSink> candidates;
                    ArgumentListSyntax? args;
                    string? display;
                    string? receiver = null;

                    switch (node)
                    {
                        case InvocationExpressionSyntax inv:
                            display = CSharpProject.InvokedName(inv);
                            if (display is null) continue;
                            candidates = byMethod[display];
                            args = inv.ArgumentList;
                            receiver = CSharpProject.ReceiverText(inv);
                            break;
                        case ObjectCreationExpressionSyntax oc:
                            display = CSharpProject.CreatedTypeName(oc);
                            if (display is null) continue;
                            candidates = byCtor[display];
                            args = oc.ArgumentList;
                            display = "new " + display;
                            break;
                        default:
                            continue;
                    }
                    if (args is null || args.Arguments.Count == 0) continue;

                    foreach (var sink in candidates)
                    {
                        var rx = Rx(sink);
                        if (rx is not null && !rx.IsMatch(receiver ?? "")) continue;

                        var indexes = sink.Args.Count > 0 ? sink.Args : Enumerable.Range(0, args.Arguments.Count).ToList();
                        string? taintedText = null;
                        foreach (var i in indexes.Where(i => i < args.Arguments.Count))
                        {
                            var argExpr = args.Arguments[i].Expression;
                            if (sink.Kind == "ssrf" && HasFixedHost(argExpr, method)) continue;
                            taintedText = ctx.TaintedPart(argExpr, sink.Kind);
                            if (taintedText is not null) break;
                        }
                        if (taintedText is null || _project.IsSuppressed(node, sink.Id)) continue;

                        var direct = _taint.IsActionContext(method);
                        var origin = _taint.OriginOf(method, sink.Kind);
                        var via = direct ? "doğrudan action parametresinden" : origin is not null ? $"{origin} action'ından çağrı zinciriyle" : "istek verisinden";

                        yield return new Finding
                        {
                            RuleId = sink.Id,
                            Title = sink.Title,
                            Severity = sink.SeverityValue,
                            Confidence = direct ? Confidence.High : Confidence.Medium,
                            Category = "SAST",
                            File = _project.PathOf(node),
                            Line = CSharpProject.LineOf(node),
                            Snippet = _project.SnippetOf(node),
                            Message = $"{sink.Message} Kontrolsüz veri '{Short(taintedText)}' {via} '{display}' çağrısına ulaşıyor.",
                            Remediation = sink.Remediation,
                            Cwe = sink.Cwe,
                            Owasp = sink.Owasp,
                            References = sink.References,
                            Tags = origin is null ? new() : new() { origin }
                        };
                        break;
                    }
                }
            }
        }
    }

    private static readonly Regex FixedHostPrefix = new(@"^https?://[^/@{}\s]+/", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>
    /// True when the URL starts with a literal scheme+host followed by '/', e.g. $"https://api.x.com/v1?q={input}".
    /// User data can then only affect path/query, not the destination host.
    /// </summary>
    internal static bool HasFixedHost(ExpressionSyntax e, BaseMethodDeclarationSyntax method)
    {
        for (var depth = 0; depth < 3; depth++)
        {
            if (e is IdentifierNameSyntax id)
            {
                var decl = method.DescendantNodes().OfType<VariableDeclaratorSyntax>()
                    .FirstOrDefault(v => v.Identifier.Text == id.Identifier.Text && v.Initializer is not null);
                if (decl is null) return false;
                e = decl.Initializer!.Value;
                continue;
            }
            break;
        }

        while (true)
        {
            switch (e)
            {
                case ObjectCreationExpressionSyntax { ArgumentList.Arguments.Count: 1 } oc when CSharpProject.CreatedTypeName(oc) == "Uri":
                    e = oc.ArgumentList!.Arguments[0].Expression;
                    continue;
                case BinaryExpressionSyntax b when b.IsKind(Microsoft.CodeAnalysis.CSharp.SyntaxKind.AddExpression):
                    e = b.Left;
                    continue;
                case ParenthesizedExpressionSyntax p:
                    e = p.Expression;
                    continue;
                case LiteralExpressionSyntax lit:
                    return FixedHostPrefix.IsMatch(lit.Token.ValueText);
                case InterpolatedStringExpressionSyntax interp:
                    return interp.Contents.FirstOrDefault() is InterpolatedStringTextSyntax t && FixedHostPrefix.IsMatch(t.TextToken.ValueText);
                default:
                    return false;
            }
        }
    }

    internal static string Short(string s)
    {
        s = Regex.Replace(s, @"\s+", " ");
        return s.Length > 80 ? s[..80] + "…" : s;
    }
}
