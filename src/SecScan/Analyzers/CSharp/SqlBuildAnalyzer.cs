using System.Text;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;
using SecScan.Rules;
using RuleSet = SecScan.Rules.RuleSet;

namespace SecScan.Analyzers.CSharp;

/// <summary>
/// Finds SQL statements built by string concatenation / interpolation / string.Format where a
/// non-constant value is placed between single quotes (e.g. N'{model.name}') without escaping.
/// </summary>
public sealed class SqlBuildAnalyzer
{
    private static readonly Regex SqlKeywords = new(
        @"\b(INSERT\s+INTO|UPDATE\s+\[?\w[\w\]\.\[]*\s+SET|DELETE\s+FROM|SELECT\s[\s\S]{0,400}?\sFROM\s|MERGE\s+INTO|EXEC(UTE)?\s+\[?\w|WHERE\s+\[?\w[\w\]\.\[]*\s*(=|LIKE|IN\b))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex FormatPlaceholder = new(@"\{(\d+)[^}]*\}", RegexOptions.Compiled);
    private static readonly Regex NumericName = new(@"^(id|ID|Id|.+(Id|ID)|Count|Length|HasValue|Year|Month|Day)$", RegexOptions.Compiled);
    private static readonly Regex ConstName = new(@"^[A-Z][A-Z0-9_]+$", RegexOptions.Compiled);

    private readonly CSharpProject _project;
    private readonly TaintEngine _taint;
    private readonly RuleSet _rules;

    public SqlBuildAnalyzer(CSharpProject project, TaintEngine taint, RuleSet rules)
    {
        _project = project;
        _taint = taint;
        _rules = rules;
    }

    public IEnumerable<Finding> Analyze()
    {
        foreach (var (tree, _) in _project.Trees)
        {
            var root = tree.GetRoot();
            foreach (var node in root.DescendantNodes().OfType<ExpressionSyntax>())
            {
                List<Hole>? holes = null;
                string literal = "";

                if (IsConcatCandidate(node) && IsRoot(node) && !IsParameterizedByFramework(node))
                {
                    var sb = new StringBuilder();
                    holes = new List<Hole>();
                    var q = false;
                    Walk(node, ref q, holes, sb);
                    literal = sb.ToString();
                }
                else if (node is InvocationExpressionSyntax inv && CSharpProject.InvokedName(inv) is "Format" or "AppendFormat")
                {
                    (holes, literal) = FormatHoles(inv);
                }

                if (holes is null || holes.Count == 0 || !SqlKeywords.IsMatch(literal)) continue;

                var method = node.FirstAncestorOrSelf<BaseMethodDeclarationSyntax>();
                var ctx = method is null ? null : _taint.For(method);

                var quotedUnsafe = holes.Where(h => h.Quoted && !IsSafeString(h.Expr)).ToList();
                // Unquoted calls usually return pre-built SQL fragments that are analysed on their own.
                var tainted = holes.Where(h => !IsSafeString(h.Expr) && (h.Quoted || h.Expr is not InvocationExpressionSyntax)
                                               && ctx?.IsTainted(h.Expr, "sql") == true).ToList();
                var taintedQuoted = quotedUnsafe.Where(h => tainted.Contains(h)).ToList();

                Severity sev;
                Confidence conf;
                List<Hole> reported;
                if (taintedQuoted.Count > 0) { sev = Severity.Critical; conf = Confidence.High; reported = taintedQuoted; }
                else if (quotedUnsafe.Count > 0) { sev = Severity.High; conf = Confidence.Medium; reported = quotedUnsafe; }
                else if (tainted.Count > 0) { sev = Severity.Medium; conf = Confidence.Low; reported = tainted; }
                else continue;

                var anchor = reported[0].Expr;
                if (_project.IsSuppressed(anchor, "CS-SQLI-001") || _project.IsSuppressed(node, "CS-SQLI-001")) continue;

                var values = string.Join(", ", reported.Take(6).Select(h => "'" + SinkAnalyzer.Short(h.Expr.ToString()) + "'"));
                if (reported.Count > 6) values += $" (+{reported.Count - 6})";
                var origin = method is null ? null : _taint.OriginOf(method, "sql");
                var how = taintedQuoted.Count > 0 || (tainted.Count > 0 && quotedUnsafe.Count == 0)
                    ? (method is not null && _taint.IsActionContext(method) ? " Değer doğrudan HTTP isteğinden geliyor." : $" Değer {origin} action'ından gelen istek verisinden türetiliyor.")
                    : "";

                yield return new Finding
                {
                    RuleId = "CS-SQLI-001",
                    Title = "SQL Injection: SQL metni string birleştirme ile oluşturuluyor",
                    Severity = sev,
                    Confidence = conf,
                    Category = "SAST",
                    File = _project.PathOf(anchor),
                    Line = CSharpProject.LineOf(anchor),
                    Snippet = _project.SnippetOf(anchor),
                    Message = (quotedUnsafe.Count > 0
                        ? $"Kaçışsız değer(ler) SQL string literal'i içine ('...') yerleştiriliyor: {values}. Değer içinde ' karakteri sorguyu kırar ve keyfi SQL çalıştırılabilir."
                        : $"Kontrolsüz değer(ler) SQL metnine tırnaksız ekleniyor: {values}.") + how,
                    Remediation = "Parametreli sorgu kullanın (SqlCommand.Parameters / EF Core FromSqlInterpolated / ExecuteSqlInterpolated). Script üretmek zorunluysa tüm string değerleri tek bir kaçış fonksiyonundan geçirin (' -> '') ve sayısal alanları tip güvenli biçimde yazın.",
                    Cwe = "CWE-89",
                    Owasp = "A03:2021 Injection",
                    References =
                    {
                        "https://owasp.org/www-community/attacks/SQL_Injection",
                        "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"
                    },
                    Tags = origin is null ? new() : new() { origin }
                };
            }
        }
    }

    private sealed record Hole(ExpressionSyntax Expr, bool Quoted);

    private static readonly HashSet<string> FormattableSqlApis = new(StringComparer.Ordinal)
    {
        "ExecuteSqlInterpolated", "ExecuteSqlInterpolatedAsync", "FromSqlInterpolated", "FromSql", "ExecuteSql", "ExecuteSqlAsync", "SqlQuery"
    };

    /// <summary>EF Core turns an interpolated string passed to these APIs into a parameterized command.</summary>
    private static bool IsParameterizedByFramework(SyntaxNode node) =>
        node is InterpolatedStringExpressionSyntax
        && node.Parent is ArgumentSyntax { Parent.Parent: InvocationExpressionSyntax inv }
        && CSharpProject.InvokedName(inv) is { } name && FormattableSqlApis.Contains(name);

    private static bool IsConcatCandidate(SyntaxNode n) =>
        n is InterpolatedStringExpressionSyntax || (n is BinaryExpressionSyntax b && b.IsKind(SyntaxKind.AddExpression));

    private static bool IsRoot(SyntaxNode node)
    {
        for (var p = node.Parent; p is ExpressionSyntax or InterpolationSyntax or InterpolatedStringTextSyntax; p = p.Parent)
            if (IsConcatCandidate(p)) return false;
        return true;
    }

    private static void Walk(ExpressionSyntax e, ref bool inQuote, List<Hole> holes, StringBuilder literal)
    {
        switch (e)
        {
            case LiteralExpressionSyntax lit when lit.IsKind(SyntaxKind.StringLiteralExpression) || lit.IsKind(SyntaxKind.CharacterLiteralExpression):
                Text(lit.Token.ValueText, ref inQuote, literal);
                return;
            case LiteralExpressionSyntax lit:
                literal.Append(lit.Token.ValueText);
                return;
            case InterpolatedStringExpressionSyntax interp:
                foreach (var c in interp.Contents)
                {
                    if (c is InterpolatedStringTextSyntax t) Text(t.TextToken.ValueText, ref inQuote, literal);
                    else if (c is InterpolationSyntax i) Walk(i.Expression, ref inQuote, holes, literal);
                }
                return;
            case BinaryExpressionSyntax b when b.IsKind(SyntaxKind.AddExpression):
                Walk(b.Left, ref inQuote, holes, literal);
                Walk(b.Right, ref inQuote, holes, literal);
                return;
            case ParenthesizedExpressionSyntax p:
                Walk(p.Expression, ref inQuote, holes, literal);
                return;
            case ConditionalExpressionSyntax ce:
                var q1 = inQuote;
                var q2 = inQuote;
                Walk(ce.WhenTrue, ref q1, holes, literal);
                Walk(ce.WhenFalse, ref q2, holes, literal);
                inQuote = q1;
                return;
            default:
                holes.Add(new Hole(e, inQuote));
                return;
        }
    }

    private static void Text(string text, ref bool inQuote, StringBuilder literal)
    {
        literal.Append(text);
        foreach (var ch in text)
            if (ch == '\'') inQuote = !inQuote;
    }

    private static (List<Hole>, string) FormatHoles(InvocationExpressionSyntax inv)
    {
        var args = inv.ArgumentList.Arguments;
        var fmtIndex = args.Count > 1 && args[0].Expression is not LiteralExpressionSyntax ? 1 : 0;
        if (args.Count <= fmtIndex || args[fmtIndex].Expression is not LiteralExpressionSyntax fmtLit)
            return (new(), "");

        var fmt = fmtLit.Token.ValueText;
        var holes = new List<Hole>();
        foreach (Match m in FormatPlaceholder.Matches(fmt))
        {
            var argIdx = fmtIndex + 1 + int.Parse(m.Groups[1].Value);
            if (argIdx >= args.Count) continue;
            var quotes = fmt[..m.Index].Count(c => c == '\'');
            holes.Add(new Hole(args[argIdx].Expression, quotes % 2 == 1));
        }
        return (holes, fmt);
    }

    /// <summary>True when the expression cannot carry a quote-breaking string (numbers, escaped values, constants).</summary>
    private bool IsSafeString(ExpressionSyntax e)
    {
        switch (e)
        {
            case LiteralExpressionSyntax:
                return true;
            case CastExpressionSyntax c:
                return Regex.IsMatch(c.Type.ToString(), @"^(int|long|short|byte|bool|decimal|double|float|Guid)\??$");
            case ConditionalExpressionSyntax ce:
                return IsSafeString(ce.WhenTrue) && IsSafeString(ce.WhenFalse);
            case ParenthesizedExpressionSyntax p:
                return IsSafeString(p.Expression);
            case IdentifierNameSyntax id:
                return ConstName.IsMatch(id.Identifier.Text) || NumericName.IsMatch(id.Identifier.Text);
            case MemberAccessExpressionSyntax ma:
                return NumericName.IsMatch(ma.Name.Identifier.Text) || ma.Name.Identifier.Text is "Value" && IsSafeString(ma.Expression)
                       || ConstName.IsMatch(ma.Name.Identifier.Text) || _project.IsValueTyped(ma);
            case InvocationExpressionSyntax inv:
            {
                var name = CSharpProject.InvokedName(inv);
                if (name is null) return false;
                if (_rules.IsSanitizer("sql", name)) return true;
                if (name == "Replace" && inv.ArgumentList.Arguments.FirstOrDefault()?.ToString() is "\"'\"" or "'\\''") return true;
                if (name == "ToString" && inv.ArgumentList.Arguments.Count > 0 && inv.ArgumentList.Arguments[0].Expression is LiteralExpressionSyntax) return true;
                if (name is "Count" or "Sum" or "Max" or "Min" or "NewGuid" or "GetHashCode") return true;
                if (name == "ToString" && inv.Expression is MemberAccessExpressionSyntax ma2) return IsSafeString(ma2.Expression);
                return false;
            }
            default:
                return false;
        }
    }
}
