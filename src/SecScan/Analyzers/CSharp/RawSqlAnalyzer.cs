using SecScan.Rules;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;

namespace SecScan.Analyzers.CSharp;

/// <summary>
/// Ham SQL API'sine sabit olmayan metin verilen yerler (CS-SQLI-004). Taint motoru kullanıcı girdisini
/// izleyemediğinde de dinamik SQL'i gösterir; taint'in zaten CS-SQLI-* bulduğu satırda sessiz kalır.
/// </summary>
public sealed class RawSqlAnalyzer
{
    private static readonly HashSet<string> RawMethods = new(StringComparer.Ordinal)
    {
        "ExecuteSqlRaw", "ExecuteSqlRawAsync", "ExecuteSqlCommand", "ExecuteSqlCommandAsync", "FromSqlRaw", "SqlQueryRaw"
    };

    private readonly CSharpProject _project;

    public RawSqlAnalyzer(CSharpProject project) => _project = project;

    public IEnumerable<Finding> Analyze(IReadOnlyCollection<Finding> existing)
    {
        var covered = existing
            .Where(f => f.RuleId.StartsWith("CS-SQLI-", StringComparison.Ordinal))
            .Select(f => (f.File, f.Line))
            .ToHashSet();

        var constants = new ConstantText(_project.Trees.Select(t => t.Item1.GetRoot()).ToList());
        foreach (var (tree, _) in _project.Trees)
        {
            var root = tree.GetRoot();
            foreach (var node in root.DescendantNodes())
            {
                var (sqlArg, api) = node switch
                {
                    InvocationExpressionSyntax inv when RawMethods.Contains(CSharpProject.InvokedName(inv) ?? "")
                        => (inv.ArgumentList.Arguments.FirstOrDefault()?.Expression, CSharpProject.InvokedName(inv)),
                    ObjectCreationExpressionSyntax oc when TypeName(oc.Type) == "SqlCommand"
                        => (oc.ArgumentList?.Arguments.FirstOrDefault()?.Expression, "SqlCommand"),
                    _ => (null, null)
                };
                if (sqlArg is null || constants.IsConstant(sqlArg)) continue;

                var file = _project.PathOf(node);
                var line = CSharpProject.LineOf(node);
                if (covered.Contains((file, line)) || _project.IsSuppressed(node, BuiltinRules.SqlRaw)) continue;

                yield return new Finding
                {
                    RuleId = BuiltinRules.SqlRaw,
                    Title = "",
                    Severity = Severity.Medium,
                    Confidence = Confidence.Low,
                    Category = "SAST",
                    File = file,
                    Line = line,
                    Snippet = _project.SnippetOf(node),
                    Message = $"{api} sabit olmayan bir SQL metniyle çağrılıyor ('{sqlArg}'). Metnin kaynağı izlenemedi; kullanıcı girdisi içeriyorsa SQL Injection'a açıktır.",
                };
            }
        }
    }

    private static string? TypeName(TypeSyntax type) => type switch
    {
        QualifiedNameSyntax q => q.Right.Identifier.Text,
        SimpleNameSyntax s => s.Identifier.Text,
        AliasQualifiedNameSyntax a => a.Name.Identifier.Text,
        _ => null
    };
}
