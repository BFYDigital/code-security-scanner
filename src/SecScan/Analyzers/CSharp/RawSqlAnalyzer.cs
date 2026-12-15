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

        var constants = ConstantNames(_project.Trees.Select(t => t.Item1.GetRoot()));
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
                if (sqlArg is null || IsConstant(sqlArg, constants)) continue;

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

    /// <summary>
    /// Projede <c>const</c> olan adlar ve yalnız sabit metinle ilklenen <c>static readonly</c> alanlar. Ad düzeyinde
    /// (anlamsal değil): başka bir yerde aynı adı taşıyan sabit olmayan bir üye de sabit sayılır.
    /// </summary>
    private static HashSet<string> ConstantNames(IEnumerable<SyntaxNode> roots)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        var readonlyFields = new List<VariableDeclaratorSyntax>();
        foreach (var root in roots)
        {
            foreach (var f in root.DescendantNodes().OfType<FieldDeclarationSyntax>())
            {
                if (f.Modifiers.Any(SyntaxKind.ConstKeyword))
                    foreach (var v in f.Declaration.Variables) names.Add(v.Identifier.Text);
                else if (f.Modifiers.Any(SyntaxKind.ReadOnlyKeyword) && f.Modifiers.Any(SyntaxKind.StaticKeyword))
                    readonlyFields.AddRange(f.Declaration.Variables);
            }
            foreach (var l in root.DescendantNodes().OfType<LocalDeclarationStatementSyntax>().Where(l => l.IsConst))
                foreach (var v in l.Declaration.Variables) names.Add(v.Identifier.Text);
        }
        foreach (var v in readonlyFields)
            if (v.Initializer is { } init && IsConstant(init.Value, names, depth: 0))
                names.Add(v.Identifier.Text);
        return names;
    }

    private static bool IsConstant(ExpressionSyntax e, HashSet<string> constants, int depth = 0)
    {
        if (depth > 8) return false;
        return e switch
        {
            LiteralExpressionSyntax l => l.IsKind(SyntaxKind.StringLiteralExpression) || l.IsKind(SyntaxKind.NullLiteralExpression),
            ParenthesizedExpressionSyntax p => IsConstant(p.Expression, constants, depth + 1),
            BinaryExpressionSyntax b when b.IsKind(SyntaxKind.AddExpression) =>
                IsConstant(b.Left, constants, depth + 1) && IsConstant(b.Right, constants, depth + 1),
            InterpolatedStringExpressionSyntax i => i.Contents.All(c => c is InterpolatedStringTextSyntax),
            InvocationExpressionSyntax inv => inv.Expression is IdentifierNameSyntax { Identifier.Text: "nameof" },
            IdentifierNameSyntax id => constants.Contains(id.Identifier.Text) || IsConstantLocal(id, constants, depth),
            MemberAccessExpressionSyntax m => constants.Contains(m.Name.Identifier.Text),
            _ => false
        };
    }

    /// <summary>Aynı metotta tanımlı, ilk değeri ve her ataması sabit metin olan yerel değişken.</summary>
    private static bool IsConstantLocal(IdentifierNameSyntax id, HashSet<string> constants, int depth)
    {
        var body = id.Ancestors().FirstOrDefault(a => a is BaseMethodDeclarationSyntax or AccessorDeclarationSyntax
            or LocalFunctionStatementSyntax or PropertyDeclarationSyntax);
        if (body is null) return false;
        var name = id.Identifier.Text;
        var declarators = body.DescendantNodes().OfType<VariableDeclaratorSyntax>().Where(v => v.Identifier.Text == name).ToList();
        if (declarators.Count != 1 || declarators[0].Parent?.Parent is not LocalDeclarationStatementSyntax) return false;
        if (declarators[0].Initializer is not { } init || !IsConstant(init.Value, constants, depth + 1)) return false;

        foreach (var a in body.DescendantNodes().OfType<AssignmentExpressionSyntax>())
        {
            if (a.Left is not IdentifierNameSyntax { } left || left.Identifier.Text != name) continue;
            if (!a.IsKind(SyntaxKind.SimpleAssignmentExpression) && !a.IsKind(SyntaxKind.AddAssignmentExpression)) return false;
            if (!IsConstant(a.Right, constants, depth + 1)) return false;
        }
        // ref/out ile verilen değişken başka bir yerde değişebilir.
        return !body.DescendantNodes().OfType<ArgumentSyntax>()
            .Any(arg => !arg.RefKindKeyword.IsKind(SyntaxKind.None) && arg.Expression is IdentifierNameSyntax { } r && r.Identifier.Text == name);
    }
}
