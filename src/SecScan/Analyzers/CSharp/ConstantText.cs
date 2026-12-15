using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecScan.Analyzers.CSharp;

/// <summary>
/// Bir ifadenin derleme anında sabit metin olup olmadığını sözdizimiyle çözer. Adlar C# kapsam sırasıyla aranır:
/// yerel değişken/parametre, kapsayan tür (parçaları ve tabanları), dış türler, <c>using static</c>. Böylece başka bir
/// sınıftaki aynı adlı <c>const</c>, bu metottaki değişkeni sabit göstermez.
/// </summary>
internal sealed class ConstantText
{
    private const int MaxDepth = 8;

    private readonly Dictionary<string, List<TypeDeclarationSyntax>> _types;

    private readonly List<UsingDirectiveSyntax> _globalUsings;

    public ConstantText(IReadOnlyCollection<SyntaxNode> roots)
    {
        _globalUsings = roots.SelectMany(UsingsOf).Where(u => u.GlobalKeyword.IsKind(SyntaxKind.GlobalKeyword)).ToList();
        _types = roots.SelectMany(r => r.DescendantNodes().OfType<TypeDeclarationSyntax>())
            .GroupBy(t => t.Identifier.Text, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
    }

    public bool IsConstant(ExpressionSyntax e) => IsConstant(e, 0);

    private bool IsConstant(ExpressionSyntax e, int depth)
    {
        if (depth > MaxDepth) return false;
        return e switch
        {
            LiteralExpressionSyntax l => l.IsKind(SyntaxKind.StringLiteralExpression) || l.IsKind(SyntaxKind.NullLiteralExpression),
            ParenthesizedExpressionSyntax p => IsConstant(p.Expression, depth + 1),
            BinaryExpressionSyntax b when b.IsKind(SyntaxKind.AddExpression) =>
                IsConstant(b.Left, depth + 1) && IsConstant(b.Right, depth + 1),
            InterpolatedStringExpressionSyntax i => i.Contents.All(c => c is InterpolatedStringTextSyntax),
            InvocationExpressionSyntax inv => inv.Expression is IdentifierNameSyntax { Identifier.Text: "nameof" },
            IdentifierNameSyntax id => Local(id, depth) ?? Member(id, id.Identifier.Text, depth) ?? Imported(id, depth) ?? false,
            MemberAccessExpressionSyntax { Expression: ThisExpressionSyntax or BaseExpressionSyntax } m =>
                Member(m, m.Name.Identifier.Text, depth) ?? false,
            MemberAccessExpressionSyntax m => TypeName(m.Expression) is { } type && InType(type, m.Name.Identifier.Text, depth),
            _ => false
        };
    }

    /// <summary>Ad bir yerel değişken veya parametreyse sabit olup olmadığı; değilse null.</summary>
    private bool? Local(IdentifierNameSyntax id, int depth)
    {
        var name = id.Identifier.Text;
        foreach (var scope in id.Ancestors())
        {
            if (Parameters(scope).Any(p => p.Identifier.Text == name)) return false;
            switch (scope)
            {
                case ForEachStatementSyntax f when f.Identifier.Text == name:
                case AccessorDeclarationSyntax when name == "value":
                    return false;
            }
            var found = Declarations(scope)
                .SelectMany(d => d.Declaration.Variables.Select(v => (d.IsConst, Variable: v)))
                .FirstOrDefault(d => d.Variable.Identifier.Text == name);
            if (found.Variable is { } v)
                return found.IsConst || (v.Initializer is { } init && IsConstant(init.Value, depth + 1) && StaysConstant(scope, name, depth));

            if (scope is not (MemberDeclarationSyntax or CompilationUnitSyntax) || scope is GlobalStatementSyntax) continue;
            // out var x, is string x, from x in …
            var declared = scope is not (TypeDeclarationSyntax or CompilationUnitSyntax or BaseNamespaceDeclarationSyntax)
                && scope.DescendantNodes().Any(n => n is SingleVariableDesignationSyntax d && d.Identifier.Text == name
                                                    || n is FromClauseSyntax q && q.Identifier.Text == name);
            return declared ? false : Parameters(scope.Parent).Any(p => p.Identifier.Text == name) ? false : null;
        }
        return null;
    }

    private static IEnumerable<ParameterSyntax> Parameters(SyntaxNode? n) => n switch
    {
        BaseMethodDeclarationSyntax m => m.ParameterList.Parameters,
        LocalFunctionStatementSyntax l => l.ParameterList.Parameters,
        ParenthesizedLambdaExpressionSyntax l => l.ParameterList.Parameters,
        SimpleLambdaExpressionSyntax l => new[] { l.Parameter },
        AnonymousMethodExpressionSyntax { ParameterList: { } p } => p.Parameters,
        IndexerDeclarationSyntax i => i.ParameterList.Parameters,
        TypeDeclarationSyntax { ParameterList: { } p } => p.Parameters,
        _ => Enumerable.Empty<ParameterSyntax>()
    };

    /// <summary>Doğrudan bu kapsamda tanımlanan yerel değişkenler.</summary>
    private static IEnumerable<(bool IsConst, VariableDeclarationSyntax Declaration)> Declarations(SyntaxNode scope)
    {
        var statements = scope switch
        {
            BlockSyntax b => b.Statements,
            SwitchSectionSyntax s => s.Statements,
            CompilationUnitSyntax c => c.Members.OfType<GlobalStatementSyntax>().Select(g => g.Statement),
            _ => Enumerable.Empty<StatementSyntax>()
        };
        foreach (var l in statements.OfType<LocalDeclarationStatementSyntax>()) yield return (l.IsConst, l.Declaration);
        if (scope is ForStatementSyntax { Declaration: { } f }) yield return (false, f);
        if (scope is UsingStatementSyntax { Declaration: { } u }) yield return (false, u);
    }

    /// <summary>Kapsamdaki her ataması sabit metin ve ref/out ile başka yere verilmiyor.</summary>
    private bool StaysConstant(SyntaxNode scope, string name, int depth)
    {
        foreach (var a in scope.DescendantNodes().OfType<AssignmentExpressionSyntax>())
        {
            if (a.Left is not IdentifierNameSyntax left || left.Identifier.Text != name) continue;
            if (!a.IsKind(SyntaxKind.SimpleAssignmentExpression) && !a.IsKind(SyntaxKind.AddAssignmentExpression)) return false;
            // q += "…" kendi değerine eklediği için sağ taraf yeterli.
            if (!IsConstant(a.Right, depth + 1)) return false;
        }
        return !scope.DescendantNodes().OfType<ArgumentSyntax>()
            .Any(arg => !arg.RefKindKeyword.IsKind(SyntaxKind.None) && arg.Expression is IdentifierNameSyntax r && r.Identifier.Text == name);
    }

    /// <summary>Kapsayan türlerde (içten dışa) bu adı taşıyan üyenin sabit olup olmadığı; üye yoksa null.</summary>
    private bool? Member(SyntaxNode at, string name, int depth)
    {
        foreach (var t in at.Ancestors().OfType<TypeDeclarationSyntax>())
            if (InTypes(Parts(t), name, depth) is { } found) return found;
        return null;
    }

    private bool? Imported(IdentifierNameSyntax id, int depth)
    {
        var name = id.Identifier.Text;
        return Usings(id).Any(u => u.StaticKeyword.IsKind(SyntaxKind.StaticKeyword) && Last(u.Name) is { } type && InType(type, name, depth));
    }

    private bool InType(string type, string member, int depth) =>
        _types.TryGetValue(type, out var types) && InTypes(types, member, depth) == true;

    /// <summary>Türlerin kendisinde, yoksa tabanlarında. Aynı adlı birden çok tür varsa üyeyi tanımlayanların hepsinde sabit olmalı.</summary>
    private bool? InTypes(IReadOnlyList<TypeDeclarationSyntax> types, string name, int depth)
    {
        if (depth > MaxDepth) return null;
        bool? result = null;
        foreach (var m in types.SelectMany(t => t.Members))
        {
            bool? constant = m switch
            {
                FieldDeclarationSyntax f when f.Declaration.Variables.FirstOrDefault(v => v.Identifier.Text == name) is { } v =>
                    f.Modifiers.Any(SyntaxKind.ConstKeyword)
                    || (f.Modifiers.Any(SyntaxKind.StaticKeyword) && f.Modifiers.Any(SyntaxKind.ReadOnlyKeyword)
                        && v.Initializer is { } init && IsConstant(init.Value, depth + 1)),
                PropertyDeclarationSyntax p when p.Identifier.Text == name => false,
                _ => null
            };
            if (constant is { } c) result = (result ?? true) && c;
        }
        if (result is not null) return result;
        foreach (var b in types.SelectMany(t => t.BaseList?.Types ?? default).Select(b => Last(b.Type)).Distinct())
            if (b is not null && _types.TryGetValue(b, out var bases) && InTypes(bases, name, depth + 1) is { } found) return found;
        return null;
    }

    /// <summary>Partial türün aynı ad alanındaki bütün parçaları.</summary>
    private List<TypeDeclarationSyntax> Parts(TypeDeclarationSyntax t) =>
        t.Modifiers.Any(SyntaxKind.PartialKeyword)
            ? _types[t.Identifier.Text].Where(o => o == t || Namespace(o) == Namespace(t)).ToList()
            : new List<TypeDeclarationSyntax> { t };

    private static string Namespace(SyntaxNode n) =>
        string.Join(".", n.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().Reverse().Select(a => a.Name.ToString()));

    /// <summary><c>X.Uye</c> ifadesindeki türün yalın adı; <c>using Q = App.Metinler</c> takma adı çözülür.</summary>
    private string? TypeName(ExpressionSyntax e) => e switch
    {
        IdentifierNameSyntax id => Usings(id).FirstOrDefault(u => u.Alias?.Name.Identifier.Text == id.Identifier.Text) is { } alias
            ? Last(alias.Name) : id.Identifier.Text,
        MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
        AliasQualifiedNameSyntax a => a.Name.Identifier.Text,
        GenericNameSyntax g => g.Identifier.Text,
        _ => null
    };

    private IEnumerable<UsingDirectiveSyntax> Usings(SyntaxNode at) => UsingsOf(at.SyntaxTree.GetRoot()).Concat(_globalUsings);

    private static IEnumerable<UsingDirectiveSyntax> UsingsOf(SyntaxNode root) =>
        root.DescendantNodes(n => n is CompilationUnitSyntax or BaseNamespaceDeclarationSyntax).OfType<UsingDirectiveSyntax>();

    private static string? Last(TypeSyntax? type) => type switch
    {
        QualifiedNameSyntax q => q.Right.Identifier.Text,
        AliasQualifiedNameSyntax a => a.Name.Identifier.Text,
        SimpleNameSyntax s => s.Identifier.Text,
        _ => null
    };
}
