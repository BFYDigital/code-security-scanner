using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;

namespace SecScan.Analyzers.CSharp;

/// <summary>Syntax-only model of all C# files in the scanned tree (no compilation required).</summary>
public sealed class CSharpProject
{
    public List<(SyntaxTree Tree, string RelativePath)> Trees { get; } = new();
    public Dictionary<string, List<BaseMethodDeclarationSyntax>> MethodsByName { get; } = new(StringComparer.Ordinal);
    /// <summary>Names of properties/fields declared with an IFormFile-like type.</summary>
    public HashSet<string> FormFileMembers { get; } = new(StringComparer.Ordinal);
    /// <summary>Property/field name -> declared type names (across all classes).</summary>
    public Dictionary<string, HashSet<string>> MemberTypes { get; } = new(StringComparer.Ordinal);
    /// <summary>(declaring type simple name, member name) -> declared type names.</summary>
    public Dictionary<(string Type, string Member), HashSet<string>> TypeMembers { get; } = new();
    /// <summary>True when a global authorization filter / fallback policy is configured.</summary>
    public bool HasGlobalAuthorization { get; private set; }

    private readonly Dictionary<SyntaxTree, string> _paths = new();
    private readonly Dictionary<SyntaxTree, string[]> _lines = new();

    public static CSharpProject Load(SourceFiles files)
    {
        var p = new CSharpProject();
        var parseOptions = new CSharpParseOptions(LanguageVersion.Preview);
        foreach (var file in files.WithExtension(".cs"))
        {
            var text = files.Read(file);
            var tree = CSharpSyntaxTree.ParseText(text, parseOptions, path: file);
            var rel = files.Relative(file);
            p.Trees.Add((tree, rel));
            p._paths[tree] = rel;
            p._lines[tree] = text.Split('\n');

            if (text.Contains("new AuthorizeFilter") || text.Contains("FallbackPolicy") ||
                System.Text.RegularExpressions.Regex.IsMatch(text, @"MapControllers\(\)\s*\.RequireAuthorization"))
                p.HasGlobalAuthorization = true;
        }

        foreach (var (tree, _) in p.Trees)
        {
            var root = tree.GetRoot();
            foreach (var m in root.DescendantNodes().OfType<BaseMethodDeclarationSyntax>())
            {
                var name = MethodName(m);
                if (name is null) continue;
                if (!p.MethodsByName.TryGetValue(name, out var list))
                    p.MethodsByName[name] = list = new();
                list.Add(m);
            }

            foreach (var prop in root.DescendantNodes().OfType<PropertyDeclarationSyntax>())
            {
                if (IsFormFileType(prop.Type)) p.FormFileMembers.Add(prop.Identifier.Text);
                p.AddMemberType(prop.Identifier.Text, prop.Type);
            }
            foreach (var field in root.DescendantNodes().OfType<FieldDeclarationSyntax>())
            {
                foreach (var v in field.Declaration.Variables)
                {
                    if (IsFormFileType(field.Declaration.Type)) p.FormFileMembers.Add(v.Identifier.Text);
                    p.AddMemberType(v.Identifier.Text, field.Declaration.Type);
                }
            }
        }
        return p;
    }

    private void AddMemberType(string name, TypeSyntax type)
    {
        var typeName = type.ToString().Replace(" ", "").TrimEnd('?');
        if (!MemberTypes.TryGetValue(name, out var set)) MemberTypes[name] = set = new HashSet<string>(StringComparer.Ordinal);
        set.Add(typeName);

        var owner = type.FirstAncestorOrSelf<TypeDeclarationSyntax>()?.Identifier.Text;
        if (owner is null) return;
        if (!TypeMembers.TryGetValue((owner, name), out var owned)) TypeMembers[(owner, name)] = owned = new HashSet<string>(StringComparer.Ordinal);
        owned.Add(typeName);
    }

    /// <summary>
    /// True when <c>x.Member</c> is numeric/bool/date: resolved through x's declared type when x is a typed
    /// parameter/local, otherwise by the member name across the whole code base.
    /// </summary>
    public bool IsValueTyped(MemberAccessExpressionSyntax ma)
    {
        var member = ma.Name.Identifier.Text;
        var owner = DeclaredTypeOf(ma.Expression);
        if (owner is not null && TypeMembers.TryGetValue((owner, member), out var types))
            return types.All(ValueTypeNames.Contains);
        return IsValueTypedMember(member);
    }

    private static string? DeclaredTypeOf(ExpressionSyntax e)
    {
        if (e is not IdentifierNameSyntax id) return null;
        var name = id.Identifier.Text;
        TypeSyntax? type = null;
        foreach (var scope in e.Ancestors())
        {
            type = scope switch
            {
                BaseMethodDeclarationSyntax m => m.ParameterList.Parameters.FirstOrDefault(p => p.Identifier.Text == name)?.Type,
                ParenthesizedLambdaExpressionSyntax l => l.ParameterList.Parameters.FirstOrDefault(p => p.Identifier.Text == name)?.Type,
                ForEachStatementSyntax f when f.Identifier.Text == name => f.Type,
                BlockSyntax b => b.Statements.OfType<LocalDeclarationStatementSyntax>()
                    .Where(s => s.Declaration.Variables.Any(v => v.Identifier.Text == name))
                    .Select(s => s.Declaration.Type).FirstOrDefault(),
                _ => null
            };
            if (type is not null || scope is BaseMethodDeclarationSyntax) break;
        }
        if (type is null || type.IsVar) return null;
        var simple = type switch
        {
            QualifiedNameSyntax q => q.Right.Identifier.Text,
            SimpleNameSyntax s => s.Identifier.Text,
            NullableTypeSyntax n => n.ElementType.ToString(),
            _ => type.ToString()
        };
        return simple.Split('.').Last();
    }

    private static readonly HashSet<string> ValueTypeNames = new(StringComparer.Ordinal)
    {
        "int", "long", "short", "byte", "uint", "ulong", "ushort", "sbyte", "bool", "decimal", "double", "float",
        "Guid", "DateTime", "DateTimeOffset", "TimeSpan", "DateOnly", "TimeOnly", "Int32", "Int64", "Int16", "Boolean",
        "Decimal", "Double", "Single", "Nullable<int>", "Nullable<long>", "Nullable<bool>", "Nullable<DateTime>"
    };

    /// <summary>
    /// True when every property/field with this name in the scanned code is declared with a numeric/bool/date type,
    /// i.e. its value cannot carry a quote or path separator.
    /// </summary>
    public bool IsValueTypedMember(string name) =>
        MemberTypes.TryGetValue(name, out var types) && types.Count > 0 && types.All(ValueTypeNames.Contains);

    public static string? MethodName(BaseMethodDeclarationSyntax m) => m switch
    {
        MethodDeclarationSyntax md => md.Identifier.Text,
        ConstructorDeclarationSyntax cd => ".ctor:" + cd.Identifier.Text,
        _ => null
    };

    public static bool IsFormFileType(TypeSyntax? type) =>
        type is not null && System.Text.RegularExpressions.Regex.IsMatch(type.ToString(), @"\bIFormFile(Collection)?\b");

    public string PathOf(SyntaxNode node) => _paths.TryGetValue(node.SyntaxTree, out var p) ? p : node.SyntaxTree.FilePath;

    public string[] LinesOf(SyntaxNode node) => _lines.TryGetValue(node.SyntaxTree, out var l) ? l : Array.Empty<string>();

    public static int LineOf(SyntaxNode node) => node.GetLocation().GetLineSpan().StartLinePosition.Line + 1;

    public string SnippetOf(SyntaxNode node)
    {
        var lines = LinesOf(node);
        var line = LineOf(node);
        var s = line <= lines.Length ? lines[line - 1].Trim() : node.ToString();
        return s.Length > 240 ? s[..240] + "…" : s;
    }

    public bool IsSuppressed(SyntaxNode node, string ruleId) =>
        Suppression.IsSuppressed(LinesOf(node), LineOf(node), ruleId);

    /// <summary>Name of the method being invoked, e.g. "GetAsync" for client.GetAsync(x).</summary>
    public static string? InvokedName(InvocationExpressionSyntax inv) => inv.Expression switch
    {
        MemberAccessExpressionSyntax ma => ma.Name.Identifier.Text,
        IdentifierNameSyntax id => id.Identifier.Text,
        GenericNameSyntax g => g.Identifier.Text,
        MemberBindingExpressionSyntax mb => mb.Name.Identifier.Text,
        _ => null
    };

    public static string? ReceiverText(InvocationExpressionSyntax inv) =>
        inv.Expression is MemberAccessExpressionSyntax ma ? ma.Expression.ToString() : null;

    public static string? CreatedTypeName(ObjectCreationExpressionSyntax oc) => oc.Type switch
    {
        QualifiedNameSyntax q => q.Right.Identifier.Text,
        SimpleNameSyntax s => s.Identifier.Text,
        _ => oc.Type.ToString()
    };

    public static bool IsController(ClassDeclarationSyntax cls)
    {
        if (cls.Identifier.Text.EndsWith("Controller", StringComparison.Ordinal)) return true;
        if (HasAttribute(cls.AttributeLists, "ApiController", "Controller")) return true;
        return cls.BaseList?.Types.Any(t => t.ToString() is "ControllerBase" or "Controller") == true;
    }

    public static bool IsAction(MethodDeclarationSyntax m)
    {
        if (m.Parent is not ClassDeclarationSyntax cls || !IsController(cls)) return false;
        if (!m.Modifiers.Any(SyntaxKind.PublicKeyword) || m.Modifiers.Any(SyntaxKind.StaticKeyword)) return false;
        if (m.Modifiers.Any(SyntaxKind.OverrideKeyword) && m.Identifier.Text is "Dispose" or "OnActionExecuting" or "OnActionExecuted") return false;
        return !HasAttribute(m.AttributeLists, "NonAction");
    }

    public static IEnumerable<AttributeSyntax> Attributes(SyntaxList<AttributeListSyntax> lists) =>
        lists.SelectMany(l => l.Attributes);

    public static string AttrName(AttributeSyntax a)
    {
        var n = a.Name switch
        {
            QualifiedNameSyntax q => q.Right.Identifier.Text,
            SimpleNameSyntax s => s.Identifier.Text,
            _ => a.Name.ToString()
        };
        return n.EndsWith("Attribute", StringComparison.Ordinal) ? n[..^"Attribute".Length] : n;
    }

    public static bool HasAttribute(SyntaxList<AttributeListSyntax> lists, params string[] names) =>
        Attributes(lists).Any(a => names.Contains(AttrName(a)));

    private static readonly HashSet<string> SafeParamTypes = new(StringComparer.Ordinal)
    {
        "int", "long", "short", "byte", "uint", "ulong", "ushort", "sbyte", "bool", "decimal", "double", "float",
        "Guid", "DateTime", "DateTimeOffset", "TimeSpan", "CancellationToken", "Int32", "Int64", "Boolean"
    };

    /// <summary>Parameters whose value cannot carry an injection payload (numbers, guids, injected services).</summary>
    public static bool IsSafeParameter(ParameterSyntax p)
    {
        if (HasAttribute(p.AttributeLists, "FromServices")) return true;
        var t = p.Type?.ToString().TrimEnd('?') ?? "";
        if (SafeParamTypes.Contains(t)) return true;
        return System.Text.RegularExpressions.Regex.IsMatch(t,
            @"^I(Logger|Configuration|WebHostEnvironment|HostEnvironment|ServiceProvider|Mapper|MemoryCache|HttpClientFactory|Options)\b");
    }
}
