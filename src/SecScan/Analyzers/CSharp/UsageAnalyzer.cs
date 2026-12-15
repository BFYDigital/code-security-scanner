using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;

namespace SecScan.Analyzers.CSharp;

/// <summary>
/// Marks findings that sit inside a method no live code reaches ("dead code"). Syntax-only and
/// deliberately conservative: a method counts as used when anything might call it (an action,
/// override, attribute, framework name, a string or view mentioning its name, a method of the same
/// name being called anywhere). Severity is left unchanged; the report lists these separately.
/// </summary>
public static class UsageAnalyzer
{
    public const string Tag = "KULLANILMIYOR";

    private static readonly HashSet<string> FrameworkNames = new(StringComparer.Ordinal)
    {
        "Main", "Configure", "ConfigureServices", "ConfigureContainer", "Dispose", "DisposeAsync",
        "Invoke", "InvokeAsync", "Execute", "ExecuteAsync", "Handle", "ToString", "Equals", "GetHashCode",
        "Up", "Down", "BuildTargetModel", "Render", "Init", "Process", "ProcessAsync", "ProcessRequest",
        "RegisterRoutes", "RegisterBundles", "RegisterGlobalFilters", "Register"
    };

    private static readonly Regex Word = new(@"[A-Za-z_][A-Za-z0-9_]*", RegexOptions.Compiled);

    public static int MarkUnused(CSharpProject project, SourceFiles files, IEnumerable<Finding> findings)
    {
        var candidates = findings.Where(f => f.File is not null && f.Line > 0
            && f.File.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)).ToList();
        if (candidates.Count == 0) return 0;

        var dead = DeadMethods(project, files);
        if (dead.Count == 0) return 0;

        var byFile = dead.GroupBy(m => project.PathOf(m)).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.OrdinalIgnoreCase);
        var marked = 0;
        foreach (var f in candidates)
        {
            if (!byFile.TryGetValue(f.File!, out var methods)) continue;
            // Innermost dead method whose span (attributes included) covers the finding line.
            var m = methods.Where(x => Covers(x, f.Line)).OrderBy(x => x.Span.Length).FirstOrDefault();
            if (m is null) continue;
            var cls = m.FirstAncestorOrSelf<TypeDeclarationSyntax>()?.Identifier.Text;
            f.Unused = true;
            f.UnusedMember = cls is null ? m.Identifier.Text : $"{cls}.{m.Identifier.Text}";
            if (!f.Tags.Contains(Tag)) f.Tags.Add(Tag);
            marked++;
        }
        return marked;
    }

    private static bool Covers(SyntaxNode n, int line)
    {
        var span = n.GetLocation().GetLineSpan();
        return line >= span.StartLinePosition.Line + 1 && line <= span.EndLinePosition.Line + 1;
    }

    /// <summary>Methods unreachable from any root (entry points, non-method code, views, strings).</summary>
    public static HashSet<MethodDeclarationSyntax> DeadMethods(CSharpProject project, SourceFiles? files)
    {
        var methods = project.Trees.SelectMany(t => t.Tree.GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>()).ToList();
        var byName = methods.GroupBy(m => m.Identifier.Text).ToDictionary(g => g.Key, g => g.ToList(), StringComparer.Ordinal);
        var projectTypes = new HashSet<string>(project.Trees.SelectMany(t => t.Tree.GetRoot().DescendantNodes()
            .OfType<BaseTypeDeclarationSyntax>().Select(d => d.Identifier.Text)), StringComparer.Ordinal);

        // Names referenced from each method body, and names referenced from outside any method (roots).
        var refsFrom = new Dictionary<MethodDeclarationSyntax, HashSet<string>>();
        var rootNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (tree, _) in project.Trees)
        {
            foreach (var token in tree.GetRoot().DescendantTokens())
            {
                IEnumerable<string> names;
                if (token.IsKind(SyntaxKind.IdentifierToken))
                {
                    // A method's own name in its declaration is not a reference.
                    if (token.Parent is MethodDeclarationSyntax decl && decl.Identifier == token) continue;
                    if (!byName.ContainsKey(token.Text)) continue;
                    names = new[] { token.Text };
                }
                else if (token.IsKind(SyntaxKind.StringLiteralToken) || token.IsKind(SyntaxKind.InterpolatedStringTextToken))
                {
                    // Reflection, routes, nameof-like strings: "UploadImage", "Home/UploadImage".
                    names = Word.Matches(token.ValueText).Select(x => x.Value).Where(byName.ContainsKey).ToList();
                }
                else continue;

                var owner = token.Parent?.FirstAncestorOrSelf<MethodDeclarationSyntax>();
                foreach (var n in names)
                {
                    if (owner is null) rootNames.Add(n);
                    else
                    {
                        if (!refsFrom.TryGetValue(owner, out var set)) refsFrom[owner] = set = new(StringComparer.Ordinal);
                        set.Add(n);
                    }
                }
            }
        }

        // Views, scripts and config can call C# by name (Razor helpers, WebMethods, JS interop, DI config).
        if (files is not null)
        {
            foreach (var f in files.Files)
            {
                if (f.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)) continue;
                foreach (Match w in Word.Matches(files.Read(f)))
                    if (byName.ContainsKey(w.Value)) rootNames.Add(w.Value);
            }
        }

        var live = new HashSet<MethodDeclarationSyntax>();
        var queue = new Queue<MethodDeclarationSyntax>();
        void MarkLive(MethodDeclarationSyntax m)
        {
            if (live.Add(m)) queue.Enqueue(m);
        }

        foreach (var m in methods.Where(m => IsEntryPoint(m, projectTypes))) MarkLive(m);
        foreach (var n in rootNames)
            foreach (var m in byName[n]) MarkLive(m);

        while (queue.Count > 0)
        {
            var m = queue.Dequeue();
            if (!refsFrom.TryGetValue(m, out var names)) continue;
            foreach (var n in names)
                foreach (var target in byName[n]) MarkLive(target);
        }

        return methods.Where(m => !live.Contains(m)).ToHashSet();
    }

    /// <summary>Methods something outside the scanned code may call: framework, HTTP, overrides, attributes.</summary>
    private static bool IsEntryPoint(MethodDeclarationSyntax m, HashSet<string> projectTypes)
    {
        if (m.Parent is InterfaceDeclarationSyntax) return true;
        if (CSharpProject.IsAction(m)) return true;
        if (m.ExplicitInterfaceSpecifier is not null) return true;
        if (m.Modifiers.Any(k => k.Kind() is SyntaxKind.OverrideKeyword or SyntaxKind.VirtualKeyword or SyntaxKind.AbstractKeyword
                or SyntaxKind.ExternKeyword or SyntaxKind.PartialKeyword)) return true;
        if (m.AttributeLists.Count > 0) return true; // [WebMethod], [Fact], [JSInvokable], [HttpGet] …

        var name = m.Identifier.Text;
        if (FrameworkNames.Contains(name)) return true;
        if (name.Contains('_')) return true; // Page_Load, Application_Start, btnSave_Click
        if (name.Length > 2 && name.StartsWith("On", StringComparison.Ordinal) && char.IsUpper(name[2])) return true; // OnGet, OnActionExecuting

        // A public instance method of a class deriving from a type not in the scanned code may implement
        // an external interface (IHostedService.StartAsync, IActionFilter …) and be called by the framework.
        if (m.Modifiers.Any(SyntaxKind.PublicKeyword) && !m.Modifiers.Any(SyntaxKind.StaticKeyword)
            && m.Parent is TypeDeclarationSyntax type && type.BaseList is { } bases)
        {
            foreach (var b in bases.Types)
            {
                var simple = b.Type switch
                {
                    GenericNameSyntax g => g.Identifier.Text,
                    QualifiedNameSyntax q => q.Right.Identifier.Text,
                    SimpleNameSyntax s => s.Identifier.Text,
                    _ => b.Type.ToString()
                };
                if (!projectTypes.Contains(simple)) return true;
            }
        }
        return false;
    }
}
