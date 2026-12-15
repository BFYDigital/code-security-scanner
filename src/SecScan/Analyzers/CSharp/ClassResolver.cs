using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;

namespace SecScan.Analyzers.CSharp;

/// <summary>Resolves a class's base class by simple name, preferring the class's own project, then its referenced-project closure.
/// Parts of one partial type form a single logical class.</summary>
public sealed class ClassResolver
{
    private sealed class Logical
    {
        public required string Owner { get; init; }
        public required string Namespace { get; init; }
        public List<ClassDeclarationSyntax> Parts { get; } = new();
    }

    private readonly ProjectIndex? _index;
    private readonly Dictionary<string, List<Logical>> _byName = new(StringComparer.Ordinal);
    private readonly Dictionary<ClassDeclarationSyntax, Logical> _logicalOf = new();
    private readonly Dictionary<SyntaxTree, string> _owners = new();

    public ClassResolver(CSharpProject cs, ProjectIndex? index)
    {
        _index = index;
        var byKey = new Dictionary<string, Logical>(StringComparer.Ordinal);
        foreach (var (tree, rel) in cs.Trees)
        {
            var owner = index?.OwnerOf(rel) ?? ProjectIndex.RootId;
            _owners[tree] = owner;
            foreach (var c in tree.GetRoot().DescendantNodes().OfType<ClassDeclarationSyntax>())
            {
                var (ns, qualified) = Qualify(c);
                var key = owner + "|" + qualified;
                if (!byKey.TryGetValue(key, out var l))
                {
                    byKey[key] = l = new Logical { Owner = owner, Namespace = ns };
                    if (!_byName.TryGetValue(c.Identifier.Text, out var list)) _byName[c.Identifier.Text] = list = new();
                    list.Add(l);
                }
                l.Parts.Add(c);
                _logicalOf[c] = l;
            }
        }
    }

    private static (string Ns, string Qualified) Qualify(ClassDeclarationSyntax c)
    {
        var ns = new List<string>();
        var types = new List<string> { c.Identifier.Text };
        for (var p = c.Parent; p is not null; p = p.Parent)
        {
            if (p is BaseNamespaceDeclarationSyntax n) ns.Insert(0, n.Name.ToString());
            else if (p is TypeDeclarationSyntax t) types.Insert(0, t.Identifier.Text);
        }
        var nsText = string.Join(".", ns);
        return (nsText, nsText + "|" + string.Join(".", types));
    }

    /// <summary>All parts of the class's logical (partial-merged) type; just the class itself if unknown.</summary>
    public IReadOnlyList<ClassDeclarationSyntax> Parts(ClassDeclarationSyntax cls) =>
        _logicalOf.TryGetValue(cls, out var l) ? l.Parts : new[] { cls };

    public ClassDeclarationSyntax? BaseOf(ClassDeclarationSyntax cls)
    {
        var parts = Parts(cls);
        var first = parts.Select(p => p.BaseList?.Types.FirstOrDefault()?.Type.ToString()).FirstOrDefault(t => t is not null);
        if (first is null) return null;
        first = first.Split('<')[0].Split('.').Last();
        if (!_byName.TryGetValue(first, out var all)) return null;
        _logicalOf.TryGetValue(cls, out var self);
        var cands = all.Where(c => c != self).ToList();
        if (cands.Count == 0) return null;

        var owner = _owners.TryGetValue(cls.SyntaxTree, out var o) ? o : ProjectIndex.RootId;
        Logical? pick;
        if (_index is null || owner == ProjectIndex.RootId)
            pick = Choose(cands, cls);
        else
        {
            var own = cands.Where(c => c.Owner == owner).ToList();
            if (own.Count > 0) pick = Choose(own, cls);
            else
            {
                var closure = _index.Closure(owner);
                pick = Choose(cands.Where(c => closure.Contains(c.Owner)).ToList(), cls);
            }
        }
        return pick?.Parts[0];
    }

    private Logical? Choose(List<Logical> cands, ClassDeclarationSyntax child)
    {
        if (cands.Count == 1) return cands[0];
        if (cands.Count == 0) return null;
        var childNs = Qualify(child).Ns;
        var same = cands.Where(c => c.Namespace == childNs).ToList();
        if (same.Count == 1) return same[0];
        if (same.Count > 1) return null;
        var imported = new HashSet<string>(StringComparer.Ordinal);
        foreach (var u in child.Ancestors().OfType<BaseNamespaceDeclarationSyntax>().SelectMany(n => n.Usings)
                     .Concat(child.SyntaxTree.GetRoot().DescendantNodes(n => n is CompilationUnitSyntax).OfType<UsingDirectiveSyntax>()))
            if (u.Name is not null && u.Alias is null) imported.Add(u.Name.ToString());
        var viaUsing = cands.Where(c => imported.Contains(c.Namespace)).ToList();
        return viaUsing.Count == 1 ? viaUsing[0] : null;
    }
}
