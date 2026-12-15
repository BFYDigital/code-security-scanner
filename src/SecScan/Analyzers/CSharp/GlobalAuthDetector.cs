using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;

namespace SecScan.Analyzers.CSharp;

/// <summary>Bir uygulamanın global yetki durumu. Evidence: "dosya:satır — desen".</summary>
public sealed record GlobalAuthInfo(bool Protected, List<string> Evidence, List<string> GlobalFilters);

/// <summary>Global yetkiyi uygulama başına, yalnız uygulamanın kendi dosyalarında (ve çağırdığı kütüphane metotlarında) arar.</summary>
public static class GlobalAuthDetector
{
    private const string FilterPattern = "Filters.Add(new AuthorizeAttribute)";

    /// <param name="customAuth">Projede tanımlı yetki filtreleri; null ise aynı proje modeliyle oluşturulur.</param>
    public static IReadOnlyDictionary<string, GlobalAuthInfo> Detect(CSharpProject cs, ProjectIndex index, CustomAuthFilters? customAuth = null)
    {
        customAuth ??= new CustomAuthFilters(new ClassResolver(cs, index));
        var result = new Dictionary<string, GlobalAuthInfo>(StringComparer.OrdinalIgnoreCase);
        foreach (var app in index.Projects.Where(p => p.Role == ProjectRole.Application))
        {
            var closure = index.Closure(app.Id);
            var evidence = new List<string>();
            var filters = new List<string>();
            var protectedHelpers = new Dictionary<string, List<(int Min, int Max)>>(StringComparer.Ordinal);
            var ownTrees = new List<(SyntaxTree Tree, string Rel)>();

            foreach (var (tree, rel) in cs.Trees)
            {
                var owners = index.ProjectsOf(rel);
                if (owners.Contains(app.Id, StringComparer.OrdinalIgnoreCase))
                {
                    ownTrees.Add((tree, rel));
                    continue;
                }
                if (!owners.Any(o => closure.Contains(o))) continue;
                // Kapanıştaki kütüphane: gövdesinde koruma deseni olan metotların adları.
                // Yalnız statik uzantı metotları (ilk parametre `this`); çağrıda `this` argümanı sayılmaz.
                foreach (var m in tree.GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>())
                {
                    var ps = m.ParameterList.Parameters;
                    if (!m.Modifiers.Any(SyntaxKind.StaticKeyword) || ps.Count == 0 || !ps[0].Modifiers.Any(SyntaxKind.ThisKeyword)) continue;
                    if (!Scan(m, null, customAuth).Any()) continue;
                    var required = ps.Skip(1).Count(x => x.Default is null && !x.Modifiers.Any(SyntaxKind.ParamsKeyword));
                    var max = ps.Any(x => x.Modifiers.Any(SyntaxKind.ParamsKeyword)) ? int.MaxValue : ps.Count - 1;
                    if (!protectedHelpers.TryGetValue(m.Identifier.Text, out var l)) protectedHelpers[m.Identifier.Text] = l = new();
                    l.Add((required, max));
                }
            }

            foreach (var (tree, rel) in ownTrees)
            {
                var root = tree.GetRoot();
                foreach (var hit in Scan(root, filters, customAuth))
                    evidence.Add($"{rel}:{hit.Line} — {hit.Pattern}");
                if (protectedHelpers.Count == 0) continue;
                foreach (var inv in root.DescendantNodes().OfType<InvocationExpressionSyntax>())
                    if (inv.Expression is MemberAccessExpressionSyntax { Name: var nm }
                        && protectedHelpers.TryGetValue(nm.Identifier.Text, out var sigs)
                        && sigs.Any(g => inv.ArgumentList.Arguments.Count >= g.Min && inv.ArgumentList.Arguments.Count <= g.Max)
                        && nm.Identifier.Text is var n)
                        evidence.Add($"{rel}:{CSharpProject.LineOf(inv)} — {n}() (kütüphane)");
            }
            result[app.Id] = new GlobalAuthInfo(evidence.Count > 0, evidence, filters.Distinct(StringComparer.Ordinal).ToList());
        }
        // Hiçbir projeye ait olmayan dosyalar: kendi aralarında (başka uygulamanın ayarı sayılmaz).
        if (!index.Projects.Any(p => p.Id == ProjectIndex.RootId))
        {
            var ev = new List<string>();
            var fl = new List<string>();
            foreach (var (tree, rel) in cs.Trees)
            {
                var owners = index.ProjectsOf(rel);
                if (owners.Count != 1 || owners[0] != ProjectIndex.RootId) continue;
                foreach (var hit in Scan(tree.GetRoot(), fl, customAuth)) ev.Add($"{rel}:{hit.Line} — {hit.Pattern}");
            }
            result[ProjectIndex.RootId] = new GlobalAuthInfo(ev.Count > 0, ev, fl.Distinct(StringComparer.Ordinal).ToList());
        }
        return result;
    }

    /// <summary>Dosya yolundan "korumalı mı" kararı: uygulamada o uygulamanın bilgisi, kütüphanede tüm kullanan uygulamalar.</summary>
    public static Func<string, bool> Predicate(CSharpProject cs, ProjectIndex index, IReadOnlyDictionary<string, GlobalAuthInfo> auth)
    {
        bool Prot(string id) => auth.TryGetValue(id, out var a) && a.Protected;
        return file =>
        {
            var owners = index.ProjectsOf(file);
            return owners.All(id =>
            {
                var p = index.Projects.FirstOrDefault(x => x.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
                if (p is null) return Prot(id); // sanal kök: projesiz dosyalar
                return p.Role switch
                {
                    ProjectRole.Application => Prot(p.Id),
                    ProjectRole.Library => p.UsingApplications.Count > 0 && p.UsingApplications.All(Prot),
                    _ => false
                };
            });
        };
    }

    private static IEnumerable<(int Line, string Pattern)> Scan(SyntaxNode node, List<string>? filters, CustomAuthFilters customAuth)
    {
        var hits = new List<(int, string)>();
        foreach (var n in node.DescendantNodesAndSelf())
        {
            switch (n)
            {
                case ObjectCreationExpressionSyntax oc when CSharpProject.CreatedTypeName(oc) == "AuthorizeFilter":
                    hits.Add((CSharpProject.LineOf(oc), "new AuthorizeFilter"));
                    break;
                case AssignmentExpressionSyntax asg when asg.IsKind(SyntaxKind.SimpleAssignmentExpression)
                    && LastSegment(asg.Left) == "FallbackPolicy"
                    && !asg.Right.IsKind(SyntaxKind.NullLiteralExpression):
                    hits.Add((CSharpProject.LineOf(asg), "FallbackPolicy"));
                    break;
                case InvocationExpressionSyntax inv when CSharpProject.InvokedName(inv) == "RequireAuthorization"
                    && inv.Expression is MemberAccessExpressionSyntax { Expression: InvocationExpressionSyntax recv }
                    && CSharpProject.InvokedName(recv) == "MapControllers":
                    hits.Add((CSharpProject.LineOf(inv), "MapControllers().RequireAuthorization"));
                    break;
                case InvocationExpressionSyntax add when CustomAuthFilters.RegisteredFilter(add) is { } type:
                    filters?.Add(type);
                    if (type is "AuthorizeAttribute" or "Authorize")
                        hits.Add((CSharpProject.LineOf(add), FilterPattern));
                    else if (customAuth.Recognizes(type, add))
                        hits.Add((CSharpProject.LineOf(add), $"Filters.Add({type}) (projede tanımlı yetki filtresi)"));
                    break;
            }
        }
        return hits;
    }

    private static string LastSegment(ExpressionSyntax e) => e switch
    {
        MemberAccessExpressionSyntax m => m.Name.Identifier.Text,
        IdentifierNameSyntax i => i.Identifier.Text,
        _ => ""
    };
}
