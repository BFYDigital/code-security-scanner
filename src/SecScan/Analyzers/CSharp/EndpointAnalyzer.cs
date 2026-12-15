using SecScan.Rules;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;

namespace SecScan.Analyzers.CSharp;

/// <summary>Extracts the HTTP attack surface (route, verb, auth) and reports authorization gaps.</summary>
public sealed class EndpointAnalyzer
{
    private static readonly Regex SecretParameterExact = new(@"^(token|auth|key|apikey|api_key|password|pwd|secret)$", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex SecretParameterSuffix = new(@"(Token|ApiKey|Password|Secret)$", RegexOptions.Compiled);
    private static readonly HashSet<string> NonQueryBindings = new(StringComparer.Ordinal) { "FromHeader", "FromBody", "FromForm" };
    private static readonly Dictionary<string, string> VerbAttributes = new()
    {
        ["HttpGet"] = "GET", ["HttpPost"] = "POST", ["HttpPut"] = "PUT", ["HttpDelete"] = "DELETE",
        ["HttpPatch"] = "PATCH", ["HttpHead"] = "HEAD", ["HttpOptions"] = "OPTIONS"
    };

    private readonly CSharpProject _project;
    private readonly Dictionary<string, ClassDeclarationSyntax> _classes = new(StringComparer.Ordinal);

    public List<EndpointInfo> Endpoints { get; } = new();
    public List<Finding> Findings { get; } = new();

    private readonly Func<string, bool>? _isGloballyProtected;
    private readonly ClassResolver? _resolver;
    private readonly CustomAuthFilters _customAuth;
    private readonly bool _globallyProtected;

    /// <param name="classes">Proje kapsamlı taban sınıf çözümleyici; null ise tüm taramada ad tablosu kullanılır.</param>
    /// <param name="isGloballyProtected">Endpoint dosyasının göreli yolu → global yetkiyle korunuyor mu; null ise projedeki tek bayrak kullanılır.</param>
    /// <param name="customAuth">Projede tanımlı yetki filtreleri; null ise <paramref name="classes"/> ile oluşturulur.</param>
    public EndpointAnalyzer(CSharpProject project, Func<string, bool>? isGloballyProtected = null, ClassResolver? classes = null, CustomAuthFilters? customAuth = null)
    {
        _project = project;
        _resolver = classes;
        _isGloballyProtected = isGloballyProtected;
        if (classes is null)
            foreach (var (tree, _) in project.Trees)
                foreach (var c in tree.GetRoot().DescendantNodes().OfType<ClassDeclarationSyntax>())
                    _classes.TryAdd(c.Identifier.Text, c);

        _customAuth = customAuth ?? new CustomAuthFilters(classes ?? new ClassResolver(project, null));
        _globallyProtected = project.HasGlobalAuthorization;
        if (isGloballyProtected is null && !_globallyProtected)
            _globallyProtected = project.Trees.Any(t => t.Tree.GetRoot().DescendantNodes().OfType<InvocationExpressionSyntax>()
                .Any(i => CustomAuthFilters.RegisteredFilter(i) is { } f && _customAuth.Recognizes(f, i)));
    }

    public void Run()
    {
        foreach (var (tree, _) in _project.Trees)
        {
            foreach (var cls in tree.GetRoot().DescendantNodes().OfType<ClassDeclarationSyntax>())
            {
                if (!CSharpProject.IsController(cls) || cls.Modifiers.Any(SyntaxKind.AbstractKeyword)) continue;
                AnalyzeController(cls);
            }
        }
    }

    private bool IsGloballyProtected(SyntaxNode node) =>
        _isGloballyProtected is null ? _globallyProtected : _isGloballyProtected(_project.PathOf(node));

    private void AnalyzeController(ClassDeclarationSyntax cls)
    {
        var controllerName = Regex.Replace(cls.Identifier.Text, "Controller$", "");
        var classRoute = RouteTemplates(cls.AttributeLists).FirstOrDefault() ?? InheritedRoute(cls) ?? "";
        var classAuth = ResolveAuth(cls.AttributeLists) ?? InheritedAuth(cls);
        var classAuthCommented = HasCommentedAuthorize(cls);

        var endpoints = new List<(EndpointInfo Ep, MethodDeclarationSyntax M, bool ExplicitAnon)>();
        foreach (var m in cls.Members.OfType<MethodDeclarationSyntax>())
        {
            if (!CSharpProject.IsAction(m)) continue;

            var methodAuth = ResolveAuth(m.AttributeLists);
            var explicitAnon = methodAuth == "anonymous" || (methodAuth is null && classAuth == "anonymous");
            var auth = methodAuth ?? classAuth ?? (IsGloballyProtected(m) ? "global-policy" : "anonymous");
            var commented = auth == "anonymous" && (classAuthCommented || HasCommentedAuthorize(m));

            var verbs = Verbs(m).DefaultIfEmpty(("ANY", null)).ToList();
            var methodRoutes = RouteTemplates(m.AttributeLists).ToList();

            foreach (var (verb, verbTemplate) in verbs)
            {
                var template = verbTemplate ?? methodRoutes.FirstOrDefault();
                var route = CombineRoute(classRoute, template, controllerName, m.Identifier.Text);
                var ep = new EndpointInfo
                {
                    Controller = cls.Identifier.Text,
                    Action = m.Identifier.Text,
                    HttpMethod = verb,
                    Route = route,
                    Auth = auth,
                    AuthCommentedOut = commented,
                    File = _project.PathOf(m),
                    Line = CSharpProject.LineOf(m.Identifier.Parent!),
                    Parameters = m.ParameterList.Parameters.Select(p => $"{p.Type} {p.Identifier.Text}").ToList()
                };
                Endpoints.Add(ep);
                endpoints.Add((ep, m, explicitAnon));
            }
        }

        var controllerUsesPolicies = endpoints.Any(e => e.Ep.Auth.StartsWith("policy:") || e.Ep.Auth.StartsWith("roles:"));

        foreach (var (ep, m, explicitAnon) in endpoints)
        {
            var stateChanging = ep.HttpMethod is "POST" or "PUT" or "DELETE" or "PATCH" or "ANY";

            if (ep.Auth == "anonymous" && !explicitAnon)
            {
                Severity sev;
                string msg;
                if (ep.AuthCommentedOut)
                {
                    sev = Severity.Critical;
                    msg = $"{ep.HttpMethod} /{ep.Route} için [Authorize] yorum satırına alınmış; endpoint anonim erişilebilir.";
                }
                else
                {
                    sev = stateChanging ? Severity.High : Severity.Medium;
                    msg = $"{ep.HttpMethod} /{ep.Route} hiçbir yetkilendirme özniteliği taşımıyor ve global yetki politikası bulunamadı; anonim erişilebilir.";
                }
                Add(BuiltinRules.AuthUnprotected, sev, Confidence.High, m, ep.HttpMethod, msg);
            }
            else if (ep.Auth == "anonymous" && explicitAnon && stateChanging)
            {
                Add(BuiltinRules.AuthAnonymousWrite, Severity.Info, Confidence.Medium, m, ep.HttpMethod,
                    $"{ep.HttpMethod} /{ep.Route} [AllowAnonymous] ile açık. Login/health gibi bilinçli bir uç değilse yetki ekleyin.");
            }
            else if (ep.Auth == "authenticated" && stateChanging && controllerUsesPolicies)
            {
                Add(BuiltinRules.AuthPermissionMissing, Severity.Medium, Confidence.Medium, m, ep.HttpMethod,
                    $"{ep.HttpMethod} /{ep.Route} yalnızca [Authorize] (oturum açmış herhangi bir kullanıcı) ile korunuyor; aynı controller'daki diğer işlemler permission politikası kullanıyor.");
            }
        }

        // MVC'de (Controller) POST'taki basit tipler formdan bağlanır; Web API'de ([ApiController], ControllerBase, ApiController) query'den.
        var bindsSimpleFromQuery = IsApiController(cls);
        foreach (var group in endpoints.GroupBy(e => e.M))
        {
            if (!group.Any(e => e.Ep.HttpMethod is "GET" or "ANY" || (e.Ep.Auth == "anonymous" && bindsSimpleFromQuery))) continue;
            var secret = group.Key.ParameterList.Parameters.FirstOrDefault(IsSecretQueryParameter);
            if (secret is null) continue;
            var ep = group.First().Ep;
            var where = ep.Route.Length > 0 ? "/" + ep.Route : group.Key.Identifier.Text;
            Add(BuiltinRules.AuthSecretInQuery, Severity.Medium, Confidence.Medium, group.Key, ep.HttpMethod,
                $"{where} '{secret.Identifier.Text}' parametresini query string'den alıyor; gizli bilgi query string'de olduğunda sunucu ve proxy log'larına, tarayıcı geçmişine düşer.");
        }
    }

    /// <summary>Query'den bağlanan string parametre; adı gizli bilgi (token, anahtar, parola) belirtiyor.</summary>
    private static bool IsSecretQueryParameter(ParameterSyntax p) =>
        p.Type?.ToString() is "string" or "string?" or "String"
        && !CSharpProject.Attributes(p.AttributeLists).Any(a => NonQueryBindings.Contains(CSharpProject.AttrName(a)))
        && (SecretParameterExact.IsMatch(p.Identifier.Text) || SecretParameterSuffix.IsMatch(p.Identifier.Text));

    private void Add(string id, Severity sev, Confidence conf, MethodDeclarationSyntax m, string httpMethod, string msg)
    {
        if (_project.IsSuppressed(m.Identifier.Parent!, id)) return;
        Findings.Add(new Finding
        {
            RuleId = id,
            Title = "",
            Severity = sev,
            Confidence = conf,
            Category = "SAST",
            File = _project.PathOf(m),
            Line = CSharpProject.LineOf(m.Identifier.Parent!),
            Snippet = m.Identifier.Text + m.ParameterList,
            HttpMethod = httpMethod,
            Message = msg
        });
    }

    /// <summary>null = no auth attribute; "anonymous" = AllowAnonymous; "filter:X" = project-defined auth filter; otherwise description.</summary>
    private string? ResolveAuth(SyntaxList<AttributeListSyntax> lists)
    {
        var attrs = CSharpProject.Attributes(lists).ToList();
        if (attrs.Any(a => CSharpProject.AttrName(a) == "AllowAnonymous")) return "anonymous";
        var auths = attrs.Where(a => CSharpProject.AttrName(a) == "Authorize").ToList();
        if (auths.Count == 0)
        {
            var custom = attrs.Where(a => _customAuth.Recognizes(CSharpProject.AttrName(a), a)).Select(CSharpProject.AttrName).Distinct().ToList();
            return custom.Count == 0 ? null : string.Join(", ", custom.Select(n => "filter:" + n));
        }

        var parts = new List<string>();
        foreach (var a in auths)
        {
            foreach (var arg in a.ArgumentList?.Arguments ?? default)
            {
                var value = arg.Expression.ToString().Trim('"');
                var name = arg.NameEquals?.Name.Identifier.Text;
                if (name is null or "Policy") parts.Add("policy:" + value);
                else if (name == "Roles") parts.Add("roles:" + value);
            }
        }
        return parts.Count == 0 ? "authenticated" : string.Join(", ", parts);
    }

    private string? InheritedAuth(ClassDeclarationSyntax cls)
    {
        foreach (var c in BaseChain(cls))
        {
            foreach (var part in PartsOf(c))
            {
                var a = ResolveAuth(part.AttributeLists);
                if (a is not null) return a;
            }
        }
        return null;
    }

    private string? InheritedRoute(ClassDeclarationSyntax cls)
    {
        foreach (var c in BaseChain(cls))
        {
            foreach (var part in PartsOf(c))
            {
                var r = RouteTemplates(part.AttributeLists).FirstOrDefault();
                if (r is not null) return r;
            }
        }
        return null;
    }

    private bool IsApiController(ClassDeclarationSyntax cls)
    {
        foreach (var c in BaseChain(cls, includeSelf: true))
        {
            var parts = PartsOf(c);
            if (parts.Any(p => CSharpProject.HasAttribute(p.AttributeLists, "ApiController"))) return true;
            var baseName = parts.Select(p => p.BaseList?.Types.FirstOrDefault()?.Type.ToString()).FirstOrDefault(t => t is not null)?.Split('<')[0].Split('.').Last();
            if (baseName is "ControllerBase" or "ApiController") return true;
            if (baseName == "Controller") return false;
        }
        return false;
    }

    private IReadOnlyList<ClassDeclarationSyntax> PartsOf(ClassDeclarationSyntax c) =>
        _resolver is null ? new[] { c } : _resolver.Parts(c);

    /// <summary>Base classes from nearest to farthest; stops on a cycle.</summary>
    private IEnumerable<ClassDeclarationSyntax> BaseChain(ClassDeclarationSyntax cls, bool includeSelf = false)
    {
        var visited = new HashSet<ClassDeclarationSyntax> { PartsOf(cls)[0] };
        if (includeSelf) yield return cls;
        for (var c = BaseClass(cls); c is not null && visited.Add(PartsOf(c)[0]); c = BaseClass(c))
            yield return c;
    }

    private ClassDeclarationSyntax? BaseClass(ClassDeclarationSyntax cls)
    {
        if (_resolver is not null) return _resolver.BaseOf(cls);
        var first = cls.BaseList?.Types.FirstOrDefault()?.Type.ToString();
        if (first is null) return null;
        first = first.Split('<')[0].Split('.').Last();
        return _classes.TryGetValue(first, out var b) && b != cls ? b : null;
    }

    private bool HasCommentedAuthorize(MemberDeclarationSyntax member)
    {
        // Comments may sit before the attributes, between them, or between attributes and modifiers.
        var headerEnd = member switch
        {
            ClassDeclarationSyntax c => c.Identifier.SpanStart,
            MethodDeclarationSyntax m => m.Identifier.SpanStart,
            _ => member.Span.End
        };
        return member.DescendantTrivia(new Microsoft.CodeAnalysis.Text.TextSpan(member.FullSpan.Start, headerEnd - member.FullSpan.Start))
            .Concat(member.GetLeadingTrivia())
            .Any(t => t.IsKind(SyntaxKind.SingleLineCommentTrivia) && _customAuth.IsCommentedAuth(t.ToString(), member));
    }

    private static IEnumerable<string> RouteTemplates(SyntaxList<AttributeListSyntax> lists) =>
        CSharpProject.Attributes(lists)
            .Where(a => CSharpProject.AttrName(a) == "Route")
            .Select(a => a.ArgumentList?.Arguments.FirstOrDefault()?.Expression.ToString().Trim('"'))
            .Where(t => t is not null)!;

    private static IEnumerable<(string Verb, string? Template)> Verbs(MethodDeclarationSyntax m)
    {
        foreach (var a in CSharpProject.Attributes(m.AttributeLists))
        {
            var name = CSharpProject.AttrName(a);
            if (VerbAttributes.TryGetValue(name, out var verb))
            {
                var template = a.ArgumentList?.Arguments
                    .FirstOrDefault(x => x.NameEquals is null && x.Expression is LiteralExpressionSyntax)?.Expression.ToString().Trim('"');
                yield return (verb, template);
            }
            else if (name == "AcceptVerbs")
            {
                foreach (var arg in a.ArgumentList?.Arguments ?? default)
                    if (arg.NameEquals is null) yield return (arg.Expression.ToString().Trim('"').ToUpperInvariant(), null);
            }
        }
    }

    private static string CombineRoute(string classRoute, string? template, string controller, string action)
    {
        string route;
        if (template is not null && (template.StartsWith('/') || template.StartsWith("~/")))
            route = template.TrimStart('~', '/');
        else
            route = string.Join('/', new[] { classRoute.Trim('/'), (template ?? "").Trim('/') }.Where(s => s.Length > 0));

        route = Regex.Replace(route, @"\[controller\]", controller, RegexOptions.IgnoreCase);
        route = Regex.Replace(route, @"\[action\]", action, RegexOptions.IgnoreCase);
        return route;
    }
}
