using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;

namespace SecScan.Analyzers.CSharp;

/// <summary>Extracts the HTTP attack surface (route, verb, auth) and reports authorization gaps.</summary>
public sealed class EndpointAnalyzer
{
    private static readonly Dictionary<string, string> VerbAttributes = new()
    {
        ["HttpGet"] = "GET", ["HttpPost"] = "POST", ["HttpPut"] = "PUT", ["HttpDelete"] = "DELETE",
        ["HttpPatch"] = "PATCH", ["HttpHead"] = "HEAD", ["HttpOptions"] = "OPTIONS"
    };

    /// <summary>Framework filter base types (ASP.NET Core, MVC 5, Web API 2) a custom authorization attribute can derive from.</summary>
    private static readonly HashSet<string> FilterBaseTypes = new(StringComparer.Ordinal)
    {
        "AuthorizationFilterAttribute", "ActionFilterAttribute", "FilterAttribute", "TypeFilterAttribute", "ServiceFilterAttribute",
        "IAuthorizationFilter", "IAsyncAuthorizationFilter", "IAuthenticationFilter", "IActionFilter", "IAsyncActionFilter"
    };

    /// <summary>Evidence that a filter rejects the request as unauthenticated/forbidden.</summary>
    private static readonly Regex RejectsRequest = new(
        @"HttpStatusCode\s*\.\s*(Unauthorized|Forbidden)|Status40[13]|StatusCode\s*=\s*40[13]\b|\b(Unauthorized|Forbid|Challenge)(Result|ObjectResult)?\b",
        RegexOptions.Compiled);

    private readonly CSharpProject _project;
    private readonly Dictionary<string, ClassDeclarationSyntax> _classes = new(StringComparer.Ordinal);
    /// <summary>Attribute names (without "Attribute" suffix) of project-defined filters that enforce authorization.</summary>
    private readonly HashSet<string> _customAuthAttributes = new(StringComparer.Ordinal);
    private bool _hasGlobalCustomAuth;

    public List<EndpointInfo> Endpoints { get; } = new();
    public List<Finding> Findings { get; } = new();

    public EndpointAnalyzer(CSharpProject project)
    {
        _project = project;
        foreach (var (tree, _) in project.Trees)
            foreach (var c in tree.GetRoot().DescendantNodes().OfType<ClassDeclarationSyntax>())
                _classes.TryAdd(c.Identifier.Text, c);

        foreach (var cls in _classes.Values)
            if (IsCustomAuthFilter(cls))
                _customAuthAttributes.Add(cls.Identifier.Text.EndsWith("Attribute", StringComparison.Ordinal)
                    ? cls.Identifier.Text[..^"Attribute".Length] : cls.Identifier.Text);

        _hasGlobalCustomAuth = _customAuthAttributes.Count > 0 && project.Trees.Any(t =>
            t.Tree.GetRoot().DescendantNodes().OfType<InvocationExpressionSyntax>().Any(IsGlobalCustomAuthRegistration));

        var names = new[] { "Authorize" }.Concat(_customAuthAttributes).Select(Regex.Escape);
        _commentedAuth = new Regex(@"//\s*\[\s*(" + string.Join("|", names) + @")(Attribute)?\s*[\](,]", RegexOptions.Compiled);
    }

    private readonly Regex _commentedAuth;

    /// <summary>
    /// A project class is an authorization filter when it derives from a framework filter type (directly or through
    /// other project classes) and somewhere in that chain rejects the request with 401/403. Derived
    /// <c>AuthorizeAttribute</c>s always count. Sample: Web API <c>class Auth : ActionFilterAttribute</c> setting
    /// <c>actionContext.Response = new HttpResponseMessage(HttpStatusCode.Unauthorized)</c>.
    /// </summary>
    private bool IsCustomAuthFilter(ClassDeclarationSyntax cls)
    {
        var derivesFromFilter = false;
        var rejects = false;
        var seen = new HashSet<ClassDeclarationSyntax>();
        for (var c = cls; c is not null && seen.Add(c); c = BaseClass(c))
        {
            foreach (var t in c.BaseList?.Types ?? default)
            {
                var name = t.Type.ToString().Split('<')[0].Split('.').Last();
                if (name == "AuthorizeAttribute") return true;
                if (FilterBaseTypes.Contains(name)) derivesFromFilter = true;
            }
            rejects |= RejectsRequest.IsMatch(c.ToString()) || TypeFilterTargetRejects(c);
        }
        return derivesFromFilter && rejects;
    }

    /// <summary>ASP.NET Core <c>[X] : TypeFilterAttribute { X() : base(typeof(XFilter)) }</c>: the work happens in XFilter.</summary>
    private bool TypeFilterTargetRejects(ClassDeclarationSyntax c) =>
        c.Members.OfType<ConstructorDeclarationSyntax>()
            .SelectMany(ctor => ctor.Initializer?.ArgumentList.Arguments ?? default)
            .Select(a => a.Expression).OfType<TypeOfExpressionSyntax>()
            .Select(t => t.Type.ToString().Split('.').Last())
            .Any(n => _classes.TryGetValue(n, out var target) && RejectsRequest.IsMatch(target.ToString()));

    /// <summary><c>config.Filters.Add(new Auth())</c>, <c>filters.Add(new AuthAttribute())</c>, <c>options.Filters.Add&lt;Auth&gt;()</c>.</summary>
    private bool IsGlobalCustomAuthRegistration(InvocationExpressionSyntax inv)
    {
        if (inv.Expression is not MemberAccessExpressionSyntax ma || ma.Name.Identifier.Text != "Add") return false;
        if (!Regex.IsMatch(ma.Expression.ToString(), @"(^|\.)[Ff]ilters$")) return false;
        var typeName = ma.Name is GenericNameSyntax g
            ? g.TypeArgumentList.Arguments.FirstOrDefault()?.ToString()
            : inv.ArgumentList.Arguments.FirstOrDefault()?.Expression is ObjectCreationExpressionSyntax oc ? CSharpProject.CreatedTypeName(oc) : null;
        if (typeName is null) return false;
        typeName = typeName.Split('.').Last();
        if (typeName.EndsWith("Attribute", StringComparison.Ordinal)) typeName = typeName[..^"Attribute".Length];
        return _customAuthAttributes.Contains(typeName);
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
            var auth = methodAuth ?? classAuth ?? (_project.HasGlobalAuthorization || _hasGlobalCustomAuth ? "global-policy" : "anonymous");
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
                Add("CS-AUTH-001", "Yetkilendirmesiz endpoint", sev, Confidence.High, m, msg,
                    "Controller veya action seviyesine [Authorize(\"Permissions:...\")] ekleyin; anonim olması gerekiyorsa bilinçli olarak [AllowAnonymous] ile işaretleyin. Ayrıca global FallbackPolicy tanımlamayı değerlendirin.");
            }
            else if (ep.Auth == "anonymous" && explicitAnon && stateChanging)
            {
                Add("CS-AUTH-003", "Anonim durum değiştiren endpoint", Severity.Info, Confidence.Medium, m,
                    $"{ep.HttpMethod} /{ep.Route} [AllowAnonymous] ile açık. Login/health gibi bilinçli bir uç değilse yetki ekleyin.",
                    "Anonim erişimin gerekli olduğunu doğrulayın; rate limit ve girdi doğrulaması uygulayın.");
            }
            else if (ep.Auth == "authenticated" && stateChanging && controllerUsesPolicies)
            {
                Add("CS-AUTH-002", "Yetki (permission) kontrolü olmayan işlem", Severity.Medium, Confidence.Medium, m,
                    $"{ep.HttpMethod} /{ep.Route} yalnızca [Authorize] (oturum açmış herhangi bir kullanıcı) ile korunuyor; aynı controller'daki diğer işlemler permission politikası kullanıyor.",
                    "İşleme özel bir politika/rol tanımlayın (örn. [Authorize(\"Permissions:XXX\")]). Sunucular arası çağrılar için ayrı bir servis kimliği/rolü kullanın.");
            }
        }
    }

    private void Add(string id, string title, Severity sev, Confidence conf, MethodDeclarationSyntax m, string msg, string remediation)
    {
        if (_project.IsSuppressed(m.Identifier.Parent!, id)) return;
        Findings.Add(new Finding
        {
            RuleId = id,
            Title = title,
            Severity = sev,
            Confidence = conf,
            Category = "SAST",
            File = _project.PathOf(m),
            Line = CSharpProject.LineOf(m.Identifier.Parent!),
            Snippet = m.Identifier.Text + m.ParameterList,
            Message = msg,
            Remediation = remediation,
            Cwe = id == "CS-AUTH-002" ? "CWE-285" : "CWE-306",
            Owasp = "A01:2021 Broken Access Control",
            References = { "https://learn.microsoft.com/aspnet/core/security/authorization/simple" }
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
            var custom = attrs.Select(CSharpProject.AttrName).Where(_customAuthAttributes.Contains).Distinct().ToList();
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
        for (var c = BaseClass(cls); c is not null; c = BaseClass(c))
        {
            var a = ResolveAuth(c.AttributeLists);
            if (a is not null) return a;
        }
        return null;
    }

    private string? InheritedRoute(ClassDeclarationSyntax cls)
    {
        for (var c = BaseClass(cls); c is not null; c = BaseClass(c))
        {
            var r = RouteTemplates(c.AttributeLists).FirstOrDefault();
            if (r is not null) return r;
        }
        return null;
    }

    private ClassDeclarationSyntax? BaseClass(ClassDeclarationSyntax cls)
    {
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
            .Any(t => t.IsKind(SyntaxKind.SingleLineCommentTrivia) && _commentedAuth.IsMatch(t.ToString()));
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
