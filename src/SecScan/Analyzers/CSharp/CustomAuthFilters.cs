using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecScan.Analyzers.CSharp;

/// <summary>
/// Recognizes project-defined authorization filters. Names are resolved from the place they are used (own project first,
/// then its referenced projects), so a filter of one application never counts for another one that has a same-named class.
/// </summary>
public sealed class CustomAuthFilters
{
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

    private static readonly Regex CommentedAttribute = new(@"//\s*\[\s*(?:\w+\.)*(?<name>\w+)\s*[\](,]", RegexOptions.Compiled);

    private readonly ClassResolver _resolver;
    private readonly Dictionary<ClassDeclarationSyntax, bool> _cache = new();

    public CustomAuthFilters(ClassResolver resolver) => _resolver = resolver;

    /// <summary>Does <paramref name="typeName"/> (with or without the "Attribute" suffix), used at <paramref name="at"/>, enforce authorization?
    /// When the name stays ambiguous every candidate has to.</summary>
    public bool Recognizes(string typeName, SyntaxNode at)
    {
        var name = Simple(typeName);
        // [Page] means PageAttribute even when a plain class named Page is in scope.
        var found = _resolver.Resolve(name + "Attribute", at);
        if (found.Count == 0) found = _resolver.Resolve(name, at);
        return found.Count > 0 && found.All(IsAuthFilter);
    }

    /// <summary>Is the comment a disabled authorization attribute: <c>//[Authorize]</c> or a project-defined filter?</summary>
    public bool IsCommentedAuth(string comment, SyntaxNode at)
    {
        var m = CommentedAttribute.Match(comment);
        if (!m.Success) return false;
        var name = m.Groups["name"].Value;
        return name is "Authorize" or "AuthorizeAttribute" || Recognizes(name, at);
    }

    /// <summary>Type registered by <c>X.Filters.Add(new Auth())</c> or <c>X.Filters.Add&lt;Auth&gt;()</c>; otherwise null.</summary>
    public static string? RegisteredFilter(InvocationExpressionSyntax inv)
    {
        if (inv.Expression is not MemberAccessExpressionSyntax { Name.Identifier.Text: "Add" } ma) return null;
        var receiver = ma.Expression switch
        {
            MemberAccessExpressionSyntax r => r.Name.Identifier.Text,
            IdentifierNameSyntax i => i.Identifier.Text,
            _ => ""
        };
        if (!receiver.Equals("Filters", StringComparison.OrdinalIgnoreCase)) return null;
        if (ma.Name is GenericNameSyntax g) return g.TypeArgumentList.Arguments.FirstOrDefault() is { } t ? Simple(t.ToString()) : null;
        return inv.ArgumentList.Arguments.FirstOrDefault()?.Expression is ObjectCreationExpressionSyntax oc ? CSharpProject.CreatedTypeName(oc) : null;
    }

    /// <summary>
    /// A project class is an authorization filter when it derives from a framework filter type (directly or through
    /// other project classes) and somewhere in that chain rejects the request with 401/403. Derived
    /// <c>AuthorizeAttribute</c>s always count. Sample: Web API <c>class Auth : ActionFilterAttribute</c> setting
    /// <c>actionContext.Response = new HttpResponseMessage(HttpStatusCode.Unauthorized)</c>.
    /// </summary>
    private bool IsAuthFilter(ClassDeclarationSyntax cls)
    {
        if (_cache.TryGetValue(cls, out var known)) return known;
        var derivesFromFilter = false;
        var rejects = false;
        var seen = new HashSet<ClassDeclarationSyntax>();
        for (var c = cls; c is not null && seen.Add(_resolver.Parts(c)[0]); c = _resolver.BaseOf(c))
        {
            foreach (var part in _resolver.Parts(c))
            {
                foreach (var t in part.BaseList?.Types ?? default)
                {
                    var name = Simple(t.Type.ToString());
                    if (name == "AuthorizeAttribute") return _cache[cls] = true;
                    if (FilterBaseTypes.Contains(name)) derivesFromFilter = true;
                }
                rejects |= RejectsRequest.IsMatch(part.ToString()) || TypeFilterTargetRejects(part);
            }
        }
        return _cache[cls] = derivesFromFilter && rejects;
    }

    /// <summary>ASP.NET Core <c>[X] : TypeFilterAttribute { X() : base(typeof(XFilter)) }</c>: the work happens in XFilter.</summary>
    private bool TypeFilterTargetRejects(ClassDeclarationSyntax c) =>
        c.Members.OfType<ConstructorDeclarationSyntax>()
            .SelectMany(ctor => ctor.Initializer?.ArgumentList.Arguments ?? default)
            .Select(a => a.Expression).OfType<TypeOfExpressionSyntax>()
            .Select(t => _resolver.Resolve(Simple(t.Type.ToString()), c))
            .Any(found => found.Count > 0 && found.All(x => _resolver.Parts(x).Any(p => RejectsRequest.IsMatch(p.ToString()))));

    private static string Simple(string type) => type.Split('<')[0].Split('.').Last();
}
