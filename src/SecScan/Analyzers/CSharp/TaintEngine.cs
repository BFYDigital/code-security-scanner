using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Rules;
using RuleSet = SecScan.Rules.RuleSet;

namespace SecScan.Analyzers.CSharp;

/// <summary>
/// Lightweight, syntax-based, inter-procedural, kind-aware taint tracking.
/// Untrusted data starts at controller action parameters and at source expressions (Request.Query, IFormFile.FileName ...)
/// and is propagated through local assignments, foreach loops, lambdas and calls to methods declared in the scanned code.
/// Taint is tracked per sink kind (sql, path, ssrf ...) so that a value escaped for SQL is not reported at SQL sinks
/// while still being tracked for the other kinds. Calls to project methods use return-value summaries.
/// </summary>
public sealed class TaintEngine
{
    public const string Any = "any";

    private readonly CSharpProject _project;
    private readonly RuleSet _rules;
    private readonly List<Regex> _sources;
    private readonly Dictionary<BaseMethodDeclarationSyntax, Dictionary<int, HashSet<string>>> _taintedParams = new();
    private readonly Dictionary<(BaseMethodDeclarationSyntax, string), string> _origins = new();
    private readonly Dictionary<BaseMethodDeclarationSyntax, MethodTaint> _cache = new();
    private readonly Dictionary<(BaseMethodDeclarationSyntax, string), bool> _returnSummaries = new();
    private readonly HashSet<BaseMethodDeclarationSyntax> _summaryInProgress = new();

    /// <summary>"any" first, then every sink kind declared in the rules.</summary>
    public IReadOnlyList<string> Kinds { get; }

    public CSharpProject Project => _project;

    public TaintEngine(CSharpProject project, RuleSet rules)
    {
        _project = project;
        _rules = rules;
        _sources = rules.Sources.Select(s => new Regex(s, RegexOptions.Compiled)).ToList();
        Kinds = new[] { Any }.Concat(rules.Sinks.Select(s => s.Kind).Where(k => !string.IsNullOrEmpty(k)))
            .Append("sql").Distinct(StringComparer.Ordinal).ToList();
    }

    public void Run()
    {
        var queue = new Queue<BaseMethodDeclarationSyntax>();
        foreach (var (tree, _) in _project.Trees)
        {
            foreach (var m in tree.GetRoot().DescendantNodes().OfType<MethodDeclarationSyntax>())
            {
                if (!CSharpProject.IsAction(m)) continue;
                _taintedParams[m] = m.ParameterList.Parameters
                    .Select((p, i) => (p, i))
                    .Where(x => !CSharpProject.IsSafeParameter(x.p))
                    .ToDictionary(x => x.i, _ => new HashSet<string>(Kinds, StringComparer.Ordinal));
                var origin = $"{((ClassDeclarationSyntax)m.Parent!).Identifier.Text}.{m.Identifier.Text}";
                foreach (var k in Kinds) _origins[(m, k)] = origin;
                queue.Enqueue(m);
            }
        }

        var guard = 0;
        while (queue.Count > 0 && guard++ < 200_000)
        {
            var m = queue.Dequeue();
            _cache.Remove(m);
            var ctx = For(m);
            var body = (SyntaxNode?)m.Body ?? m.ExpressionBody;
            if (body is null) continue;

            foreach (var node in body.DescendantNodes())
            {
                var args = node switch
                {
                    InvocationExpressionSyntax inv => inv.ArgumentList,
                    ObjectCreationExpressionSyntax oc => oc.ArgumentList,
                    _ => null
                };
                if (args is null || args.Arguments.Count == 0) continue;
                var callees = Resolve((ExpressionSyntax)node);
                if (callees.Count == 0) continue;

                var taintedArgs = args.Arguments
                    .Select((a, i) => (a, i))
                    .Where(x => x.a.NameColon is null)
                    .Select(x => (x.i, Kinds: ctx.KindsOf(x.a.Expression)))
                    .Where(x => x.Kinds.Count > 0)
                    .ToList();
                if (taintedArgs.Count == 0) continue;

                foreach (var callee in callees)
                {
                    var ps = callee.ParameterList.Parameters;
                    if (!_taintedParams.TryGetValue(callee, out var map))
                        _taintedParams[callee] = map = new Dictionary<int, HashSet<string>>();

                    var changed = false;
                    foreach (var (i, kinds) in taintedArgs)
                    {
                        var pi = Math.Min(i, ps.Count - 1);
                        if (pi < 0 || CSharpProject.IsSafeParameter(ps[pi])) continue;
                        if (!map.TryGetValue(pi, out var existing))
                            map[pi] = existing = new HashSet<string>(StringComparer.Ordinal);
                        foreach (var k in kinds)
                        {
                            if (!existing.Add(k)) continue;
                            changed = true;
                            if (_origins.TryGetValue((m, k), out var o)) _origins.TryAdd((callee, k), o);
                        }
                    }
                    if (changed)
                    {
                        _cache.Remove(callee);
                        queue.Enqueue(callee);
                    }
                }
            }
        }
    }

    /// <summary>Resolves a call to methods/constructors declared in the scanned code (by name, arity and receiver hint).</summary>
    public List<BaseMethodDeclarationSyntax> Resolve(ExpressionSyntax call)
    {
        var (name, args) = call switch
        {
            InvocationExpressionSyntax inv => (CSharpProject.InvokedName(inv), inv.ArgumentList),
            ObjectCreationExpressionSyntax oc => (".ctor:" + CSharpProject.CreatedTypeName(oc), oc.ArgumentList),
            _ => (null, null)
        };
        if (name is null || !_project.MethodsByName.TryGetValue(name, out var all)) return new();
        var argCount = args?.Arguments.Count ?? 0;
        var byArity = all.Where(c =>
        {
            var ps = c.ParameterList.Parameters;
            var hasParams = ps.Any(p => p.Modifiers.Any(SyntaxKind.ParamsKeyword));
            var required = ps.Count(p => p.Default is null && !p.Modifiers.Any(SyntaxKind.ParamsKeyword));
            return argCount >= required && (argCount <= ps.Count || hasParams);
        }).ToList();
        return NarrowByReceiver(byArity, call as InvocationExpressionSyntax);
    }

    /// <summary>
    /// Without a semantic model, calls are resolved by name. When the receiver looks like a field/variable
    /// named after a type (_fileManager, fileService, FileDownloader), keep only candidates declared in a matching type.
    /// </summary>
    private static List<BaseMethodDeclarationSyntax> NarrowByReceiver(List<BaseMethodDeclarationSyntax> candidates, InvocationExpressionSyntax? inv)
    {
        if (candidates.Count < 2 || inv?.Expression is not MemberAccessExpressionSyntax ma) return candidates;
        var receiver = ma.Expression switch
        {
            IdentifierNameSyntax id => id.Identifier.Text,
            MemberAccessExpressionSyntax inner => inner.Name.Identifier.Text,
            _ => null
        };
        if (receiver is null) return candidates;
        var hint = receiver.TrimStart('_').ToLowerInvariant();
        if (hint.Length < 3) return candidates;

        var matching = candidates.Where(c =>
        {
            var type = c.FirstAncestorOrSelf<TypeDeclarationSyntax>();
            if (type is null) return false;
            var names = new[] { type.Identifier.Text }
                .Concat(type.BaseList?.Types.Select(t => t.Type.ToString().Split('<')[0].Split('.').Last()) ?? Enumerable.Empty<string>())
                .Select(n => n.ToLowerInvariant());
            return names.Any(n => n == hint || n == "i" + hint || n.EndsWith(hint) || hint.EndsWith(n.TrimStart('i')));
        }).ToList();
        return matching.Count > 0 ? matching : candidates;
    }

    /// <summary>
    /// Context-insensitive summary: can the method's return value carry data tainted for <paramref name="kind"/>
    /// when every non-trivial parameter is tainted? Recursive cycles are answered conservatively (true).
    /// </summary>
    public bool ReturnTainted(BaseMethodDeclarationSyntax m, string kind)
    {
        if (_returnSummaries.TryGetValue((m, kind), out var cached)) return cached;
        if (!_summaryInProgress.Add(m)) return true;
        try
        {
            if (m is MethodDeclarationSyntax { ReturnType: PredefinedTypeSyntax p } && p.Keyword.IsKind(SyntaxKind.VoidKeyword))
                return _returnSummaries[(m, kind)] = false;

            var worstCase = m.ParameterList.Parameters
                .Select((p, i) => (p, i))
                .Where(x => !CSharpProject.IsSafeParameter(x.p))
                .ToDictionary(x => x.p.Identifier.Text, _ => new HashSet<string>(Kinds, StringComparer.Ordinal));
            var ctx = new MethodTaint(this, m, worstCase, _rules, _sources);

            IEnumerable<ExpressionSyntax> returns = m.ExpressionBody is not null
                ? new[] { m.ExpressionBody.Expression }
                : m.Body?.DescendantNodes()
                      .Where(n => n.FirstAncestorOrSelf<LambdaExpressionSyntax>() is null && n.FirstAncestorOrSelf<LocalFunctionStatementSyntax>() is null)
                      .OfType<ReturnStatementSyntax>()
                      .Where(r => r.Expression is not null)
                      .Select(r => r.Expression!) ?? Enumerable.Empty<ExpressionSyntax>();

            return _returnSummaries[(m, kind)] = returns.Any(r => ctx.IsTainted(r, kind));
        }
        finally
        {
            _summaryInProgress.Remove(m);
        }
    }

    /// <summary>Returns the action (Controller.Action) from which data tainted for <paramref name="kind"/> reaches this method.</summary>
    public string? OriginOf(BaseMethodDeclarationSyntax m, string kind = Any) =>
        _origins.GetValueOrDefault((m, kind)) ?? _origins.GetValueOrDefault((m, Any));

    public bool IsActionContext(BaseMethodDeclarationSyntax m) => m is MethodDeclarationSyntax md && CSharpProject.IsAction(md);

    public MethodTaint For(BaseMethodDeclarationSyntax m)
    {
        if (_cache.TryGetValue(m, out var t)) return t;
        var names = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
        if (_taintedParams.TryGetValue(m, out var map))
            foreach (var (i, kinds) in map)
                if (i < m.ParameterList.Parameters.Count)
                    names[m.ParameterList.Parameters[i].Identifier.Text] = new HashSet<string>(kinds, StringComparer.Ordinal);

        t = new MethodTaint(this, m, names, _rules, _sources);
        _cache[m] = t;
        return t;
    }
}

public sealed class MethodTaint
{
    private static readonly HashSet<string> NonStringResults = new(StringComparer.Ordinal)
    {
        "Count", "LongCount", "Any", "All", "Contains", "ContainsKey", "StartsWith", "EndsWith", "Equals", "IsNullOrEmpty",
        "IsNullOrWhiteSpace", "GetHashCode", "CompareTo", "IndexOf", "LastIndexOf", "Parse", "TryParse", "ToInt32",
        "ToInt64", "ToInt16", "ToBoolean", "ToDecimal", "ToDouble", "Exists", "Length", "HasValue", "Sum", "Max", "Min",
        "NewGuid", "GetType", "IsMatch", "ReferenceEquals", "Average", "Ticks", "Year", "Month", "Day"
    };

    private static readonly Regex NumericMember = new(@"^(id|ID|Id|.+(Id|ID)|Count|Length|HasValue|status|Status|order|Order|version|Version|Year|Month|Day|Ticks)$", RegexOptions.Compiled);
    private static readonly Regex NumericCast = new(@"^(int|long|short|byte|bool|decimal|double|float|uint|ulong|Guid|DateTime)\??$", RegexOptions.Compiled);

    private readonly TaintEngine _engine;
    private readonly RuleSet _rules;
    private readonly List<Regex> _sources;
    /// <summary>Variable name -> kinds for which it is tainted ("any" always included when tainted).</summary>
    private readonly Dictionary<string, HashSet<string>> _tainted;
    private readonly Dictionary<string, HashSet<string>> _validated = new();
    private readonly string _bodyText;

    public BaseMethodDeclarationSyntax Method { get; }
    public IReadOnlyCollection<string> TaintedNames => _tainted.Keys;
    public bool HasAnyTaint => _tainted.Count > 0 || _sources.Any(s => s.IsMatch(_bodyText));

    public MethodTaint(TaintEngine engine, BaseMethodDeclarationSyntax method, Dictionary<string, HashSet<string>> taintedParams,
        RuleSet rules, List<Regex> sources)
    {
        _engine = engine;
        Method = method;
        _rules = rules;
        _sources = sources;
        _tainted = taintedParams;
        var body = (SyntaxNode?)method.Body ?? method.ExpressionBody;
        _bodyText = body?.ToString() ?? "";
        if (body is not null) Propagate(body);
    }

    /// <summary>All kinds for which the expression is tainted (empty when clean).</summary>
    public HashSet<string> KindsOf(ExpressionSyntax e)
    {
        var result = new HashSet<string>(StringComparer.Ordinal);
        if (Find(e, TaintEngine.Any) is null) return result;
        foreach (var k in _engine.Kinds)
            if (Find(e, k) is not null) result.Add(k);
        return result;
    }

    private bool Merge(string name, HashSet<string> kinds)
    {
        if (kinds.Count == 0) return false;
        if (!_tainted.TryGetValue(name, out var existing))
        {
            _tainted[name] = new HashSet<string>(kinds, StringComparer.Ordinal);
            return true;
        }
        var changed = false;
        foreach (var k in kinds) changed |= existing.Add(k);
        return changed;
    }

    private void Propagate(SyntaxNode body)
    {
        for (var pass = 0; pass < 4; pass++)
        {
            var changed = false;
            foreach (var node in body.DescendantNodes())
            {
                switch (node)
                {
                    case VariableDeclaratorSyntax { Initializer: not null } v:
                        changed |= Merge(v.Identifier.Text, KindsOf(v.Initializer.Value));
                        break;
                    case AssignmentExpressionSyntax { Left: IdentifierNameSyntax target } a:
                        changed |= Merge(target.Identifier.Text, KindsOf(a.Right));
                        break;
                    case AssignmentExpressionSyntax { Left: DeclarationExpressionSyntax or TupleExpressionSyntax } da:
                        var dk = KindsOf(da.Right);
                        foreach (var id in da.Left.DescendantNodes().OfType<SingleVariableDesignationSyntax>())
                            changed |= Merge(id.Identifier.Text, dk);
                        foreach (var id in da.Left.DescendantNodes().OfType<ArgumentSyntax>().Select(x => x.Expression).OfType<IdentifierNameSyntax>())
                            changed |= Merge(id.Identifier.Text, dk);
                        break;
                    case ForEachStatementSyntax f:
                        changed |= Merge(f.Identifier.Text, KindsOf(f.Expression));
                        break;
                    case ForEachVariableStatementSyntax fv:
                        var fk = KindsOf(fv.Expression);
                        foreach (var id in fv.Variable.DescendantNodes().OfType<SingleVariableDesignationSyntax>())
                            changed |= Merge(id.Identifier.Text, fk);
                        break;
                    case SimpleLambdaExpressionSyntax { Parent: ArgumentSyntax { Parent.Parent: InvocationExpressionSyntax { Expression: MemberAccessExpressionSyntax ma } } } l:
                        changed |= Merge(l.Parameter.Identifier.Text, KindsOf(ma.Expression));
                        break;
                    case DeclarationExpressionSyntax { Parent: ArgumentSyntax arg, Designation: SingleVariableDesignationSyntax sv }
                        when arg.Parent?.Parent is InvocationExpressionSyntax inv:
                        var kinds = new HashSet<string>(StringComparer.Ordinal);
                        foreach (var other in inv.ArgumentList.Arguments.Where(x => x != arg))
                            kinds.UnionWith(KindsOf(other.Expression));
                        changed |= Merge(sv.Identifier.Text, kinds);
                        break;
                }
            }
            if (!changed) break;
        }
    }

    public static string? RootIdentifier(ExpressionSyntax e) => e switch
    {
        IdentifierNameSyntax id => id.Identifier.Text,
        MemberAccessExpressionSyntax ma => ma.Expression is ThisExpressionSyntax ? ma.Name.Identifier.Text : RootIdentifier(ma.Expression),
        ElementAccessExpressionSyntax ea => RootIdentifier(ea.Expression),
        ConditionalAccessExpressionSyntax ca => RootIdentifier(ca.Expression),
        _ => null
    };

    /// <summary>Returns the first tainted sub-expression text (for reporting) or null.</summary>
    public string? TaintedPart(ExpressionSyntax e, string kind) => Find(e, kind)?.ToString();

    public bool IsTainted(ExpressionSyntax e, string kind) => Find(e, kind) is not null;

    private SyntaxNode? Find(SyntaxNode node, string kind)
    {
        switch (node)
        {
            case LiteralExpressionSyntax:
            case TypeOfExpressionSyntax:
            case SizeOfExpressionSyntax:
            case DefaultExpressionSyntax:
            case LambdaExpressionSyntax:
            case IsPatternExpressionSyntax:
                return null;

            case IdentifierNameSyntax id:
                return _tainted.TryGetValue(id.Identifier.Text, out var kinds) && kinds.Contains(kind)
                       && !IsValidated(id.Identifier.Text, kind) ? id : null;

            case CastExpressionSyntax c:
                return NumericCast.IsMatch(c.Type.ToString()) ? null : Find(c.Expression, kind);

            case BinaryExpressionSyntax b:
                if (!b.IsKind(SyntaxKind.AddExpression) && !b.IsKind(SyntaxKind.CoalesceExpression)) return null;
                return Find(b.Left, kind) ?? Find(b.Right, kind);

            case PrefixUnaryExpressionSyntax:
                return null;

            case ConditionalExpressionSyntax ce:
                return Find(ce.WhenTrue, kind) ?? Find(ce.WhenFalse, kind);

            case MemberAccessExpressionSyntax ma:
                if (IsSource(ma)) return ma;
                if (ma.Parent is not InvocationExpressionSyntax && IsValueLike(ma))
                    return null;
                return Find(ma.Expression, kind) is not null ? ma : null;

            case InvocationExpressionSyntax inv:
            {
                var name = CSharpProject.InvokedName(inv);
                if (name is not null)
                {
                    if (_rules.IsSanitizer(kind, name) || NonStringResults.Contains(name)) return null;
                    if (name == "Replace" && kind is "sql" or TaintEngine.Any && inv.ArgumentList.Arguments.FirstOrDefault()?.ToString() is "\"'\"" or "'\\''") return null;
                    if (name == "ToString" && inv.ArgumentList.Arguments.Count > 0 && inv.ArgumentList.Arguments[0].Expression is LiteralExpressionSyntax)
                        return null;
                }

                var receiverTainted = false;
                if (inv.Expression is MemberAccessExpressionSyntax rec)
                {
                    if (IsSource(rec)) return inv;
                    receiverTainted = Find(rec.Expression, kind) is not null;
                }

                // Calls into project code: trust the callee's return summary for specific kinds.
                if (kind != TaintEngine.Any)
                {
                    var callees = _engine.Resolve(inv);
                    if (callees.Count > 0 && callees.All(c => !_engine.ReturnTainted(c, kind)
                                                             && (!receiverTainted || c.Modifiers.Any(SyntaxKind.StaticKeyword))))
                        return null;
                }

                if (receiverTainted) return inv;
                foreach (var a in inv.ArgumentList.Arguments)
                    if (Find(a.Expression, kind) is not null) return inv;
                return null;
            }

            case ArgumentSyntax arg:
                return Find(arg.Expression, kind);
        }

        foreach (var child in node.ChildNodes())
        {
            var r = Find(child, kind);
            if (r is not null) return r;
        }
        return null;
    }

    /// <summary>Numeric/bool/date member (by name heuristics or declared type), or Nullable&lt;T&gt;.Value of such a member.</summary>
    private bool IsValueLike(MemberAccessExpressionSyntax ma)
    {
        var name = ma.Name.Identifier.Text;
        if (NumericMember.IsMatch(name) || NonStringResults.Contains(name) || _engine.Project.IsValueTyped(ma)) return true;
        return name == "Value" && ma.Expression is MemberAccessExpressionSyntax inner && IsValueLike(inner);
    }

    private bool IsSource(MemberAccessExpressionSyntax ma)
    {
        if (_sources.Count == 0) return false;
        var text = ma.ToString();
        return _sources.Any(s => s.IsMatch(text));
    }

    private bool IsValidated(string identifier, string kind)
    {
        if (kind == TaintEngine.Any) return false;
        if (!_validated.TryGetValue(kind, out var set))
        {
            set = new HashSet<string>(StringComparer.Ordinal);
            var body = (SyntaxNode?)Method.Body ?? Method.ExpressionBody;
            if (body is not null)
            {
                foreach (var inv in body.DescendantNodes().OfType<InvocationExpressionSyntax>())
                {
                    var name = CSharpProject.InvokedName(inv);
                    if (name is null || !_rules.IsValidator(kind, name)) continue;
                    foreach (var id in inv.ArgumentList.DescendantNodes().OfType<IdentifierNameSyntax>())
                        set.Add(id.Identifier.Text);
                    if (inv.Expression is MemberAccessExpressionSyntax ma && RootIdentifier(ma.Expression) is { } root)
                        set.Add(root);
                }
                // Canonicalisation + prefix check is the standard path traversal guard.
                if (kind == "path" && _bodyText.Contains("GetFullPath") && _bodyText.Contains("StartsWith("))
                    set.UnionWith(_tainted.Keys);
            }
            _validated[kind] = set;
        }
        return set.Contains(identifier);
    }
}
