using System.Diagnostics;
using SecScan.Analyzers;
using SecScan.Analyzers.CSharp;
using SecScan.Dast;
using SecScan.Reporting;
using SecScan.Rules;
using SecScan.Sca;

namespace SecScan.Core;

/// <summary>Runs a complete scan; shared by the CLI and the web UI.</summary>
public static class ScanRunner
{
    public static RuleSet LoadRules(ScanOptions o) => RuleLoader.Load(RuleDirs(o));

    /// <summary>Kural klasörleri, öncelik sırasıyla: yerleşik, kullanıcı, proje (.secscan/rules), ek klasörler.</summary>
    public static List<string> RuleDirs(ScanOptions o)
    {
        var dirs = RuleLoader.DefaultDirs(o.ExtraRuleDirs).ToList();
        if (o.IgnoreUserRules) dirs.Remove(RuleLoader.UserDir);
        // Project-local rules: <source>/.secscan/rules
        if (o.SourcePath is not null && Directory.Exists(o.SourcePath))
            dirs.Insert(o.IgnoreUserRules ? 1 : 2, ProjectRulesPath(o.SourcePath));
        return dirs;
    }

    /// <summary>Kaynağın proje kuralları klasörü (<c>&lt;kaynak&gt;/.secscan/rules</c>).</summary>
    public static string ProjectRulesPath(string sourcePath) => Path.Combine(sourcePath, ".secscan", "rules");

    /// <summary>Proje kuralları klasörü şu an diskte var mı.</summary>
    public static bool ProjectRulesAvailable(ScanOptions o) =>
        o.SourcePath is not null && Directory.Exists(o.SourcePath) && Directory.Exists(ProjectRulesPath(o.SourcePath));

    public static async Task<ScanResult> RunAsync(ScanOptions o, CancellationToken ct = default) =>
        Triage.Triage.Run(await ScanAsync(o, ct), new Triage.TriageOptions { MinSeverity = o.MinSeverity });

    /// <summary>Süzgeçsiz tarama: <see cref="ScanOptions.MinSeverity"/> uygulanmaz; kural metni doldurulmaz.</summary>
    public static async Task<RawResult> ScanAsync(ScanOptions o, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var rules = LoadRules(o);
        var result = new ScanResult();
        var startedAt = DateTime.Now;
        Log.Info($"SecScan  |  {rules.LoadedFiles.Count} kural dosyası, {rules.Rules.Count} desen kuralı, {rules.MethodRules.Count} Roslyn metot kuralı, {rules.Sinks.Count} taint sink, {rules.Dast.Count} DAST kontrolü");

        SourceFiles? files = null;
        if (o.SourcePath is not null)
        {
            files = new SourceFiles(o.SourcePath, o.Excludes);
            Log.Info($"Kaynak: {o.SourceLabel ?? files.Root} ({files.Files.Count} dosya)");
        }

        List<EndpointInfo> endpoints = new();
        CSharpProject? csProject = null;
        var index = files is null ? null : ProjectIndex.Build(files);
        IReadOnlyDictionary<string, GlobalAuthInfo> globalAuth = new Dictionary<string, GlobalAuthInfo>();
        // Kaynak varsa roller her modül birleşiminde sınıflanır (yalnız sözdizimi ayrıştırması; tek ayrıştırma).
        if (files is not null)
        {
            csProject = CSharpProject.Load(files);
            index!.ClassifyRoles(csProject);
        }
        if (files is not null && (o.Sast || o.Dast))
        {
            ct.ThrowIfCancellationRequested();
            Log.Info("[SAST] C# sözdizimi analizi…");
            var project = csProject!;
            var ix = index!;
            var classes = new ClassResolver(project, ix);
            var customAuth = new CustomAuthFilters(classes);
            globalAuth = GlobalAuthDetector.Detect(project, ix, customAuth);
            var ep = new EndpointAnalyzer(project, GlobalAuthDetector.Predicate(project, ix, globalAuth), classes, customAuth);
            ep.Run();
            endpoints = ep.Endpoints;
            foreach (var e in endpoints)
            {
                e.Project = ix.OwnerOf(e.File);
                e.NotInProject = !ix.IsInProject(e.File);
            }
            result.Endpoints.AddRange(endpoints);

            if (o.Sast)
            {
                var taint = new TaintEngine(project, rules);
                taint.Run();
                result.Findings.AddRange(ep.Findings);
                result.Findings.AddRange(new SqlBuildAnalyzer(project, taint, rules).Analyze());
                result.Findings.AddRange(new SinkAnalyzer(project, taint, rules).Analyze());
                result.Findings.AddRange(new RawSqlAnalyzer(project).Analyze(result.Findings.ToList()));
                result.Findings.AddRange(new UploadAnalyzer(project, rules).Analyze());
                result.Findings.AddRange(new StartupAnalyzer(project).Analyze());
                result.Findings.AddRange(new MethodRuleAnalyzer(project, rules).Analyze());
                result.Findings.AddRange(new PatternRuleAnalyzer(rules).Analyze(files, "SAST"));
                var unused = UsageAnalyzer.MarkUnused(project, files, result.Findings);
                Log.Info($"  {project.Trees.Count} C# dosyası, {endpoints.Count} endpoint, {unused} bulgu kullanılmayan kodda.");
            }
        }

        if (files is not null && o.Config)
        {
            ct.ThrowIfCancellationRequested();
            Log.Info("[CONFIG] Konfigürasyon kontrolleri…");
            result.Findings.AddRange(new PatternRuleAnalyzer(rules).Analyze(files, "CONFIG"));
        }

        if (files is not null && o.Sca)
        {
            ct.ThrowIfCancellationRequested();
            Log.Info($"[SCA] Bağımlılık zafiyetleri (OSV.dev + CISA KEV + EPSS){(o.Offline ? " [offline]" : "")}…");
            using var intel = new ThreatIntel(o.Offline);
            result.Findings.AddRange(await new ScaScanner(rules, intel).ScanAsync(files));
        }

        if (o.Dast && o.Target is not null)
        {
            ct.ThrowIfCancellationRequested();
            Log.Info("[DAST] Dinamik testler…");
            using var dast = new DastScanner(o, rules);
            result.Findings.AddRange(await dast.RunAsync(endpoints));
        }

        // Ham dosyaya ve kimlik özetlerine sır girmesin: her bulgunun parçası ve mesajı bir kez maskelenir (zaten maskeli metinde etkisiz).
        foreach (var f in result.Findings) MaskSecrets(f);
        var kept = result.Findings
            .Where(f => !rules.DisabledIds.Contains(f.RuleId)) // yerleşik analizör bulguları da kural dosyasından kapatılabilir
            .GroupBy(f => f.Fingerprint).Select(g => g.First())
            .ToList();
        Annotate(kept, files, csProject, index);
        CollapseSca(kept);

        var modules = new List<string>();
        if (o.Sast) modules.Add("sast");
        if (o.Config) modules.Add("config");
        if (o.Sca) modules.Add("sca");
        if (o.Dast) modules.Add("dast");
        var projectRules = o.SourcePath is not null && Directory.Exists(o.SourcePath) ? ProjectRulesPath(o.SourcePath) : null;
        var projectRulesLoaded = projectRules is not null && rules.DigestParts.Any(p => p.Dir == projectRules);
        var raw = new RawResult
        {
            Source = o.SourceLabel ?? (o.SourcePath is null ? "-" : Path.GetFullPath(o.SourcePath)),
            SourcePath = o.SourcePath is null ? null : Path.GetFullPath(o.SourcePath),
            Target = o.Target,
            StartedAt = startedAt,
            DurationSeconds = sw.Elapsed.TotalSeconds,
            RuleFiles = rules.LoadedFiles.Count,
            RulesDigest = rules.Digest,
            IgnoreUserRules = o.IgnoreUserRules,
            ExtraRuleDirs = o.ExtraRuleDirs.Select(Path.GetFullPath).ToList(),
            ProjectRulesLoaded = projectRulesLoaded,
            ProjectRulesDigest = projectRulesLoaded ? rules.DigestOf(d => d == projectRules) : null,
            OtherRulesDigest = rules.DigestOf(d => d != projectRules),
            Modules = modules,
            Findings = kept,
            Endpoints = result.Endpoints,
            Projects = index?.Projects.ToList() ?? new(),
            GlobalAuth = new Dictionary<string, GlobalAuthInfo>(globalAuth)
        };
        foreach (var id in kept.Select(f => f.RuleId).Distinct(StringComparer.OrdinalIgnoreCase))
            if (rules.TextOf(id) is { } text) raw.Rules[id] = text;
        return raw;
    }

    /// <summary>
    /// Parça (snippet) ve mesajdaki gizli değerleri dosya türüne göre maskeler. Desen kuralları parçayı zaten maskeler;
    /// Roslyn/taint analizörlerinin parçaları ve kaynak metni içeren mesajları burada maskelenir. Ayrıntı (Detail) mesajdan doldurulur.
    /// </summary>
    internal static void MaskSecrets(Finding f)
    {
        var path = f.File ?? "";
        if (!string.IsNullOrEmpty(f.Snippet)) f.Snippet = SecretMasker.Mask(f.Snippet, path);
        if (!string.IsNullOrEmpty(f.Message)) f.Message = SecretMasker.Mask(f.Message);
        if (!string.IsNullOrEmpty(f.Detail)) f.Detail = SecretMasker.Mask(f.Detail);
    }

    /// <summary>Göreli yol → ağaç; yalnız büyük/küçük harfi farklı yollar çakışırsa ilki kalır.</summary>
    internal static Dictionary<string, Microsoft.CodeAnalysis.SyntaxTree> BuildTreeMap(IEnumerable<(Microsoft.CodeAnalysis.SyntaxTree Tree, string RelativePath)> trees)
    {
        var map = new Dictionary<string, Microsoft.CodeAnalysis.SyntaxTree>(StringComparer.OrdinalIgnoreCase);
        foreach (var (tree, rel) in trees) map.TryAdd(rel, tree);
        return map;
    }

    /// <summary>
    /// Aynı projede birden çok manifest dosyasından gelen özdeş paket bulgularını (ekosistem, ad, sürüm, advisory/kural, proje) teke indirir:
    /// File = en küçük (ordinal) manifest yolu, Direct = herhangi biri, Approximate = hepsi; mesaj birleşik Direct değerine uyan kayıttan alınır.
    /// </summary>
    internal static void CollapseSca(List<Finding> findings)
    {
        var groups = findings.Where(f => f.Category == "SCA" && f.Package is not null)
            .GroupBy(f => (f.Package!.Ecosystem.ToLowerInvariant(), f.Package.Name.ToLowerInvariant(), f.Package.Version, f.Package.AdvisoryId ?? "", f.RuleId, (f.Project ?? "").ToLowerInvariant()))
            .Where(g => g.Count() > 1).ToList();
        foreach (var g in groups)
        {
            var members = g.OrderBy(f => f.File ?? "", StringComparer.Ordinal).ToList();
            var direct = members.Any(f => f.Package!.Direct);
            var approx = members.All(f => f.Package!.Approximate);
            var rep = members.OrderByDescending(f => f.Package!.Direct == direct).ThenByDescending(f => f.Package!.Approximate == approx).First();
            rep.Package = rep.Package! with { Direct = direct, Approximate = approx, Scope = PackageScope.Merge(members.Select(f => f.Package!.Scope)) };
            findings.RemoveAll(f => members.Contains(f) && !ReferenceEquals(f, rep));
            // File ve Fingerprint değişir; init olmayan alan.
            rep.File = members[0].File;
        }
    }

    /// <summary>Tüm bulgulara proje (kaynak yoksa veya dosyasız ise "."), .cs bulgularına "projede yok" bayrağı ve (Line &gt; 0) üye yazar.</summary>
    internal static void Annotate(List<Finding> findings, SourceFiles? files, CSharpProject? csProject, ProjectIndex? index)
    {
        if (files is null || index is null)
        {
            foreach (var f in findings) f.Project ??= ProjectIndex.RootId;
            return;
        }
        var trees = BuildTreeMap(csProject?.Trees ?? new());
        foreach (var f in findings)
        {
            // SCA'da File manifest yoludur (csproj, packages.config, package.json, istemci .js, …); proje o dosyanın sahibidir.
            if (f.Category == "SCA") f.Project = index.OwnerOf(f.File);
            else f.Project ??= index.OwnerOf(f.File);
            // Yalnız .cs dosyaları etiketlenir (Web.config, .cshtml, JS, SCA proje listesi etiketsiz kalır).
            if (f.File is not null && f.File.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)) f.NotInProject = !index.IsInProject(f.File);
            if (f.File is null || f.Line <= 0 || f.Member is not null || !f.File.EndsWith(".cs", StringComparison.OrdinalIgnoreCase)) continue;
            if (!trees.TryGetValue(f.File, out var tree))
            {
                var full = Path.Combine(files.Root, f.File);
                if (!File.Exists(full)) continue;
                tree = Microsoft.CodeAnalysis.CSharp.CSharpSyntaxTree.ParseText(files.Read(full));
                trees[f.File] = tree;
            }
            f.Member = MemberLocator.MemberAt(tree, f.Line);
        }
    }
}
