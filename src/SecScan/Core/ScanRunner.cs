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
    public static RuleSet LoadRules(ScanOptions o)
    {
        var dirs = RuleLoader.DefaultDirs(o.ExtraRuleDirs).ToList();
        // Project-local rules: <source>/.secscan/rules
        if (o.SourcePath is not null && Directory.Exists(o.SourcePath))
            dirs.Insert(2, Path.Combine(o.SourcePath, ".secscan", "rules"));
        return RuleLoader.Load(dirs);
    }

    public static async Task<ScanResult> RunAsync(ScanOptions o, CancellationToken ct = default)
    {
        var sw = Stopwatch.StartNew();
        var rules = LoadRules(o);
        var result = new ScanResult
        {
            Source = o.SourceLabel ?? (o.SourcePath is null ? "-" : Path.GetFullPath(o.SourcePath)),
            Target = o.Target,
            RuleFiles = rules.LoadedFiles.Count
        };
        Log.Info($"SecScan  |  {rules.LoadedFiles.Count} kural dosyası, {rules.Rules.Count} desen kuralı, {rules.MethodRules.Count} Roslyn metot kuralı, {rules.Sinks.Count} taint sink, {rules.Dast.Count} DAST kontrolü");

        SourceFiles? files = null;
        if (o.SourcePath is not null)
        {
            files = new SourceFiles(o.SourcePath, o.Excludes);
            Log.Info($"Kaynak: {o.SourceLabel ?? files.Root} ({files.Files.Count} dosya)");
        }

        List<EndpointInfo> endpoints = new();
        if (files is not null && (o.Sast || o.Dast))
        {
            ct.ThrowIfCancellationRequested();
            Log.Info("[SAST] C# sözdizimi analizi…");
            var project = CSharpProject.Load(files);
            var ep = new EndpointAnalyzer(project);
            ep.Run();
            endpoints = ep.Endpoints;
            result.Endpoints.AddRange(endpoints);

            if (o.Sast)
            {
                var taint = new TaintEngine(project, rules);
                taint.Run();
                result.Findings.AddRange(ep.Findings);
                result.Findings.AddRange(new SqlBuildAnalyzer(project, taint, rules).Analyze());
                result.Findings.AddRange(new SinkAnalyzer(project, taint, rules).Analyze());
                result.Findings.AddRange(new UploadAnalyzer(project, rules).Analyze());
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

        var kept = result.Findings
            .Where(f => f.Severity >= o.MinSeverity)
            .GroupBy(f => f.Fingerprint).Select(g => g.First())
            .ToList();
        result.Findings.Clear();
        result.Findings.AddRange(kept);
        result.Duration = sw.Elapsed;
        return result;
    }
}
