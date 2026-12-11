using System.Text.RegularExpressions;
using SecScan.Core;
using SecScan.Reporting;

namespace SecScan.Rules;

/// <summary>
/// "secscan rules test": kural klasörlerindeki tests/ örneklerini tarar ve açıklama satırlarıyla karşılaştırır.
///   // ruleid: KURAL-ID   -> sonraki kod satırında (ya da aynı satırda, kodun sonundaysa) bu kural bulgu ÜRETMELİ
///   // ok: KURAL-ID       -> o satırda bu kural bulgu ÜRETMEMELİ
/// Dosyada adı geçen bir kural, işaretlenmemiş bir satırda bulgu üretirse de hata sayılır (beklenmeyen bulgu).
/// Yorum işareti //, #, &lt;!--, /* veya @* olabilir; birden çok id virgülle ayrılır.
/// </summary>
public static class RuleTester
{
    private static readonly Regex Annotation = new(
        @"(?://|#|<!--|/\*|@\*)\s*(?<kind>ruleid|ok)\s*:\s*(?<ids>[A-Za-z0-9_\-]+(?:\s*,\s*[A-Za-z0-9_\-]+)*)",
        RegexOptions.Compiled);

    public sealed class Report
    {
        public List<string> Failures { get; } = new();
        public List<string> Warnings { get; } = new();
        public int Expectations { get; set; }
        public int TestedRules { get; set; }
        public List<string> Untested { get; } = new();
        public bool Success => Failures.Count == 0;
    }

    private sealed record Expectation(string File, int Line, int AnnotationLine, string RuleId, bool ShouldMatch);

    /// <summary>Verilen klasör "tests" ise kendisi, değilse altındaki tüm "tests" klasörleri.</summary>
    public static List<string> FindTestDirs(string path)
    {
        var full = Path.GetFullPath(path);
        if (!Directory.Exists(full)) return new();
        if (Path.GetFileName(full).Equals("tests", StringComparison.OrdinalIgnoreCase)) return new() { full };
        return Directory.GetDirectories(full, "tests", SearchOption.AllDirectories)
            .Where(d => !Directory.GetParent(d)!.FullName.Split(Path.DirectorySeparatorChar).Contains("tests", StringComparer.OrdinalIgnoreCase))
            .ToList();
    }

    public static async Task<Report> RunAsync(IEnumerable<string> testDirs, IEnumerable<string> extraRuleDirs)
    {
        var report = new Report();
        var tested = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var knownIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var roots = new List<string>();
        RuleSet? rules = null;

        foreach (var dir in testDirs)
        {
            var o = new ScanOptions
            {
                SourcePath = dir, Sast = true, Config = true, Sca = false, Dast = false,
                Offline = true, MinSeverity = Severity.Info
            };
            o.ExtraRuleDirs.AddRange(extraRuleDirs);

            var log = new List<string>();
            var previous = Log.Sink;
            Log.Sink = log.Add;
            ScanResult result;
            try
            {
                rules ??= ScanRunner.LoadRules(o);
                result = await ScanRunner.RunAsync(o);
            }
            finally
            {
                Log.Sink = previous;
            }
            report.Warnings.AddRange(log.Where(l => l.Contains("[uyarı]")).Distinct());

            foreach (var r in rules.Rules.Cast<RuleBase>().Concat(rules.Sinks).Concat(rules.MethodRules)) knownIds.Add(r.Id);
            roots.Add(Directory.GetParent(dir)!.FullName);

            var files = new SourceFiles(dir, Array.Empty<string>());
            foreach (var file in files.Files)
            {
                var rel = files.Relative(file);
                var expectations = Parse(rel, files.Read(file).Split('\n'));
                if (expectations.Count == 0) continue;

                var inFile = result.Findings.Where(f => f.File == rel).ToList();
                foreach (var e in expectations)
                {
                    report.Expectations++;
                    tested.Add(e.RuleId);
                    if (!knownIds.Contains(e.RuleId))
                    {
                        report.Failures.Add($"{rel}:{e.AnnotationLine}  {e.RuleId}: böyle bir kural yüklü değil");
                        continue;
                    }
                    var hit = inFile.Any(f => f.RuleId.Equals(e.RuleId, StringComparison.OrdinalIgnoreCase) && f.Line == e.Line);
                    if (e.ShouldMatch && !hit)
                        report.Failures.Add($"{rel}:{e.Line}  {e.RuleId}: bulgu BEKLENİYORDU, çıkmadı (kaçırma)");
                    else if (!e.ShouldMatch && hit)
                        report.Failures.Add($"{rel}:{e.Line}  {e.RuleId}: bulgu BEKLENMİYORDU, çıktı (yanlış pozitif)");
                }

                var annotatedIds = expectations.Select(e => e.RuleId).ToHashSet(StringComparer.OrdinalIgnoreCase);
                foreach (var f in inFile.Where(f => annotatedIds.Contains(f.RuleId)))
                {
                    if (expectations.Any(e => e.RuleId.Equals(f.RuleId, StringComparison.OrdinalIgnoreCase) && e.Line == f.Line)) continue;
                    report.Failures.Add($"{rel}:{f.Line}  {f.RuleId}: işaretlenmemiş satırda bulgu (yanlış pozitif ya da eksik 'ruleid' açıklaması)");
                }
            }
        }

        report.TestedRules = tested.Count;
        if (rules is not null)
        {
            report.Untested.AddRange(rules.Rules.Cast<RuleBase>().Concat(rules.Sinks).Concat(rules.MethodRules)
                .Where(r => r.SourceFile is not null && roots.Any(root => Path.GetFullPath(r.SourceFile).StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
                .Where(r => !tested.Contains(r.Id))
                .Select(r => r.Id).Distinct().OrderBy(x => x));
        }
        return report;
    }

    private static List<Expectation> Parse(string file, string[] lines)
    {
        var list = new List<Expectation>();
        for (var i = 0; i < lines.Length; i++)
        {
            var m = Annotation.Match(lines[i]);
            if (!m.Success) continue;

            int target;
            if (lines[i][..m.Index].Trim().Length > 0) target = i + 1; // kodun sonundaki açıklama: aynı satır
            else
            {
                var j = i + 1;
                while (j < lines.Length && (string.IsNullOrWhiteSpace(lines[j]) || IsAnnotationOnly(lines[j]))) j++;
                if (j >= lines.Length) continue;
                target = j + 1;
            }

            var should = m.Groups["kind"].Value == "ruleid";
            foreach (var id in m.Groups["ids"].Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries))
                list.Add(new Expectation(file, target, i + 1, id, should));
        }
        return list;
    }

    private static bool IsAnnotationOnly(string line)
    {
        var m = Annotation.Match(line);
        return m.Success && line[..m.Index].Trim().Length == 0;
    }
}
