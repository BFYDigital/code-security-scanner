using System.Text.RegularExpressions;
using SecScan.Core;
using SecScan.Reporting;

namespace SecScan.Tests;

/// <summary>Repo kökünü bulur (SecScan.slnx'in bulunduğu klasör).</summary>
public static class RepoPaths
{
    public static string Root { get; } = FindRoot();

    public static string Fixture(string name) => Path.Combine(Root, "tests", "fixtures", name);

    private static string FindRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "SecScan.slnx"))) dir = dir.Parent;
        return dir?.FullName ?? throw new InvalidOperationException("SecScan.slnx bulunamadı.");
    }
}

/// <summary>Karakterizasyon: sentetik projenin HTML/MD/JSON raporları beklenen dosyalarla (zaman/süre normalize edilerek) birebir aynı olmalı.</summary>
public sealed class GoldenTests
{
    private static readonly string[] ReportFiles = { "secscan-report.html", "secscan-report.md", "secscan-report.json" };

    [Fact]
    public void Golden_ReportMatchesExpected()
    {
        var (dir, _) = ScanFixture("golden");
        try
        {
            var expectedDir = Path.Combine(RepoPaths.Root, "tests", "SecScan.Tests", "Golden", "expected");
            var update = Environment.GetEnvironmentVariable("SECSCAN_UPDATE_GOLDEN") == "1";
            foreach (var file in ReportFiles)
            {
                var actual = Normalize(File.ReadAllText(Path.Combine(dir, "out", file)));
                var expectedPath = Path.Combine(expectedDir, file);
                if (file.EndsWith(".json", StringComparison.Ordinal))
                    using (System.Text.Json.JsonDocument.Parse(actual.Replace("\"RuleFiles\": <N>", "\"RuleFiles\": 0"))) { }
                if (update)
                {
                    Directory.CreateDirectory(expectedDir);
                    File.WriteAllText(expectedPath, actual);
                    continue;
                }
                Assert.True(File.Exists(expectedPath), $"Beklenen dosya yok: {expectedPath}. SECSCAN_UPDATE_GOLDEN=1 ile çalıştırın.");
                Assert.Equal(Normalize(File.ReadAllText(expectedPath)), actual);
            }
        }
        finally
        {
            DeleteDir(dir);
        }
    }

    [Fact]
    public async Task ReportFromRaw_SourceDeleted_IdenticalToDirect()
    {
        var (dir, _) = ScanFixture("golden");
        var dirB = Path.Combine(dir, "out2");
        try
        {
            Directory.Delete(Path.Combine(dir, "src"), recursive: true);
            var code = await Program.ReportAsync(new[] { "report", "--raw", Path.Combine(dir, "out", RawStore.FileName), "--out", dirB, "--format", "html,md,json" });
            Assert.Equal(0, code);
            foreach (var file in ReportFiles)
                Assert.Equal(Normalize(File.ReadAllText(Path.Combine(dir, "out", file))), Normalize(File.ReadAllText(Path.Combine(dirB, file))));
        }
        finally
        {
            DeleteDir(dir);
        }
    }

    /// <summary>Proje modeli öncesi beklenen JSON ile yeni sonuç; tek fark Legacy/Old/Unused.cs'teki CS-AUTH-001'in bir kademe düşmesidir.</summary>
    [Fact]
    public void Golden_ProjectModelChangesExplained()
    {
        var (dir, _) = ScanFixture("golden");
        try
        {
            var baseline = Load(Path.Combine(RepoPaths.Root, "tests", "SecScan.Tests", "Golden", "baseline-before-project-model.json"));
            var current = Load(Path.Combine(dir, "out", "secscan-report.json"));
            var removed = baseline.ToList();
            var added = new List<(string, string, string)>();
            foreach (var c in current)
                if (!removed.Remove(c)) added.Add(c);
            Assert.Equal(new[] { ("CS-AUTH-001", "Legacy/Old/Unused.cs", "High") }, removed);
            Assert.Equal(new[] { ("CS-AUTH-001", "Legacy/Old/Unused.cs", "Medium") }, added);
        }
        finally
        {
            DeleteDir(dir);
        }

        static List<(string, string, string)> Load(string path)
        {
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(path));
            return doc.RootElement.GetProperty("Findings").EnumerateArray()
                .Select(f => (f.GetProperty("RuleId").GetString()!, f.GetProperty("File").GetString() ?? "", f.GetProperty("Severity").GetString()!))
                .OrderBy(t => t.Item1, StringComparer.Ordinal).ThenBy(t => t.Item2, StringComparer.Ordinal).ThenBy(t => t.Item3, StringComparer.Ordinal).ToList();
        }
    }

    /// <summary>Fixture'ı geçici klasöre kopyalar, tarar ve raporları &lt;Dir&gt;/out altına yazar. Dir'i çağıran siler.</summary>
    public static (string Dir, ScanResult Result) ScanFixture(string fixtureName, Action<ScanOptions>? configure = null)
    {
        var dir = Path.Combine(Path.GetTempPath(), "secscan-golden-" + Guid.NewGuid().ToString("N"));
        var src = Path.Combine(dir, "src");
        CopyDir(RepoPaths.Fixture(fixtureName), src);
        var options = new ScanOptions
        {
            SourcePath = src,
            SourceLabel = "golden",
            Sca = false,
            Sast = true,
            Config = true,
            Dast = false,
            IgnoreUserRules = true,
            OutputDir = Path.Combine(dir, "out"),
            Formats = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "html", "md", "json" }
        };
        configure?.Invoke(options);
        var raw = ScanRunner.ScanAsync(options, CancellationToken.None).GetAwaiter().GetResult();
        RawStore.Write(raw, options.OutputDir);
        var model = SecScan.Triage.Triage.Build(raw, new SecScan.Triage.TriageOptions { MinSeverity = options.MinSeverity });
        Reporter.Write(model, options.OutputDir, options.Formats);
        return (dir, model.Result);
    }

    public static string Normalize(string text)
    {
        text = text.Replace("\r\n", "\n");
        text = Regex.Replace(text, @"""StartedAt"":\s*""[^""]*""", "\"StartedAt\": \"<TARİH>\"");
        text = Regex.Replace(text, @"""DurationSeconds"":\s*-?\d+(?:[.,]\d+)?(?:[eE][-+]?\d+)?", "\"DurationSeconds\": 0");
        text = Regex.Replace(text, @"(Kural dosyası:\*\*) \d+", "$1 <N>");
        text = Regex.Replace(text, @"""RuleFiles"":\s*\d+", "\"RuleFiles\": <N>");
        text = Regex.Replace(text, @"\d{4}-\d{2}-\d{2} \d{2}:\d{2}", "<TARİH>");
        text = Regex.Replace(text, @"\d+[.,]\d+ sn", "<SÜRE> sn");
        return text;
    }

    private static void CopyDir(string from, string to)
    {
        Directory.CreateDirectory(to);
        foreach (var d in Directory.EnumerateDirectories(from, "*", SearchOption.AllDirectories))
            Directory.CreateDirectory(Path.Combine(to, Path.GetRelativePath(from, d)));
        foreach (var f in Directory.EnumerateFiles(from, "*", SearchOption.AllDirectories))
            File.Copy(f, Path.Combine(to, Path.GetRelativePath(from, f)));
    }

    private static void DeleteDir(string dir)
    {
        foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
        Directory.Delete(dir, recursive: true);
    }
}
