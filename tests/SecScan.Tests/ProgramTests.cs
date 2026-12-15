using System.Text.Json.Nodes;
using SecScan.Analyzers;
using SecScan.Core;
using SecScan.Reporting;
using SecScan.Triage;

namespace SecScan.Tests;

public sealed class ProgramTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-prog-" + Guid.NewGuid().ToString("N"));

    public ProgramTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { /* geçici klasör */ }
    }

    private string RawOfFixture()
    {
        var (dir, _) = GoldenTests.ScanFixture("golden");
        var raw = Path.Combine(_dir, RawStore.FileName);
        File.Copy(Path.Combine(dir, "out", RawStore.FileName), raw);
        Directory.Delete(dir, recursive: true);
        return raw;
    }

    [Fact]
    public async Task ReportFromRaw_SchemaMismatch_ExitCode2()
    {
        var path = Path.Combine(_dir, RawStore.FileName);
        File.WriteAllText(path, "{ \"SchemaVersion\": 99 }");
        Assert.Equal(2, await Program.ReportAsync(new[] { "report", "--raw", path, "--out", Path.Combine(_dir, "o") }));
    }

    [Fact]
    public async Task ReportFromRaw_CorruptOrMissingFile_ExitCode2()
    {
        var path = Path.Combine(_dir, RawStore.FileName);
        File.WriteAllText(path, "{ \"SchemaVersion\": 2, \"Findings\": [ {");
        var ex = Assert.Throws<RawSchemaException>(() => RawStore.Read(path));
        Assert.Contains("okunamadı", ex.Message);
        Assert.Equal(2, await Program.ReportAsync(new[] { "report", "--raw", path, "--out", Path.Combine(_dir, "o") }));

        File.WriteAllText(path, "{ \"SchemaVersion\": 2, \"Findings\": [ { \"RuleId\": \"X\" } ] }");
        Assert.Throws<RawSchemaException>(() => RawStore.Read(path));
        File.WriteAllText(path, "{ \"SchemaVersion\": 2, \"Findings\": [ { \"RuleId\": \"X\", \"Title\": \"t\", \"Severity\": \"Bogus\", \"Category\": \"SAST\", \"Message\": \"m\" } ] }");
        Assert.Throws<RawSchemaException>(() => RawStore.Read(path));

        Assert.Equal(2, await Program.ReportAsync(new[] { "report", "--raw", Path.Combine(_dir, "yok.json") }));
    }

    [Fact]
    public async Task ReportFromRaw_RulesChanged_Warns()
    {
        var raw = RawOfFixture();
        var rules = Path.Combine(_dir, "extra");
        Directory.CreateDirectory(rules);
        File.WriteAllText(Path.Combine(rules, "team.yaml"),
            "rules:\n  - id: TEAM-X-001\n    title: Takım kuralı\n    severity: low\n    patterns:\n      - 'zzz-nothing'\n    message: m\n");
        var o1 = Path.Combine(_dir, "o1");
        Assert.Equal(0, await Program.ReportAsync(new[] { "report", "--raw", raw, "--out", o1, "--format", "md,html", "--rules", rules }));
        const string warning = "Kurallar taramadan sonra değişti; bazı değişiklikler için yeniden tarayın.";
        Assert.Contains(warning, File.ReadAllText(Path.Combine(o1, "secscan-report.md")));
        Assert.Contains(warning, File.ReadAllText(Path.Combine(o1, "secscan-report.html"))); // HTML kaçışı Türkçe harflere dokunmaz

        var o2 = Path.Combine(_dir, "o2");
        Assert.Equal(0, await Program.ReportAsync(new[] { "report", "--raw", raw, "--out", o2, "--format", "md" }));
        Assert.DoesNotContain(warning, File.ReadAllText(Path.Combine(o2, "secscan-report.md")));
    }

    [Fact]
    public async Task ReportFromRaw_FailOn_ExitCode1()
    {
        var raw = RawOfFixture();
        var o = Path.Combine(_dir, "o");
        Assert.Equal(1, await Program.ReportAsync(new[] { "report", "--raw", raw, "--out", o, "--fail-on", "critical" }));
        Assert.Equal(0, await Program.ReportAsync(new[] { "report", "--raw", raw, "--out", o }));

        // Yalnız en düşük önemdeki bulgular kalsın; --min-severity hepsini gizlese de --fail-on onları sayar.
        var data = RawStore.Read(raw);
        var lowest = data.Findings.Min(f => f.Severity);
        Assert.True(lowest < Severity.Critical);
        data.Findings.RemoveAll(f => f.Severity != lowest);
        var only = RawStore.Write(data, Path.Combine(_dir, "low"));
        Assert.Equal(1, await Program.ReportAsync(new[] { "report", "--raw", only, "--out", o, "--min-severity", "critical", "--fail-on", lowest.ToString() }));
        Assert.Equal(0, await Program.ReportAsync(new[] { "report", "--raw", only, "--out", o, "--min-severity", "critical" }));
    }

    [Fact]
    public void ReportOptionsFor_CarriesRuleChoiceFromRaw()
    {
        var extra = Path.Combine(_dir, "extra");
        var cli = Path.Combine(_dir, "cli");
        Directory.CreateDirectory(extra);
        var raw = new RawResult { IgnoreUserRules = true, ExtraRuleDirs = { extra, Path.Combine(_dir, "silinmis") }, SourcePath = Path.Combine(_dir, "yok-kaynak") };
        var o = Program.ReportOptionsFor(raw, new[] { cli }, ignoreUserRules: false);
        Assert.True(o.IgnoreUserRules);
        Assert.Equal(new[] { extra, cli }, o.ExtraRuleDirs);
        Assert.Null(o.SourcePath);

        Assert.False(Program.ReportOptionsFor(new RawResult(), Array.Empty<string>(), false).IgnoreUserRules);
        Assert.True(Program.ReportOptionsFor(new RawResult(), Array.Empty<string>(), true).IgnoreUserRules);
    }

    [Fact]
    public async Task ReportFromRaw_IgnoreUserRulesScan_NoDigestWarning()
    {
        var raw = RawOfFixture();
        var data = RawStore.Read(raw);
        Assert.True(data.IgnoreUserRules);
        var o = Path.Combine(_dir, "o");
        Assert.Equal(0, await Program.ReportAsync(new[] { "report", "--raw", raw, "--out", o, "--format", "md" }));
        Assert.DoesNotContain("Kurallar taramadan sonra", File.ReadAllText(Path.Combine(o, "secscan-report.md")));
    }

    [Fact]
    public void ReportFiles_ServedExcludesRaw()
    {
        Assert.Equal(new[] { "secscan-report.html", "secscan-report.json", "secscan-report.md" }, ReportFiles.Served.OrderBy(x => x, StringComparer.Ordinal));
        Assert.DoesNotContain(RawStore.FileName, ReportFiles.Served);
    }
    [Fact]
    public async Task ReportFromRaw_ProjectRulesGone_KeepsTeamTextAndFamily()
    {
        var (dir, _) = GoldenTests.ScanFixture("golden", o =>
        {
            var rules = Path.Combine(o.SourcePath!, ".secscan", "rules");
            Directory.CreateDirectory(rules);
            File.WriteAllText(Path.Combine(rules, "team.yaml"),
                "builtin:\n  - id: CS-AUTH-001\n    title: \"Takim yetki basligi\"\naliases:\n  TAKIM-AILE: [CS-AUTH-001]\n");
        });
        try
        {
            var outA = Path.Combine(dir, "out");
            var outB = Path.Combine(dir, "out2");
            Directory.Delete(Path.Combine(dir, "src"), recursive: true);
            Assert.Equal(0, await Program.ReportAsync(new[] { "report", "--raw", Path.Combine(outA, RawStore.FileName), "--out", outB, "--format", "html,md,json" }));
            foreach (var file in new[] { "secscan-report.html", "secscan-report.md", "secscan-report.json" })
                Assert.Equal(GoldenTests.Normalize(File.ReadAllText(Path.Combine(outA, file))), GoldenTests.Normalize(File.ReadAllText(Path.Combine(outB, file))));

            var json = File.ReadAllText(Path.Combine(outB, "secscan-report.json"));
            Assert.Contains("Takim yetki basligi", json);
            Assert.Contains("\"RuleFamily\": \"TAKIM-AILE\"", json);
            Assert.DoesNotContain("Kurallar taramadan sonra", File.ReadAllText(Path.Combine(outB, "secscan-report.md")));
            Assert.True(RawStore.Read(Path.Combine(outA, RawStore.FileName)).ProjectRulesLoaded);
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public async Task ReportFromRaw_NullExtraRuleDirs_NoCrash()
    {
        var raw = RawOfFixture();
        var node = JsonNode.Parse(File.ReadAllText(raw))!;
        node["ExtraRuleDirs"] = null;
        File.WriteAllText(raw, node.ToJsonString());
        Assert.Equal(0, await Program.ReportAsync(new[] { "report", "--raw", raw, "--out", Path.Combine(_dir, "o"), "--format", "md" }));

        var o = Program.ReportOptionsFor(new RawResult { ExtraRuleDirs = null! }, new[] { "cli" }, false);
        Assert.Equal(new[] { "cli" }, o.ExtraRuleDirs);
    }

    private const string FakeSecret = "Ornek9Deger77";

    [Fact]
    public async Task Scan_SecretInAnalyzerSnippet_MaskedInRawAndReports()
    {
        var src = Path.Combine(_dir, "src");
        Directory.CreateDirectory(Path.Combine(src, "Api", "Controllers"));
        File.WriteAllText(Path.Combine(src, "Api", "Api.csproj"),
            "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>");
        File.WriteAllText(Path.Combine(src, "Api", "Controllers", "UController.cs"), $$"""
using Microsoft.AspNetCore.Mvc;
using System.Data.SqlClient;
[ApiController][Route("u")]
public class UController : ControllerBase {
  [HttpGet] public IActionResult Get(string n) {
    var cmd = new SqlCommand("SELECT * FROM U WHERE n='" + n + "'", new SqlConnection("Server=s;User Id=u;Password={{FakeSecret}};"));
    return Ok();
  }
}
""");
        var outDir = Path.Combine(_dir, "out");
        var formats = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "html", "md", "json" };
        var raw = await ScanRunner.ScanAsync(new ScanOptions { SourcePath = src, Sca = false, IgnoreUserRules = true });
        RawStore.Write(raw, outDir);
        var model = Triage.Triage.Build(raw, new TriageOptions());
        Reporter.Write(model, outDir, formats);

        foreach (var file in Directory.GetFiles(outDir))
            Assert.DoesNotContain(FakeSecret, File.ReadAllText(file));

        // Maskeleme tekrar uygulandığında değişmez (desen kuralları parçayı zaten maskeler).
        foreach (var (line, path) in new[] { ($"new SqlConnection(\"Password={FakeSecret};\")", "a/X.cs"), ($"Password={FakeSecret}", "a/appsettings.json") })
        {
            var once = SecretMasker.Mask(line, path);
            Assert.DoesNotContain(FakeSecret, once);
            Assert.Equal(once, SecretMasker.Mask(once, path));
            Assert.Equal(once, SecretMasker.Mask(once));
        }

        var onLine = model.Result.Findings.Where(f => f.File == "Api/Controllers/UController.cs" && f.Line == 6).ToList();
        Assert.Contains(onLine, f => f.Category == "SAST" && f.RuleId.StartsWith("CS-SQLI", StringComparison.Ordinal));
        foreach (var f in onLine)
        {
            Assert.Contains("****", f.Snippet);
            Assert.DoesNotContain(FakeSecret, f.Message);
            // Kalem kimliği maskeli parçadan hesaplanır.
            var masked = f.Copy();
            StableIds.Assign(new[] { masked }, _ => f.RuleFamily!);
            Assert.Equal(f.ItemId, masked.ItemId);
            var plain = f.Copy();
            plain.Snippet = f.Snippet!.Replace("****", FakeSecret);
            StableIds.Assign(new[] { plain }, _ => f.RuleFamily!);
            Assert.NotEqual(f.ItemId, plain.ItemId);
        }
    }
}
