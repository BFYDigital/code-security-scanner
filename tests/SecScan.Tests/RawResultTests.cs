using System.Security.Cryptography;
using System.Text;
using SecScan.Core;
using SecScan.Reporting;
using SecScan.Rules;
using SecScan.Triage;

namespace SecScan.Tests;

public sealed class RawResultTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-raw-" + Guid.NewGuid().ToString("N"));

    public RawResultTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        try { Directory.Delete(_dir, true); } catch { /* geçici klasör */ }
    }

    private string Source(params (string Path, string Content)[] files)
    {
        var src = Path.Combine(_dir, "src-" + Guid.NewGuid().ToString("N"));
        foreach (var (p, c) in files)
        {
            var full = Path.Combine(src, p);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, c);
        }
        return src;
    }

    private static ScanOptions Options(string src, Severity min = Severity.Info) => new()
    {
        SourcePath = src, SourceLabel = "t", Sca = false, Sast = true, Config = true, Dast = false,
        IgnoreUserRules = true, MinSeverity = min
    };

    private static Task<RawResult> Scan(ScanOptions o) => ScanRunner.ScanAsync(o, CancellationToken.None);

    private const string WebConfig = "<configuration><system.web><customErrors mode=\"Off\"/></system.web></configuration>";

    [Fact]
    public async Task Raw_RoundTrip_PreservesFindingsEndpointsAndRules()
    {
        var o = Options(RepoPaths.Fixture("golden"));
        var raw = await Scan(o);
        Assert.NotEmpty(raw.Findings);
        Assert.NotEmpty(raw.Endpoints);
        Assert.NotEmpty(raw.Rules);
        raw.Findings[0].Package = new PackageInfo("nuget", "X", "1.0", true, "GHSA-1");
        raw.Findings[0].HttpMethod = "GET";
        raw.Findings[0].Tags.Add("KEV");

        var path = RawStore.Write(raw, _dir);
        Assert.Equal(RawStore.FileName, Path.GetFileName(path));
        var back = RawStore.Read(path);

        Assert.Equal(raw.ToolVersion, back.ToolVersion);
        Assert.Equal(raw.RulesDigest, back.RulesDigest);
        Assert.Equal(raw.Modules, back.Modules);
        Assert.Equal(raw.StartedAt, back.StartedAt);
        Assert.Equal(raw.Findings.Count, back.Findings.Count);
        for (var i = 0; i < raw.Findings.Count; i++)
        {
            var a = raw.Findings[i]; var b = back.Findings[i];
            Assert.Equal(a.RuleId, b.RuleId); Assert.Equal(a.Title, b.Title); Assert.Equal(a.Severity, b.Severity);
            Assert.Equal(a.Confidence, b.Confidence); Assert.Equal(a.Category, b.Category); Assert.Equal(a.File, b.File);
            Assert.Equal(a.Line, b.Line); Assert.Equal(a.Snippet, b.Snippet); Assert.Equal(a.Message, b.Message);
            Assert.Equal(a.Detail, b.Detail); Assert.Equal(a.Member, b.Member); Assert.Equal(a.HttpMethod, b.HttpMethod);
            Assert.Equal(a.Project, b.Project); Assert.Equal(a.Package, b.Package); Assert.Equal(a.Remediation, b.Remediation);
            Assert.Equal(a.Cwe, b.Cwe); Assert.Equal(a.Owasp, b.Owasp); Assert.Equal(a.References, b.References);
            Assert.Equal(a.Tags, b.Tags);
        }
        Assert.Equal(raw.Endpoints.Count, back.Endpoints.Count);
        Assert.Equal(raw.Endpoints[0].Route, back.Endpoints[0].Route);
        Assert.Equal(raw.Endpoints[0].Parameters, back.Endpoints[0].Parameters);
        Assert.Equal(raw.Rules.Keys.OrderBy(k => k), back.Rules.Keys.OrderBy(k => k));
        var rid = raw.Rules.Keys.First();
        Assert.Equal(raw.Rules[rid].Title, back.Rules[rid].Title);
        Assert.Equal(raw.Rules[rid].Family, back.Rules[rid].Family);
        Assert.Equal(raw.Rules[rid].References, back.Rules[rid].References);
        Assert.Equal(RawResult.CurrentSchema, back.SchemaVersion);
    }

    [Fact]
    public async Task Raw_IsUnfiltered()
    {
        var src = Source(("Legacy/Web.config", WebConfig));
        var raw = await Scan(Options(src, Severity.High));
        var low = raw.Findings.Where(f => f.Severity < Severity.High).ToList();
        Assert.Single(low);

        var shown = Triage.Triage.Run(raw, new TriageOptions { MinSeverity = Severity.High });
        Assert.DoesNotContain(shown.Findings, f => f.Severity < Severity.High);
        Assert.Single(shown.HiddenByMinSeverity);
    }

    [Fact]
    public async Task Raw_ContainsNoSecret()
    {
        const string secret = "Zq7-fake-NotARealSecret-91XyW";
        var src = Source(("appsettings.json",
            "{\n  \"ConnectionStrings\": { \"Default\": \"Server=db;Database=app;User Id=sa;Password=" + secret + ";\" }\n}\n"));
        var raw = await Scan(Options(src));
        Assert.Contains(raw.Findings, f => f.RuleId == "CFG-SECRET-001");

        var json = File.ReadAllText(RawStore.Write(raw, _dir));
        var digest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(secret)));
        Assert.DoesNotContain(secret, json);
        Assert.DoesNotContain(digest, json, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Raw_SchemaMismatch_Throws()
    {
        var raw = await Scan(Options(Source(("Legacy/Web.config", WebConfig))));
        raw.SchemaVersion = 999;
        var path = RawStore.Write(raw, _dir);
        var ex = Assert.Throws<RawSchemaException>(() => RawStore.Read(path));
        Assert.Equal($"Ham sonuç dosyası bu sürümle uyumsuz (şema 999, beklenen {RawResult.CurrentSchema}); yeniden tarama gerekli.", ex.Message);
    }

    [Fact]
    public async Task Triage_AssignsIds_Deterministic()
    {
        var o = Options(RepoPaths.Fixture("golden"));
        var a = Triage.Triage.Run(await Scan(o), new TriageOptions());
        var b = Triage.Triage.Run(await Scan(o), new TriageOptions());
        Assert.NotEmpty(a.Findings);
        Assert.All(a.Findings, f => { Assert.StartsWith("I-", f.ItemId); Assert.StartsWith("G-", f.GroupId); });
        Assert.Equal(a.Findings.Select(f => f.ItemId).OrderBy(x => x), b.Findings.Select(f => f.ItemId).OrderBy(x => x));
        Assert.Equal(a.Findings.Select(f => f.GroupId).Distinct().OrderBy(x => x), b.Findings.Select(f => f.GroupId).Distinct().OrderBy(x => x));
    }

    [Fact]
    public async Task FailsOn_CountsFindingsHiddenByMinSeverity()
    {
        var raw = await Scan(Options(Source(("Legacy/Web.config", WebConfig))));
        Assert.Contains(raw.Findings, f => f.Severity == Severity.Medium);
        var r = Triage.Triage.Run(raw, new TriageOptions { MinSeverity = Severity.High });
        Assert.DoesNotContain(r.Findings, f => f.Severity == Severity.Medium);
        Assert.True(Triage.Triage.FailsOn(r, Severity.Medium));
        Assert.False(Triage.Triage.FailsOn(r, Severity.Critical));
    }

    [Fact]
    public async Task Triage_MinSeverityAndWarnings_AppearInReport()
    {
        var raw = await Scan(Options(Source(("Legacy/Web.config", WebConfig))));
        var r = Triage.Triage.Build(raw, new TriageOptions { MinSeverity = Severity.High });
        Assert.Contains("--min-severity high nedeniyle 1 bulgu gösterilmedi.", Reporter.Markdown(r));
        var plain = Triage.Triage.Build(raw, new TriageOptions());
        Assert.DoesNotContain("--min-severity", Reporter.Markdown(plain));
    }

    [Fact]
    public async Task Triage_UsesOverrideRuleTexts_AndDoesNotMutateRaw()
    {
        var raw = await Scan(Options(Source(("Legacy/Web.config", WebConfig))));
        var rawTitles = raw.Findings.Select(f => f.Title).ToList();
        var id = raw.Findings[0].RuleId;
        raw.Findings[0].Remediation = null;
        var texts = new Dictionary<string, RuleText>(raw.Rules, StringComparer.OrdinalIgnoreCase)
        {
            [id] = raw.Rules[id] with { Remediation = "YENI-COZUM" }
        };
        var r = Triage.Triage.Run(raw, new TriageOptions { RuleTexts = texts });
        Assert.Contains(r.Findings, f => f.RuleId == id && f.Remediation == "YENI-COZUM");
        Assert.Equal(rawTitles, raw.Findings.Select(f => f.Title).ToList());
        Assert.DoesNotContain(raw.Findings, f => f.RuleId == id && f.Remediation == "YENI-COZUM");
    }

    [Fact]
    public async Task Raw_ContainsProjectsWithRolesAndUsingApplications()
    {
        var src = Source(
            ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><ItemGroup><ProjectReference Include=\"..\\Lib\\Lib.csproj\" /></ItemGroup></Project>"),
            ("App/Program.cs", "class Program{ static void Main(){} }"),
            ("App/HomeController.cs", "using Microsoft.AspNetCore.Mvc; public class HomeController : Controller { public IActionResult Index() => View(); }"),
            ("Lib/Lib.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>"),
            ("Lib/L.cs", "public class L {}"));
        var raw = await Scan(Options(src));
        Assert.Equal(2, RawResult.CurrentSchema);
        var path = RawStore.Write(raw, _dir);
        var back = RawStore.Read(path);
        var app = back.Projects.Single(p => p.Id == "App/App.csproj");
        var lib = back.Projects.Single(p => p.Id == "Lib/Lib.csproj");
        Assert.Equal(ProjectRole.Application, app.Role);
        Assert.Equal(ProjectRole.Library, lib.Role);
        Assert.Equal(new[] { "Lib/Lib.csproj" }, app.References);
        Assert.Equal(new[] { "App/App.csproj" }, lib.UsingApplications);
        Assert.Contains("\"Role\": \"Application\"", File.ReadAllText(path));
        Assert.True(back.GlobalAuth.ContainsKey("App/App.csproj"));
        Assert.False(back.GlobalAuth["App/App.csproj"].Protected);
    }

    [Fact]
    public async Task Raw_ConfigOnlyScan_StillClassifiesRoles()
    {
        var src = Source(
            ("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><ItemGroup><ProjectReference Include=\"..\\Lib\\Lib.csproj\" /></ItemGroup></Project>"),
            ("App/Program.cs", "class Program{ static void Main(){} }"),
            ("App/HomeController.cs", "using Microsoft.AspNetCore.Mvc; public class HomeController : Controller { public IActionResult Index() => View(); }"),
            ("Lib/Lib.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>"),
            ("Lib/L.cs", "public class L {}"));
        var o = Options(src);
        o.Sast = false;
        var raw = await Scan(o);
        Assert.Equal(ProjectRole.Application, raw.Projects.Single(p => p.Id == "App/App.csproj").Role);
        Assert.Equal(new[] { "App/App.csproj" }, raw.Projects.Single(p => p.Id == "Lib/Lib.csproj").UsingApplications);
        Assert.Empty(raw.GlobalAuth);
    }

    [Fact]
    public void Annotate_ScaAndFileLessFindings_NotFlagged()
    {
        var src = Source(("A/A.csproj", "<Project ToolsVersion=\"15.0\"></Project>"), ("A/X.cs", "class X{}"));
        var files = new SourceFiles(src, Array.Empty<string>());
        Finding F(string cat, string? file) => new() { RuleId = "R", Title = "t", Severity = Severity.High, Category = cat, Message = "m" + cat, File = file };
        var list = new List<Finding> { F("SCA", "A/A.csproj,B/B.csproj"), F("DAST", null) };
        ScanRunner.Annotate(list, files, null, ProjectIndex.Build(files));
        Assert.All(list, f => Assert.False(f.NotInProject));
    }

    private const string MethodRulePack = """
        method-rules:
          - id: T-MR-1
            title: Anonim eşitleme ucu
            severity: high
            has-attribute: [AllowAnonymous]
            name: 'Sync'
            message: Eşitleme ucu anonim.
            impact: Herkes eşitleme başlatabilir.
            remediation: Yetki ekleyin.
            caution: Zamanlanmış işleri kontrol edin.
        """;

    [Fact]
    public async Task MethodRule_TextReachesRawAndCard()
    {
        var raw = await Scan(Options(Source((".secscan/rules/r.yaml", MethodRulePack),
            ("Code.cs", "public class ItemController : ControllerBase { [AllowAnonymous] public IActionResult SyncAll() => Ok(); }"))));
        Assert.Contains(raw.Findings, f => f.RuleId == "T-MR-1");
        Assert.Equal("Zamanlanmış işleri kontrol edin.", raw.Rules["T-MR-1"].Caution);
        var g = Triage.Triage.Build(raw, new TriageOptions()).Groups.Single(x => x.RuleId == "T-MR-1");
        Assert.Equal("Anonim eşitleme ucu", g.Text.Title);
        Assert.Equal("Herkes eşitleme başlatabilir.", g.Text.Impact);
    }

    [Fact]
    public async Task UnusedMark_SurvivesRawFileAndTriage()
    {
        var raw = await Scan(Options(Source(("Code.cs", """
            public static class Hasher
            {
                public static string OldHash(string s) { using var m = System.Security.Cryptography.MD5.Create(); return s; }
                public static string NewHash(string s) { using var m = System.Security.Cryptography.MD5.Create(); return s; }
            }
            public class ItemController : Controller { [Authorize] public IActionResult Index(string s) { Hasher.NewHash(s); return View(); } }
            """))));
        var back = RawStore.Read(RawStore.Write(raw, _dir));
        var r = Triage.Triage.Run(back, new TriageOptions());
        var dead = r.Findings.Where(f => f.Unused).ToList();
        Assert.NotEmpty(dead);
        Assert.All(dead, f => Assert.Equal("Hasher.OldHash", f.UnusedMember));
        Assert.Contains(r.Findings, f => !f.Unused && f.RuleId == dead[0].RuleId);
    }
}
