using SecScan.Analyzers.CSharp;
using SecScan.Core;
using SecScan.Rules;

namespace SecScan.Tests;

public sealed class MethodRuleTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-mr-" + Guid.NewGuid().ToString("N"));

    public MethodRuleTests() => Directory.CreateDirectory(Path.Combine(_dir, "src"));

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private List<Finding> Scan(string rulesYaml, string code)
    {
        var rulesDir = Path.Combine(_dir, "rules");
        Directory.CreateDirectory(rulesDir);
        File.WriteAllText(Path.Combine(rulesDir, "r.yaml"), rulesYaml);
        File.WriteAllText(Path.Combine(_dir, "src", "Code.cs"), code);
        Assert.Null(RuleLoader.Validate(rulesYaml, out _));
        var rules = RuleLoader.Load(new[] { rulesDir });
        var project = CSharpProject.Load(new SourceFiles(Path.Combine(_dir, "src"), Array.Empty<string>()));
        return new MethodRuleAnalyzer(project, rules).Analyze().ToList();
    }

    private static int LineOf(string code, string text) =>
        code.Split('\n').Select((l, i) => (l, i)).First(x => x.l.Contains(text)).i + 1;

    [Fact]
    public void AttributeAndName_MatchAcrossCommentsAndClassLevel_IgnoreCommentedOutAndNonActions()
    {
        const string yaml = """
            method-rules:
              - id: T-ANON-SYNC
                title: anon sync
                has-attribute: [AllowAnonymous]
                name: 'Sync|Clear'
            """;
        const string code = """
            public class PublishController : ControllerBase
            {
                [AllowAnonymous]
                // yorum
                [HttpGet("x")]
                public IActionResult SyncA() => Ok();

                [Microsoft.AspNetCore.Authorization.AllowAnonymousAttribute]
                public IActionResult SyncB() => Ok();

                // [AllowAnonymous]
                public IActionResult SyncC() => Ok();
            }

            [AllowAnonymous]
            public class CacheController : ControllerBase
            {
                public IActionResult ClearAll() => Ok();
                [NonAction] public void ClearHelper() { }
                public static void ClearStatic() { }
            }

            public class Helper { [AllowAnonymous] public void Sync() { } }
            """;
        var lines = Scan(yaml, code).Select(f => f.Line).OrderBy(x => x).ToList();
        Assert.Equal(new[] { LineOf(code, "SyncA"), LineOf(code, "SyncB"), LineOf(code, "ClearAll") }, lines);
    }

    [Fact]
    public void HttpMethods_And_Parameter_Conditions()
    {
        const string yaml = """
            method-rules:
              - id: T-GET-PWD
                title: password via GET
                http-methods: [GET]
                parameter: { name: 'password' }
              - id: T-QUERY-TOKEN
                title: token from query
                parameter: { name: '^token$', type: '^string$', missing-attribute: [FromHeader] }
            """;
        const string code = """
            public class LoginController : Controller
            {
                public IActionResult NoVerb(string user, string password) => Ok();
                [HttpPost] public IActionResult Posted(string password) => Ok();
                [HttpGet] public IActionResult Got(string password) => Ok();
                [AcceptVerbs("POST")] public IActionResult Accept(string password) => Ok();
                public IActionResult Q(string token) => Ok();
                public IActionResult H([FromHeader(Name = "X-Token")] string token) => Ok();
            }
            public class LegacyController : ApiController
            {
                public IHttpActionResult GetUser(string password) => null;
                public IHttpActionResult CheckUser(string password) => null;
            }
            """;
        var f = Scan(yaml, code);
        Assert.Equal(new[] { "NoVerb", "Got", "GetUser" }.Select(n => LineOf(code, n + "(")),
            f.Where(x => x.RuleId == "T-GET-PWD").Select(x => x.Line).OrderBy(x => x));
        Assert.Equal(new[] { LineOf(code, " Q(") }, f.Where(x => x.RuleId == "T-QUERY-TOKEN").Select(x => x.Line));
    }

    [Fact]
    public void BodyContains_IgnoresComments_And_LaterSectionOverridesSameId()
    {
        const string yaml = """
            rules:
              - id: T-WRITE
                title: regex version
                patterns: ['SaveChanges']
            method-rules:
              - id: T-WRITE
                title: roslyn version
                has-attribute: [AllowAnonymous]
                body-contains: ['SaveChanges']
            """;
        const string code = """
            public class NewsController : ControllerBase
            {
                [AllowAnonymous] public IActionResult Vote() { _db.SaveChanges(); return Ok(); }
                [AllowAnonymous] public IActionResult Count() { /* _db.SaveChanges(); */ return Ok(); }
            }
            """;
        var f = Scan(yaml, code);
        Assert.Equal(new[] { LineOf(code, "Vote") }, f.Select(x => x.Line));

        var rules = RuleLoader.Load(new[] { Path.Combine(_dir, "rules") });
        Assert.DoesNotContain(rules.Rules, r => r.Id == "T-WRITE");
        Assert.Single(rules.MethodRules, r => r.Id == "T-WRITE");
    }

    [Fact]
    public async Task RuleTester_ReportsMissesFalsePositivesAndUntestedRules()
    {
        var root = Path.Combine(_dir, "pack");
        Directory.CreateDirectory(Path.Combine(root, "tests"));
        File.WriteAllText(Path.Combine(root, "r.yaml"), """
            rules:
              - id: T-EVAL
                title: eval
                files: ['**/*.js']
                patterns: ['\beval\(']
              - id: T-UNTESTED
                title: untested
                patterns: ['nothing']
            """);
        File.WriteAllText(Path.Combine(root, "tests", "a.js"), """
            // ruleid: T-EVAL
            eval(x);
            // ok: T-EVAL
            evaluate(x);
            // ruleid: T-EVAL
            noop(x);
            eval(y);
            """);
        // tests/ altındaki yaml kural olarak yüklenmemeli
        File.WriteAllText(Path.Combine(root, "tests", "docker-compose.yml"), "rules:\n  - id: T-FROM-TESTS\n    patterns: ['x']\n");

        var report = await RuleTester.RunAsync(RuleTester.FindTestDirs(root), new[] { root });
        Assert.Equal(3, report.Expectations);
        Assert.Contains(report.Failures, f => f.Contains("a.js:6") && f.Contains("kaçırma"));
        Assert.Contains(report.Failures, f => f.Contains("a.js:7") && f.Contains("işaretlenmemiş"));
        Assert.Equal(2, report.Failures.Count);
        Assert.Equal(new[] { "T-UNTESTED" }, report.Untested);
        Assert.DoesNotContain(RuleLoader.Load(new[] { root }).Rules, r => r.Id == "T-FROM-TESTS");
    }

    private RuleSet Load(params string[] packs)
    {
        var dir = Path.Combine(_dir, "packs-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        for (var i = 0; i < packs.Length; i++) File.WriteAllText(Path.Combine(dir, $"{i}.yaml"), packs[i]);
        return RuleLoader.Load(new[] { dir });
    }

    [Fact]
    public void Disabled_AppliesToTheLastDefinitionOnly()
    {
        const string method = "method-rules:\n  - id: T-X\n    title: t\n    name: 'Sync'\n";
        const string offPattern = "rules:\n  - id: T-X\n    title: t\n    disabled: true\n    patterns: ['x']\n";
        // Önce kapatılıp sonra metot kuralı olarak yeniden tanımlanan kimlik kapalı sayılmaz.
        Assert.DoesNotContain("T-X", Load(offPattern, method).DisabledIds);
        Assert.Single(Load(offPattern, method).MethodRules);
        // Kapatma en sonda ise geçerlidir.
        Assert.Contains("T-X", Load(method, offPattern).DisabledIds);
        Assert.Empty(Load(method, offPattern).MethodRules);
        var off = Load(method, method + "    disabled: true\n");
        Assert.Contains("T-X", off.DisabledIds);
        Assert.Empty(off.MethodRules);
    }
}
