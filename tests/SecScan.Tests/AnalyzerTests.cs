using SecScan.Analyzers;
using SecScan.Analyzers.CSharp;
using SecScan.Core;
using SecScan.Rules;
using SecScan.Sca;

namespace SecScan.Tests;

public sealed class AnalyzerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-tests-" + Guid.NewGuid().ToString("N"));

    public AnalyzerTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static string RulesDir()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d is not null && !File.Exists(Path.Combine(d.FullName, "SecScan.slnx"))) d = d.Parent;
        return Path.Combine(d!.FullName, "rules");
    }

    private List<Finding> Scan(string code)
    {
        File.WriteAllText(Path.Combine(_dir, "Code.cs"), code);
        var files = new SourceFiles(_dir, Array.Empty<string>());
        var rules = RuleLoader.Load(new[] { RulesDir() });
        var project = CSharpProject.Load(files);
        var ep = new EndpointAnalyzer(project);
        ep.Run();
        var taint = new TaintEngine(project, rules);
        taint.Run();
        return ep.Findings
            .Concat(new SqlBuildAnalyzer(project, taint, rules).Analyze())
            .Concat(new SinkAnalyzer(project, taint, rules).Analyze())
            .Concat(new UploadAnalyzer(project, rules).Analyze())
            .ToList();
    }

    private const string Header = """
        using Microsoft.AspNetCore.Mvc;
        using Microsoft.AspNetCore.Authorization;
        public class Model { public int id { get; set; } public string name { get; set; } public string link { get; set; } }
        """;

    [Fact]
    public void QuotedValueFromActionInSql_IsCritical_EscapedOrNumericIsNot()
    {
        var findings = Scan(Header + """
            [Authorize("Permissions:1")]
            public class SyncController : ControllerBase
            {
                [HttpPost("bad")]
                public void Bad(Model m) { var sql = $"INSERT INTO [T] ([Id],[Name]) VALUES ({m.id}, N'{m.name}');"; }

                [HttpPost("concat")]
                public void Concat(Model m) { var sql = "UPDATE [T] SET [Name] = " + ("N'" + m.name + "'") + " WHERE Id = 1"; }

                [HttpPost("good")]
                public void Good(Model m) { var sql = $"INSERT INTO [T] ([Id],[Name]) VALUES ({m.id}, {SqlValue(m.name)});"; }

                private static string SqlValue(string s) => s == null ? "NULL" : "N'" + s.Replace("'", "''") + "'";
            }
            """);

        var sqli = findings.Where(f => f.RuleId == "CS-SQLI-001").ToList();
        Assert.Equal(2, sqli.Count);
        Assert.All(sqli, f => Assert.Equal(Severity.Critical, f.Severity));
        Assert.DoesNotContain(sqli, f => f.Snippet!.Contains("SqlValue(m.name)"));
    }

    [Fact]
    public void CommentedOutAuthorize_IsCritical_AndBareAuthorizeAmongPolicies_IsFlagged()
    {
        var findings = Scan(Header + """
            [Route("[controller]/")]
            //[Authorize]
            public class PageComponentController : ControllerBase
            {
                [HttpPost("add")]
                public void Add(Model m) { }
            }

            [Route("[controller]/")]
            public class PublishController : ControllerBase
            {
                [Authorize("Permissions:550")]
                [HttpPost("publish")]
                public void Publish(Model m) { }

                [Authorize]
                [HttpPost("syncfile")]
                public void SyncFile(Model m) { }

                [AllowAnonymous]
                [HttpGet("ping")]
                public string Ping() => "ok";
            }
            """);

        var critical = Assert.Single(findings, f => f.RuleId == "CS-AUTH-001");
        Assert.Equal(Severity.Critical, critical.Severity);
        Assert.Contains("PageComponent/add", critical.Message);
        Assert.Contains(findings, f => f.RuleId == "CS-AUTH-002" && f.Message.Contains("syncfile"));
        Assert.DoesNotContain(findings, f => f.Message.Contains("ping"));
    }

    [Fact]
    public void TaintFlowsThroughHelperIntoFileAndHttpSinks_UnlessSanitizedOrFixedHost()
    {
        var findings = Scan(Header + """
            using System.IO;
            using System.Net.Http;
            [Authorize]
            public class FileController : ControllerBase
            {
                [HttpPost("save")]
                public void Save(Model m) { Helper.Write(m.link); Helper.WriteSafe(m.link); Helper.Fetch(m.link); Helper.FetchFixed(m.link); }
            }
            public static class Helper
            {
                public static void Write(string name) { var p = Path.Combine("C:/uploads", name); File.WriteAllText(p, "x"); }
                public static void WriteSafe(string name) { var p = Path.Combine("C:/uploads", Path.GetFileName(name)); File.WriteAllText(p, "x"); }
                public static void Fetch(string url) { var client = new HttpClient(); client.GetAsync(url); }
                public static void FetchFixed(string q) { var client = new HttpClient(); var u = $"https://api.example.com/search?q={q}"; client.GetAsync(u); }
            }
            """);

        var path = Assert.Single(findings, f => f.RuleId == "CS-PATH-001");
        Assert.Contains("FileController.Save", path.Message);
        var ssrf = Assert.Single(findings, f => f.RuleId == "CS-SSRF-001");
        Assert.Contains("GetAsync(url)", ssrf.Snippet);
    }

    [Fact]
    public void SameNamedMethodsAreResolvedByReceiverName()
    {
        var findings = Scan(Header + """
            using System.IO;
            [Authorize]
            public class FileController : ControllerBase
            {
                private readonly FileManager _fileManager = new();
                [HttpPost("upload")]
                public void Upload(Model m) => _fileManager.UploadFile(1, m, "x");
            }
            public class FileManager { public void UploadFile(int user, Model vm, string req) { } }
            public class FileService { public void UploadFile(object file, string uploadPath, string name) => Directory.CreateDirectory(uploadPath); }
            """);

        Assert.DoesNotContain(findings, f => f.RuleId == "CS-PATH-001");
    }

    [Fact]
    public void SqlEscapedThroughHelperIsCleanAtRawSqlSink_ButRawValueIsNot()
    {
        var findings = Scan(Header + """
            using Microsoft.EntityFrameworkCore;
            [Authorize]
            public class SyncController : ControllerBase
            {
                private readonly Repo _repo = new();
                [HttpPost("safe")]
                public void Safe(Model m) { var script = Builder.Insert(m); _repo.Run(script); }
                [HttpPost("unsafe")]
                public void Unsafe(Model m) { var script = "DELETE FROM T WHERE Name = N'" + m.name + "'"; _repo.Run(script); }
            }
            public static class Builder
            {
                public static string Insert(Model m) => $"INSERT INTO T (Id, Name) VALUES ({m.id}, {SqlLiteral.NVarChar(m.name)})";
            }
            public static class SqlLiteral { public static string NVarChar(string v) => "N'" + v.Replace("'", "''") + "'"; }
            public class Repo { public DbContext context; public void Run(string script) => context.Database.ExecuteSqlRaw(script); }
            """);

        var sink = Assert.Single(findings, f => f.RuleId == "CS-SQLI-002");
        Assert.Contains("SyncController.Unsafe", sink.Message);
    }

    [Fact]
    public void UploadWithoutExtensionCheck_IsHigh()
    {
        var findings = Scan(Header + """
            using Microsoft.AspNetCore.Http;
            using System.IO;
            public static class Up
            {
                public static async void Save(IFormFile file, string dir)
                {
                    using var fs = new FileStream(Path.Combine(dir, System.Guid.NewGuid().ToString()), FileMode.Create);
                    await file.CopyToAsync(fs);
                }
            }
            """);

        Assert.Equal(Severity.High, Assert.Single(findings, f => f.RuleId == "CS-UPLOAD-001").Severity);
    }

    [Fact]
    public void BuiltInRuleFiles_AllParseAndCompile()
    {
        var rules = RuleLoader.Load(new[] { RulesDir() });
        var expected = Directory.GetFiles(RulesDir(), "*.yaml", SearchOption.AllDirectories).Length;
        Assert.Equal(expected, rules.LoadedFiles.Count);
        Assert.All(rules.Rules.SelectMany(r => r.Patterns.Concat(r.NotPatterns)),
            p => _ = new System.Text.RegularExpressions.Regex(p));
    }

    [Theory]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5)]
    [InlineData("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N", 6.4)]
    public void CvssBaseScore_MatchesSpecification(string vector, double expected) =>
        Assert.Equal(expected, Cvss.BaseScoreV3(vector));

    [Theory]
    [InlineData("1.16.0", "1.17.0", -1)]
    [InlineData("13.0.1", "13.0.1", 0)]
    [InlineData("2.0.0-beta1", "2.0.0", -1)]
    [InlineData("10.0.0", "9.9.9", 1)]
    public void VersionComparer_OrdersSemver(string a, string b, int sign) =>
        Assert.Equal(sign, Math.Sign(VersionComparer.Compare(a, b)));
}
