using SecScan.Analyzers;
using SecScan.Analyzers.CSharp;
using SecScan.Core;
using SecScan.Rules;
using System.Text.RegularExpressions;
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
        var findings = ep.Findings
            .Concat(new SqlBuildAnalyzer(project, taint, rules).Analyze())
            .Concat(new SinkAnalyzer(project, taint, rules).Analyze())
            .ToList();
        return findings
            .Concat(new RawSqlAnalyzer(project).Analyze(findings))
            .Concat(new UploadAnalyzer(project, rules).Analyze())
            .Concat(new StartupAnalyzer(project).Analyze())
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
            public class CatalogItemController : ControllerBase
            {
                [HttpPost("add")]
                public void Add(Model m) { }
            }

            [Route("[controller]/")]
            public class OrderController : ControllerBase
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
        Assert.Contains("CatalogItem/add", critical.Message);
        Assert.Contains(findings, f => f.RuleId == "CS-AUTH-002" && f.Message.Contains("syncfile"));
        Assert.DoesNotContain(findings, f => f.Message.Contains("ping"));
    }

    private const string WebApiFilters = """
        using System.Net;
        using System.Net.Http;
        using System.Web.Http;
        using System.Web.Http.Controllers;
        using System.Web.Http.Filters;
        public class Auth : ActionFilterAttribute
        {
            public override void OnActionExecuting(HttpActionContext c)
            {
                if (!Check(c.Request)) c.Response = new HttpResponseMessage(HttpStatusCode.Unauthorized);
            }
            private bool Check(HttpRequestMessage r) => false;
        }
        public class BasicAuthenticationFilter : AuthorizationFilterAttribute
        {
            public override void OnAuthorization(HttpActionContext c) { if (!OnAuthorizeUser()) Challenge(c); }
            protected virtual bool OnAuthorizeUser() => false;
            void Challenge(HttpActionContext c) { }
        }
        public class BasicAuth : BasicAuthenticationFilter { protected override bool OnAuthorizeUser() => true; }
        public class LogAttribute : ActionFilterAttribute
        {
            public override void OnActionExecuting(HttpActionContext c) { System.Console.WriteLine(c.Request.RequestUri); }
        }
        """;

    [Fact]
    public void ProjectDefinedAuthFilters_AreRecognized_ButNonRejectingFiltersAreNot()
    {
        var findings = Scan(WebApiFilters + """
            [RoutePrefix("api/component")]
            [Auth]
            public class ComponentController : ApiController
            {
                [HttpPost] public void Add(Model m) { }
            }
            public class UserController : ApiController
            {
                [HttpPost] [Auth] public void Edit(Model m) { }
                [HttpPost] [BasicAuth] public void Sync(Model m) { }
                [HttpPost] [AllowAnonymous] public void Login(Model m) { }
                [HttpPost] [Log] public void Logged(Model m) { }
            }
            [Log]
            //[Auth]
            public class FileController : ApiController
            {
                [HttpPost] public void Upload(Model m) { }
            }
            """);

        var auth = findings.Where(f => f.RuleId == "CS-AUTH-001").ToList();
        Assert.Equal(2, auth.Count);
        Assert.Contains(auth, f => f.Snippet!.StartsWith("Logged(") && f.Severity == Severity.High);
        Assert.Contains(auth, f => f.Snippet!.StartsWith("Upload(") && f.Severity == Severity.Critical);
    }

    [Fact]
    public void GloballyRegisteredProjectAuthFilter_CoversUnattributedActions()
    {
        var findings = Scan(WebApiFilters + """
            public static class WebApiConfig
            {
                public static void Register(HttpConfiguration config) { config.Filters.Add(new Auth()); }
            }
            public class PageController : ApiController
            {
                [HttpPost] public void Add(Model m) { }
            }
            """);

        Assert.DoesNotContain(findings, f => f.RuleId == "CS-AUTH-001");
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
    public void UploadWithoutExtensionCheck_IsCritical()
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

        Assert.Equal(Severity.Critical, Assert.Single(findings, f => f.RuleId == "CS-UPLOAD-001").Severity);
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

    // ───────────── SCA ─────────────

    private PackageCollector Collect(params (string Path, string Content)[] files)
    {
        foreach (var (path, content) in files)
        {
            var full = Path.Combine(_dir, path);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, content);
        }
        var c = new PackageCollector();
        c.Collect(new SourceFiles(_dir, Array.Empty<string>()));
        return c;
    }

    private static Regex Rx(string p) => new(p, RegexOptions.IgnoreCase);

    [Theory]
    [InlineData("net8.0", true)]
    [InlineData("net9.0-windows", true)]
    [InlineData("net6.0", true)]
    [InlineData("netcoreapp3.1", true)]
    [InlineData("net10.0", false)]
    [InlineData("net10.0-windows", false)]
    [InlineData("netstandard2.0", false)]
    [InlineData("net461", true)]
    [InlineData("net46", true)]
    [InlineData("net452", true)]
    [InlineData("net472", false)]
    [InlineData("net48", false)]
    public void EolFrameworks_AreCurrent(string tfm, bool eolHighOrMedium)
    {
        var rules = RuleLoader.Load(new[] { RulesDir() });
        var hit = rules.Frameworks.FirstOrDefault(f => Rx(f.Pattern).IsMatch(tfm));
        Assert.Equal(eolHighOrMedium, hit is not null && hit.Severity != "low");
    }

    [Theory]
    [InlineData("mcr.microsoft.com/dotnet/aspnet:8.0", "SCA-EOL-IMAGE-DOTNET")]
    [InlineData("mcr.microsoft.com/dotnet/sdk:9.0.100-alpine", "SCA-EOL-IMAGE-DOTNET")]
    [InlineData("mcr.microsoft.com/dotnet/core/aspnet:3.1", "SCA-EOL-IMAGE-DOTNET")]
    [InlineData("mcr.microsoft.com/dotnet/aspnet:10.0", null)]
    [InlineData("mcr.microsoft.com/dotnet/framework/aspnet:4.6.2", "SCA-EOL-IMAGE-DOTNET-FX")]
    [InlineData("mcr.microsoft.com/dotnet/framework/aspnet:4.8.1", null)]
    [InlineData("node:20-alpine", "SCA-EOL-IMAGE-NODE")]
    [InlineData("node:24", null)]
    [InlineData("python:3.10-slim", "SCA-EOL-IMAGE-PYTHON")]
    [InlineData("python:3.12", null)]
    [InlineData("nginx", "SCA-EOL-IMAGE-LATEST")]
    [InlineData("nginx:latest", "SCA-EOL-IMAGE-LATEST")]
    [InlineData("nginx:1.27", null)]
    public void EolImages_Match(string image, string? expectedId)
    {
        var rules = RuleLoader.Load(new[] { RulesDir() });
        Assert.Equal(expectedId, rules.Images.FirstOrDefault(i => Rx(i.Pattern).IsMatch(image))?.Id);
    }

    [Fact]
    public void Dockerfile_SkipsStageReferencesAndArgs()
    {
        var c = new PackageCollector();
        c.ReadDockerfile("""
            ARG BASE=node:24
            FROM mcr.microsoft.com/dotnet/sdk:8.0 AS build
            FROM ${BASE} AS web
            FROM --platform=linux/amd64 mcr.microsoft.com/dotnet/aspnet:10.0 AS final
            COPY --from=build /app .
            FROM build AS test
            """, "Dockerfile");
        Assert.Equal(new[] { "mcr.microsoft.com/dotnet/sdk:8.0", "mcr.microsoft.com/dotnet/aspnet:10.0" }, c.Images.Select(i => i.Image));
        Assert.Equal(2, c.Images[0].Line);
    }

    [Fact]
    public void NuGet_LockFileGivesExactAndTransitiveVersions()
    {
        var c = Collect(
            ("App/App.csproj", """<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.*" /><PackageReference Include="Serilog" /></ItemGroup></Project>"""),
            ("App/packages.lock.json", """
                {"version":2,"dependencies":{"net10.0":{
                  "Newtonsoft.Json":{"type":"Direct","requested":"[13.*, )","resolved":"13.0.3"},
                  "Serilog":{"type":"CentralTransitive","resolved":"4.0.0"},
                  "System.Text.Json":{"type":"Transitive","resolved":"8.0.0"},
                  "Other.Project":{"type":"Project"}}}}
                """));
        Assert.Contains(c.Packages, p => p is { Name: "Newtonsoft.Json", Version: "13.0.3", Direct: true, Approximate: false });
        Assert.Contains(c.Packages, p => p is { Name: "Serilog", Version: "4.0.0", Direct: true });
        Assert.Contains(c.Packages, p => p is { Name: "System.Text.Json", Version: "8.0.0", Direct: false });
        Assert.DoesNotContain(c.Packages, p => p.Name == "Other.Project");
        Assert.DoesNotContain(c.Packages, p => p.Version.Contains('*'));
    }

    [Fact]
    public void NuGet_PackagesConfig()
    {
        var c = Collect(("Legacy/packages.config", """<?xml version="1.0"?><packages><package id="jQuery" version="1.12.4" targetFramework="net461" /></packages>"""));
        Assert.Contains(c.Packages, p => p is { Ecosystem: "NuGet", Name: "jQuery", Version: "1.12.4" });
    }

    [Theory]
    [InlineData("13.0.1", "13.0.1", false)]
    [InlineData("[13.0.1]", "13.0.1", false)]
    [InlineData("[1.0,2.0)", "1.0", true)]
    [InlineData("[1.2.3, )", "1.2.3", true)]
    [InlineData("8.*", "8.0", true)]
    [InlineData("8.0.*-*", "8.0.0", true)]
    public void NuGet_VersionExpressions(string raw, string version, bool approximate) =>
        Assert.Equal((version, approximate), PackageCollector.NuGetVersion(raw));

    [Theory]
    [InlineData("1.2.3", "1.2.3", false)]
    [InlineData("^4.17.15", "4.17.15", true)]
    [InlineData("~1.2", "1.2.0", true)]
    [InlineData(">=2.0.0 <3", "2.0.0", true)]
    [InlineData("3.x", "3.0.0", true)]
    [InlineData("npm:lodash@^4.17.21", "4.17.21", true)]
    public void Npm_RangeLowerBound(string spec, string version, bool approximate) =>
        Assert.Equal((version, approximate), PackageCollector.NpmRangeLowerBound(spec));

    [Theory]
    [InlineData("latest")]
    [InlineData("*")]
    [InlineData("file:../lib")]
    [InlineData("github:user/repo")]
    [InlineData("workspace:*")]
    public void Npm_RangeLowerBound_IgnoresNonRegistry(string spec) =>
        Assert.Null(PackageCollector.NpmRangeLowerBound(spec));

    [Fact]
    public void Npm_LockV1_IsReadRecursively()
    {
        var c = Collect(
            ("web/package.json", """{"dependencies":{"express":"^4.0.0"}}"""),
            ("web/package-lock.json", """{"lockfileVersion":1,"dependencies":{"express":{"version":"4.17.1","dependencies":{"qs":{"version":"6.7.0"}}},"body-parser":{"version":"1.19.0"}}}"""));
        Assert.Contains(c.Packages, p => p is { Name: "express", Version: "4.17.1", Direct: true });
        Assert.Contains(c.Packages, p => p is { Name: "qs", Version: "6.7.0", Direct: false });
        Assert.Contains(c.Packages, p => p is { Name: "body-parser", Direct: false });
    }

    [Fact]
    public void Npm_LockV3_NestedIsNotDirect()
    {
        var c = Collect(
            ("web/package.json", """{"dependencies":{"qs":"^6.0.0"}}"""),
            ("web/package-lock.json", """{"lockfileVersion":3,"packages":{"":{"name":"web"},"node_modules/qs":{"version":"6.11.0"},"node_modules/express/node_modules/qs":{"version":"6.7.0"},"packages/local":{"version":"1.0.0"}}}"""));
        Assert.Contains(c.Packages, p => p is { Name: "qs", Version: "6.11.0", Direct: true });
        Assert.Contains(c.Packages, p => p is { Name: "qs", Version: "6.7.0", Direct: false });
        Assert.DoesNotContain(c.Packages, p => p.Name.Contains("local"));
    }

    [Fact]
    public void Yarn_V1AndBerry()
    {
        var c = Collect(
            ("a/package.json", """{"dependencies":{"@babel/core":"^7.0.0"}}"""),
            ("a/yarn.lock", "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.12.3\"\n  resolved \"https://registry.yarnpkg.com/x\"\n\nmy-alias@npm:lodash@^4.17.0:\n  version \"4.17.20\"\n"),
            ("b/package.json", """{"dependencies":{"lodash":"^4.17.15"}}"""),
            ("b/yarn.lock", "__metadata:\n  version: 6\n\n\"lodash@npm:^4.17.15\":\n  version: 4.17.21\n  resolution: \"lodash@npm:4.17.21\"\n\n\"b@workspace:.\":\n  version: 0.0.0-use.local\n"));
        Assert.Contains(c.Packages, p => p is { Name: "@babel/core", Version: "7.12.3", Direct: true });
        Assert.Contains(c.Packages, p => p is { Name: "lodash", Version: "4.17.20" });
        Assert.Contains(c.Packages, p => p is { Name: "lodash", Version: "4.17.21", Direct: true });
        Assert.DoesNotContain(c.Packages, p => p.Version.StartsWith("0.0.0"));
    }

    [Theory]
    [InlineData("'5.4'", "/@scope/pkg/1.2.3_react@18.0.0:\n    resolution: {integrity: x}\n  /lodash/4.17.21:\n    resolution: {integrity: x}")]
    [InlineData("'6.0'", "/@scope/pkg@1.2.3(react@18.0.0):\n    resolution: {integrity: x}\n  /lodash@4.17.21:\n    resolution: {integrity: x}")]
    [InlineData("'9.0'", "'@scope/pkg@1.2.3':\n    resolution: {integrity: x}\n  lodash@4.17.21:\n    resolution: {integrity: x}")]
    public void Pnpm_AllLockfileVersions(string version, string packages)
    {
        var c = Collect(
            ("p/package.json", """{"dependencies":{"lodash":"^4.0.0"}}"""),
            ("p/pnpm-lock.yaml", $"lockfileVersion: {version}\n\npackages:\n\n  {packages}\n"));
        Assert.Contains(c.Packages, p => p is { Name: "@scope/pkg", Version: "1.2.3", Direct: false });
        Assert.Contains(c.Packages, p => p is { Name: "lodash", Version: "4.17.21", Direct: true });
    }

    [Fact]
    public void Npm_PackageJsonWithoutLock_IsApproximate()
    {
        var c = Collect(("x/package.json", """{"dependencies":{"axios":"^1.6.0","pinned":"2.0.0"}}"""));
        Assert.Contains(c.Packages, p => p is { Name: "axios", Version: "1.6.0", Approximate: true });
        Assert.Contains(c.Packages, p => p is { Name: "pinned", Version: "2.0.0", Approximate: false });
    }

    [Fact]
    public void ClientLibraries_FromLibmanAndWwwroot()
    {
        var c = Collect(
            ("Web/Web.csproj", "<Project />"),
            ("Web/libman.json", """{"defaultProvider":"cdnjs","libraries":[{"library":"twitter-bootstrap@4.3.1","destination":"wwwroot/lib/bootstrap"},{"provider":"filesystem","library":"C:/x"}]}"""),
            ("Web/wwwroot/lib/jquery/dist/jquery.min.js", "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */\n" + new string(' ', 300)),
            ("Web/wwwroot/lib/jquery-ui/jquery-ui.js", "/*! jQuery UI - v1.12.1 - 2016-09-14\n* http://jqueryui.com */\n" + new string(' ', 300)),
            ("Web/wwwroot/js/site.js", "// site code\n" + new string(' ', 300)));
        Assert.Contains(c.Packages, p => p is { Ecosystem: "npm", Name: "bootstrap", Version: "4.3.1" });
        Assert.Contains(c.Packages, p => p is { Name: "jquery", Version: "3.4.1" } && p.Project.EndsWith("jquery.min.js"));
        Assert.Contains(c.Packages, p => p is { Name: "jquery-ui", Version: "1.12.1" });
        Assert.Equal(3, c.Packages.Count);
    }

    [Theory]
    [InlineData("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N", 7.5)]
    [InlineData("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", 9.8)]
    [InlineData("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:N", 6.1)]
    public void CvssV4_ApproximatesV3Equivalent(string vector, double expected) =>
        Assert.Equal(expected, Cvss.ApproxScoreV4(vector));

    [Fact]
    public void Severity_UsesV4WhenNoV3()
    {
        var vuln = System.Text.Json.Nodes.JsonNode.Parse("""{"severity":[{"type":"CVSS_V4","score":"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}""");
        var (sev, label) = ScaScanner.SeverityOf(vuln);
        Assert.Equal(Severity.Critical, sev);
        Assert.Contains("≈9.8", label);
    }
}
