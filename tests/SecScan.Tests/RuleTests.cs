using SecScan.Core;

namespace SecScan.Tests;

/// <summary>7.8'deki yeni ve düzeltilen kurallar: tarama ScanRunner üzerinden, yalnız yerleşik kurallarla yapılır.</summary>
public sealed class RuleTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-rules-" + Guid.NewGuid().ToString("N"));

    public RuleTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var f in Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
        Directory.Delete(_dir, recursive: true);
    }

    private List<Finding> ScanFiles(params (string Path, string Content)[] files)
    {
        foreach (var (path, content) in files)
        {
            var full = Path.Combine(_dir, path);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, content);
        }
        var result = ScanRunner.RunAsync(new ScanOptions { SourcePath = _dir, Sca = false, IgnoreUserRules = true }).GetAwaiter().GetResult();
        return result.Findings;
    }

    private List<Finding> ScanCode(string body) => ScanFiles(("Code.cs", Header + body));

    private const string Header = """
        using System; using System.IO; using System.Net; using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Authorization;
        public class Model { public int id { get; set; } public string name { get; set; } public string link { get; set; } }

        """;

    private static string Method(string statement) => "public class C { public void M(Exception ex, Exception e, object data, dynamic model, dynamic user, dynamic input, dynamic entity, dynamic request, dynamic h, dynamic o, dynamic context, dynamic Logger, dynamic _logger)\n{\n" + statement + "\n}\n}";

    [Theory]
    [InlineData("ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls | SecurityProtocolType.Tls11;", true)]
    [InlineData("ServicePointManager.SecurityProtocol = SecurityProtocolType.Ssl3;", true)]
    [InlineData("ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;", false)]
    public void TlsLegacyProtocol(string stmt, bool expected) => AssertRule("CS-TLS-002", Severity.Medium, stmt, expected);

    [Theory]
    [InlineData("o.MultipartBodyLengthLimit = int.MaxValue;", true)]
    [InlineData("o.MaxRequestBodySize = null;", true)]
    [InlineData("o.ValueLengthLimit = long.MaxValue;", true)]
    [InlineData("o.MultipartBodyLengthLimit = 50_000_000;", false)]
    public void RequestLimitRemoved(string stmt, bool expected) => AssertRule("CS-LIMIT-001", Severity.Medium, stmt, expected);

    [Theory]
    [InlineData("user.Password = Encrypt(input.Password);", true)]
    [InlineData("var p = Decrypt(entity.Sifre);", true)]
    [InlineData("var h2 = PasswordHasher.HashPassword(user, input.Password);", false)]
    [InlineData("var resetPasswordToken = EncryptToken(tok);", false)]
    [InlineData("model.PasswordHint = Encrypt(input.Hint);", false)]
    [InlineData("var smtpPassword = Decrypt(input.SmtpPassword);", false)]
    public void ReversiblePassword(string stmt, bool expected) => AssertRule("CS-CRYPTO-004", Severity.High, stmt, expected);

    [Theory]
    [InlineData("Logger.AddLog(new { Input = System.Text.Json.JsonSerializer.Serialize(request) });", true)]
    [InlineData("var json = System.Text.Json.JsonSerializer.Serialize(request);", false)]
    public void RequestModelLogged(string stmt, bool expected) => AssertRule("CS-LOG-002", Severity.Low, stmt, expected);

    [Theory]
    [InlineData("var r = BadRequest(ex.Message);", true)]
    [InlineData("model.Error = ex.StackTrace;", true)]
    [InlineData("((dynamic)data)[\"err\"] = e.ToString();", true)]
    [InlineData("_logger.LogError(ex.ToString());", false)]
    [InlineData("Logger.Error(ex.StackTrace);", false)]
    public void ExceptionDetailToClient(string stmt, bool expected) => AssertRule("CS-ERR-001", Severity.Low, stmt, expected);

    [Theory]
    [InlineData("h.ServerCertificateCustomValidationCallback = (m, c, ch, er) => { return true; };", true)]
    [InlineData("ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };", true)]
    [InlineData("h.ServerCertificateCustomValidationCallback = (m, c, ch, er) => er == System.Net.Security.SslPolicyErrors.None;", false)]
    public void TlsValidationDisabled(string stmt, bool expected) => AssertRule("CS-TLS-001", Severity.High, stmt, expected);

    [Theory]
    [InlineData("user.Password = degisken;", false)]
    [InlineData("var u = new User { Email = \"a@b.com\", Password = model.NewPassword };", false)]
    [InlineData("if (model.Role == \"admin\") user.Password = hashed;", false)]
    [InlineData("var c = $\"Server={host};Password={pwd};\";", false)]
    [InlineData("var cs = \"Server=db;Password=abc123;\";", true)]
    public void HardcodedPassword(string stmt, bool expected) => AssertRule("CS-HARDCODED-KEY-001", Severity.High, stmt, expected);

    [Fact]
    public void PathSanitizer_CombineInside_StopsTraversal()
    {
        var findings = ScanCode("""
            public static class PathHelper { public static string CombineInside(string root, string p) => Path.Combine(root, p); }
            public class FileController : ControllerBase
            {
                [HttpPost] public void Safe(Model m) => System.IO.File.WriteAllBytes(PathHelper.CombineInside("/data", m.link), new byte[0]);
                [HttpPost] public void Unsafe(Model m) => System.IO.File.WriteAllBytes(Path.Combine("/data", m.link), new byte[0]);
            }
            """);

        var path = findings.Where(f => f.RuleId == "CS-PATH-001").ToList();
        Assert.Single(path);
        Assert.Contains("Path.Combine(\"/data\"", path[0].Snippet);
    }

    // ------------------------------------------------------------------ maskeleme ve CONFIG sırları (7.5, 7.6, 7.8)

    [Theory]
    [InlineData("Password = smsPassword;", "Password = smsPassword;")]
    [InlineData("password = \"abc123\"", "password = \"****\"")]
    [InlineData("\"SecretKey\": \"abcdef12\"", "\"SecretKey\": \"****\"")]
    [InlineData("var cs = \"Server=db;Password=abc123;\";", "var cs = \"Server=db;Password=****;\";")]
    [InlineData("var c = $\"Server={host};Password={pwd};\";", "var c = $\"Server={host};Password={pwd};\";")]
    public void SecretMasker_MasksOnlyLiteralValues(string line, string expected) =>
        Assert.Equal(expected, SecScan.Analyzers.SecretMasker.Mask(line));

    [Fact]
    public void SecretMasker_ConnectionStringKeepsServerVisible()
    {
        var masked = SecScan.Analyzers.SecretMasker.Mask("\"Default\": \"Server=db01;User Id=u;Password=abc123;\"");
        Assert.Contains("Server=db01", masked);
        Assert.Contains("Password=****", masked);
        Assert.DoesNotContain("abc123", masked);
    }

    private const string RealConn = "Server=db01.corp;Database=App;User Id=app;Password=S3cr3t!x;";

    [Theory]
    [InlineData("appsettings.json", RealConn, Severity.Critical)]
    [InlineData("appsettings.Production.json", RealConn, Severity.Critical)]
    [InlineData("appsettings.Development.json", RealConn, Severity.High)]
    [InlineData("appsettings.json", "Server=prod-sql;Integrated Security=False;User ID=sa;Password=P@ssw0rd9;", Severity.Critical)]
    [InlineData("appsettings.json", "Server=localhost;Database=App;User Id=sa;Password=x1y2z3;", Severity.High)]
    [InlineData("appsettings.json", "Server=(localdb)\\\\mssqllocaldb;Database=App;Integrated Security=true;Password=x1y2z3;", Severity.High)]
    public void ConfigConnectionPassword_SeverityByContext(string file, string conn, Severity expected)
    {
        var findings = ScanFiles((file, "{ \"ConnectionStrings\": { \"Default\": \"" + conn + "\" } }"));
        var f = Assert.Single(findings, x => x.RuleId == "CFG-SECRET-001");
        Assert.Equal(expected, f.Severity);
        Assert.DoesNotContain("S3cr3t", f.Snippet);
    }

    [Theory]
    [InlineData("Password=changeme;")]
    [InlineData("Password=${DB_PASS};")]
    [InlineData("Password=#{DbPassword}#;")]
    [InlineData("Password=__DB_PASSWORD__;")]
    [InlineData("Password=YOUR_PASSWORD;")]
    public void ConfigConnectionPassword_PlaceholderNotReported(string pwd) =>
        Assert.DoesNotContain(ScanFiles(("appsettings.json", "{ \"ConnectionStrings\": { \"Default\": \"Server=db01;User Id=u;" + pwd + "\" } }")),
            x => x.RuleId == "CFG-SECRET-001");

    [Fact]
    public void ConfigWebConfigConnection_IsCritical() =>
        Assert.Equal(Severity.Critical, Assert.Single(
            ScanFiles(("Web.config", "<connectionStrings><add name=\"x\" connectionString=\"" + RealConn + "\" /></connectionStrings>")),
            x => x.RuleId == "CFG-SECRET-001").Severity);

    [Fact]
    public void ConfigSecret_CrlfLineEndings()
    {
        var f = Assert.Single(ScanFiles(("appsettings.json", "{\r\n  \"Default\": \"" + RealConn + "\"\r\n}\r\n")), x => x.RuleId == "CFG-SECRET-001");
        Assert.Equal(Severity.Critical, f.Severity);
        Assert.DoesNotContain("\r", f.Snippet);
    }

    [Theory]
    [InlineData("SecurityKey")]
    [InlineData("IssuerSigningKey")]
    [InlineData("ServerKey")]
    [InlineData("SiteSecret")]
    public void ConfigSecretKeyNames_AreCritical(string key) =>
        Assert.Equal(Severity.Critical, Assert.Single(
            ScanFiles(("appsettings.json", "{ \"Jwt\": { \"" + key + "\": \"q8Zr2LkP0vXy7TbN4mWc\" } }")),
            x => x.RuleId == "CFG-SECRET-002").Severity);

    [Fact]
    public void ConfigSecretKey_PlaceholderNotReported() =>
        Assert.DoesNotContain(ScanFiles(("appsettings.json", "{ \"Jwt\": { \"SecurityKey\": \"YOUR_KEY_HERE\" } }")), x => x.RuleId == "CFG-SECRET-002");

    [Theory]
    [InlineData("appsettings.json", "{\n  \"GoogleCaptcha\": {\n    \"SiteKey\": \"\",\n    \"Check\": false\n  }\n}", true)]
    [InlineData("appsettings.json", "{ \"googleRecaptchaControl\": false }", true)]
    [InlineData("Web.config", "<appSettings><add key=\"CaptchaEnabled\" value=\"false\" /></appSettings>", true)]
    [InlineData("appsettings.Development.json", "{ \"GoogleCaptcha\": { \"Check\": false } }", false)]
    [InlineData("appsettings.json", "{ \"GoogleCaptcha\": { \"Check\": true } }", false)]
    public void CaptchaDisabled(string file, string content, bool expected)
    {
        var findings = ScanFiles((file, content)).Where(x => x.RuleId == "CFG-CAPTCHA-001").ToList();
        if (expected) Assert.Equal(Severity.Medium, Assert.Single(findings).Severity);
        else Assert.Empty(findings);
    }

    [Theory]
    [InlineData("q8Zr2LkP0vXy7TbN4mWcq8Zr2LkP0vXy7", true)]
    [InlineData("q8Zr2LkP0vXy7TbN4mWcq8Zr2LkP0vXy7q8Zr2LkP0vXy7TbN4mWcq8Zr2LkP0vXy7", false)]
    public void JwtKeyTooShort(string key, bool expected)
    {
        var findings = ScanFiles(("appsettings.json", "{ \"TokenOptions\": { \"Issuer\": \"proje-cms\", \"SecurityKey\": \"" + key + "\" } }"))
            .Where(x => x.RuleId == "CFG-JWT-001").ToList();
        if (expected) Assert.Equal(Severity.High, Assert.Single(findings).Severity);
        else Assert.Empty(findings);
    }

    [Theory]
    [InlineData("your-issuer", true)]
    [InlineData("proje-cms", false)]
    public void JwtIssuerTemplateDefault(string issuer, bool expected)
    {
        var findings = ScanFiles(("appsettings.json", "{ \"TokenOptions\": { \"Issuer\": \"" + issuer + "\" } }"))
            .Where(x => x.RuleId == "CFG-JWT-002").ToList();
        if (expected) Assert.Equal(Severity.Medium, Assert.Single(findings).Severity);
        else Assert.Empty(findings);
    }

    // ------------------------------------------------------------------ başlangıç dosyası (7.8, StartupAnalyzer)

    private List<Finding> ScanStartup(string body) => ScanFiles(("Startup.cs", """
        using Microsoft.AspNetCore.Builder; using Microsoft.Extensions.FileProviders; using System.IO;
        public class Startup
        {
            public void Configure(IApplicationBuilder app, dynamic env, string root)
            {
        """ + "\n" + body + """

            }
        }
        """));

    [Theory]
    [InlineData("app.UseDeveloperExceptionPage();", true)]
    [InlineData("if (env.IsDevelopment()) { app.UseDeveloperExceptionPage(); }", false)]
    [InlineData("if (env.IsDevelopment())\n    app.UseDeveloperExceptionPage();", false)]
    [InlineData("if (!env.IsDevelopment()) app.UseDeveloperExceptionPage();", true)]
    [InlineData("if (env.IsDevelopment()) { } else { app.UseDeveloperExceptionPage(); }", true)]
    [InlineData("#if DEBUG\n app.UseDeveloperExceptionPage();\n#endif", false)]
    [InlineData("if (!env.IsDevelopment()) { app.UseExceptionHandler(\"/e\"); } else { app.UseDeveloperExceptionPage(); }", false)]
    [InlineData("if (env.IsDevelopment() && !env.IsEnvironment(\"Test\")) app.UseDeveloperExceptionPage();", false)]
    [InlineData("if (env.IsProduction()) { } else { app.UseDeveloperExceptionPage(); }", false)]
    [InlineData("if (env.IsEnvironment(\"Production\")) app.UseDeveloperExceptionPage();", true)]
    public void DeveloperExceptionPage(string body, bool expected)
    {
        var findings = ScanStartup(body).Where(f => f.RuleId == "CS-ERR-002").ToList();
        if (expected) Assert.Equal(Severity.Medium, Assert.Single(findings).Severity);
        else Assert.Empty(findings);
    }

    [Theory]
    [InlineData("app.UseSwagger(); app.UseSwaggerUI();", true)]
    [InlineData("if (env.IsDevelopment() || env.IsStaging()) { app.UseSwagger(); app.UseSwaggerUI(); }", false)]
    [InlineData("#if DEBUG\n app.UseSwaggerUI();\n#endif", false)]
    [InlineData("if (!env.IsProduction()) { app.UseSwagger(); app.UseSwaggerUI(); }", false)]
    [InlineData("if (env.IsProduction()) { app.UseSwagger(); }", true)]
    public void SwaggerUnconditional(string body, bool expected)
    {
        var findings = ScanStartup(body).Where(f => f.RuleId == "CS-SWAGGER-001").ToList();
        if (expected) Assert.Equal(Severity.Medium, Assert.Single(findings).Severity);
        else Assert.Empty(findings);
    }

    [Theory]
    [InlineData("Caches", "/Caches", Severity.Medium)]
    [InlineData("Content", "/Content", Severity.Low)]
    public void StaticFilesOutsideWwwroot(string folder, string requestPath, Severity expected)
    {
        var findings = ScanStartup($$"""
            app.UseStaticFiles(new StaticFileOptions
            {
                FileProvider = new PhysicalFileProvider(Path.Combine(root, "{{folder}}")),
                RequestPath = "{{requestPath}}"
            });
            """);
        Assert.Equal(expected, Assert.Single(findings, f => f.RuleId == "CS-STATIC-001").Severity);
    }

    [Fact]
    public void StaticFilesDefault_NotReported() =>
        Assert.DoesNotContain(ScanStartup("app.UseStaticFiles();"), f => f.RuleId == "CS-STATIC-001");

    // ------------------------------------------------------------------ query'deki gizli parametre (7.8, CS-AUTH-QS-001)

    [Theory]
    [InlineData("[AllowAnonymous][HttpGet] public IActionResult Clear(string token) => Ok();", 1)]
    [InlineData("[HttpGet] public IActionResult Get(string apiKey) => Ok();", 1)]
    [InlineData("[HttpGet] public IActionResult Get(string resetToken) => Ok();", 1)]
    [InlineData("[HttpPost] public IActionResult Save([FromHeader] string token) => Ok();", 0)]
    [InlineData("[Authorize][HttpPost] public IActionResult Save(string password) => Ok();", 0)]
    [InlineData("[HttpGet] public IActionResult Get(string cacheKey) => Ok();", 0)]
    [InlineData("[HttpGet] public IActionResult Get(int token) => Ok();", 0)]
    [InlineData("[HttpGet][HttpPost] public IActionResult Both(string token) => Ok();", 1)]
    public void SecretInQueryString(string action, int expected)
    {
        var findings = ScanCode("public class TestController : ControllerBase {\n" + action + "\n}")
            .Where(f => f.RuleId == "CS-AUTH-QS-001").ToList();
        Assert.Equal(expected, findings.Count);
        Assert.All(findings, f => Assert.Equal(Severity.Medium, f.Severity));
    }

    // ------------------------------------------------------------------ dinamik ham SQL (7.8, CS-SQLI-004)

    [Theory]
    [InlineData("public void M(dynamic context, string script) { context.Database.ExecuteSqlRaw(script); }", 1)]
    [InlineData("public void M(dynamic context) { context.Database.ExecuteSqlRaw(\"DELETE FROM T\"); }", 0)]
    [InlineData("public void M(dynamic context) { context.Database.ExecuteSqlRaw(\"DELETE FROM T \" + \"WHERE 1=0\"); }", 0)]
    [InlineData("public void M(dynamic context) { context.Database.ExecuteSqlRaw($\"DELETE FROM T\"); }", 0)]
    [InlineData("const string Q = \"DELETE FROM T\"; public void M(dynamic context) { context.Database.ExecuteSqlRaw(Q); }", 0)]
    [InlineData("public void M(dynamic context) { context.Database.ExecuteSqlRaw(nameof(M)); }", 0)]
    [InlineData("private string sql; public void M(object conn) { var c = new System.Data.SqlClient.SqlCommand(sql, null); }", 1)]
    [InlineData("public async System.Threading.Tasks.Task M(dynamic db, string s) { await db.Database.ExecuteSqlRawAsync(s); }", 1)]
    [InlineData("public void M(object conn) { string query = \"SELECT * FROM T WHERE Id = @id\"; var c = new System.Data.SqlClient.SqlCommand(query, null); }", 0)]
    [InlineData("public void M(dynamic context, string id) { string q = \"SELECT * FROM T\"; q += \" WHERE Id = \" + id; context.Database.ExecuteSqlRaw(q); }", 1)]
    [InlineData("private static readonly string Q2 = \"DELETE FROM T\"; public void M(dynamic context) { context.Database.ExecuteSqlRaw(Q2); }", 0)]
    public void DynamicRawSql(string members, int expected)
    {
        var findings = ScanCode("public class Repo {\n" + members + "\n}").Where(f => f.RuleId == "CS-SQLI-004").ToList();
        Assert.Equal(expected, findings.Count);
        Assert.All(findings, f => Assert.Equal(Severity.Medium, f.Severity));
    }

    [Fact]
    public void DynamicRawSql_TaintedLineReportsOnlyTaintRule()
    {
        var findings = ScanCode("""
            public class SqlController : ControllerBase
            {
                private readonly dynamic _db;
                [HttpPost] public void Run(string q) => _db.Database.ExecuteSqlRaw(q);
            }
            """);
        Assert.Contains(findings, f => f.RuleId == "CS-SQLI-002");
        Assert.DoesNotContain(findings, f => f.RuleId == "CS-SQLI-004");
    }

    // ------------------------------------------------------------------ derleme çıktısındaki config dosyaları (7.8, CFG-BUILD-001)

    private const string ConnLine = "<connectionStrings><add name=\"db\" connectionString=\"" + RealConn + "\" /></connectionStrings>";

    private void Git(params string[] args)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(SecScan.Core.GitLocator.Find(_dir) ?? "git") { WorkingDirectory = _dir, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = System.Diagnostics.Process.Start(psi)!;
        p.WaitForExit();
        Assert.Equal(0, p.ExitCode);
    }

    private List<Finding> ScanTracked((string Path, string Content)[] tracked, params (string Path, string Content)[] untracked)
    {
        foreach (var (path, content) in tracked.Concat(untracked))
        {
            var full = Path.Combine(_dir, path);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, content);
        }
        Git("init", "-q");
        Git(new[] { "add", "--force", "--" }.Concat(tracked.Select(t => t.Path)).ToArray());
        return ScanFiles();
    }

    [Fact]
    public void BuildOutput_SameSecretAsSource_NotedOnSourceFinding()
    {
        var f = Assert.Single(ScanTracked(new[] { ("App/App.config", ConnLine), ("App/bin/App.dll.config", ConnLine) }),
            x => x.RuleId == "CFG-SECRET-001");
        Assert.Equal("App/App.config", f.File);
        Assert.Contains("ayrıca derleme çıktısında: App/bin/App.dll.config", f.Message);
    }

    [Fact]
    public void BuildOutput_DifferentSecret_IsSeparateFinding()
    {
        var other = ConnLine.Replace("S3cr3t!x", "Baska!Deger9");
        var findings = ScanTracked(new[] { ("App/App.config", ConnLine), ("App/bin/App.dll.config", other) })
            .Where(x => x.RuleId == "CFG-SECRET-001").ToList();
        Assert.Equal(2, findings.Count);
        Assert.Contains(findings, x => x.File == "App/bin/App.dll.config" && x.Severity == Severity.Critical);
    }

    [Fact]
    public void BuildOutput_UntrackedFile_NotScanned() =>
        Assert.DoesNotContain(ScanTracked(new[] { ("App/App.csproj", "<Project />") }, ("App/bin/App.dll.config", ConnLine)),
            x => x.RuleId is "CFG-SECRET-001" or "CFG-BUILD-001");

    [Fact]
    public void BuildOutput_OnlySecretRulesRun() =>
        Assert.DoesNotContain(ScanTracked(new[] { ("App/bin/Web.config", "<system.web><compilation debug=\"true\" /></system.web>") }),
            x => x.RuleId == "CFG-ERR-001");

    [Fact]
    public void BuildOutput_TransformedWebConfig_IsScanned() =>
        Assert.Contains(ScanTracked(new[] { ("App/obj/Release/TransformWebConfig/transformed/Web.config", ConnLine) }),
            x => x.RuleId == "CFG-SECRET-001" && x.File == "App/obj/Release/TransformWebConfig/transformed/Web.config");

    [Fact]
    public void BuildOutput_TrackedFiles_OneFindingPerProject()
    {
        var findings = ScanTracked(new[]
        {
            ("App/bin/App.dll.config", "<configuration />"),
            ("App/bin/appsettings.json", "{}"),
            ("Api/publish/appsettings.json", "{}")
        }).Where(x => x.RuleId == "CFG-BUILD-001").ToList();
        Assert.Equal(2, findings.Count);
        Assert.All(findings, x => Assert.Equal(Severity.Low, x.Severity));
        Assert.Contains("2", Assert.Single(findings, x => x.File!.StartsWith("App/")).Message);
    }

    [Fact]
    public void BuildOutput_NoGitRepository_ScanStillRuns()
    {
        var findings = ScanFiles(("App/App.config", ConnLine), ("App/bin/App.dll.config", ConnLine));
        var f = Assert.Single(findings, x => x.RuleId == "CFG-SECRET-001");
        Assert.DoesNotContain("derleme çıktısında", f.Message);
    }

    // ------------------------------------------------------------------ son inceleme düzeltmeleri

    [Fact]
    public void GitLocator_SkipsRelativeAndUntrustedDirectories()
    {
        var planted = Directory.CreateDirectory(Path.Combine(_dir, "repo")).FullName;
        var trusted = Directory.CreateDirectory(Path.Combine(_dir, "tools")).FullName;
        var exe = OperatingSystem.IsWindows() ? "git.exe" : "git";
        foreach (var d in new[] { planted, trusted }) File.WriteAllText(Path.Combine(d, exe), "#!/bin/sh\n");
        var path = string.Join(Path.PathSeparator, ".", "relative/bin", "", planted, trusted);

        Assert.Equal(Path.Combine(trusted, exe), SecScan.Core.GitLocator.Find(path, new[] { planted }));
        Assert.Null(SecScan.Core.GitLocator.Find(string.Join(Path.PathSeparator, ".", planted), new[] { planted }));
    }

    [Theory]
    [InlineData(".env", "DB_PASSWORD=Hunter2Prod\n", "Hunter2Prod")]
    [InlineData("docker-compose.yml", "services:\n  db:\n    environment:\n      - SA_PASSWORD=Str0ngProdPass\n", "Str0ngProdPass")]
    [InlineData("docker-compose.yml", "services:\n  api:\n    environment:\n      - ConnectionStrings__Default=Server=prod-db;User Id=sa;Password=Pr0dSecret;\n", "Pr0dSecret")]
    [InlineData("Web.config", "<connectionStrings><add name=\"Def\" connectionString='Data Source=prod;User Id=u;Password=SingleQ99;' /></connectionStrings>", "SingleQ99")]
    public void ConfigSecret_UnquotedValuesAreMasked(string file, string content, string secret)
    {
        var findings = ScanFiles((file, content));
        Assert.Contains(findings, f => f.RuleId == "CFG-SECRET-001");
        Assert.All(findings, f => Assert.DoesNotContain(secret, f.Snippet ?? ""));
    }

    [Fact]
    public void ConfigSecret_EmptySiblingValueDoesNotHideSecret() =>
        Assert.Equal(Severity.Critical, Assert.Single(
            ScanFiles(("appsettings.json", "{ \"Email\": { \"From\": \"\", \"Password\": \"MailPass123\" } }")),
            x => x.RuleId == "CFG-SECRET-002").Severity);

    [Fact]
    public void ConfigJwt_TemplateIssuerOnSameLineDoesNotHideKey()
    {
        var findings = ScanFiles(("appsettings.json", "{ \"Jwt\": { \"Issuer\": \"your-issuer\", \"SecurityKey\": \"q8Zr2LkP0vXy7TbN4mWcq8Zr2LkP\" } }"));
        Assert.Contains(findings, x => x.RuleId == "CFG-JWT-001");
        Assert.Contains(findings, x => x.RuleId == "CFG-SECRET-002");
    }

    [Fact]
    public void DynamicRawSql_ConstantInAnotherFile_NotReported() =>
        Assert.DoesNotContain(ScanFiles(
                ("SqlTexts.cs", "public static class SqlTexts { public const string DeleteUser = \"DELETE FROM U\"; }"),
                ("Repo.cs", "public class Repo { public void M() { var c = new System.Data.SqlClient.SqlCommand(SqlTexts.DeleteUser, null); } }")),
            f => f.RuleId == "CS-SQLI-004");

    [Theory]
    [InlineData("Controller", "[AllowAnonymous][HttpPost] public IActionResult Login(string userName, string password) => View();", 0)]
    [InlineData("ControllerBase", "[AllowAnonymous][HttpPost] public IActionResult Login(string userName, string password) => Ok();", 1)]
    [InlineData("Controller", "[HttpGet] public IActionResult Get(string apiKey) => View();", 1)]
    public void SecretInQueryString_MvcFormPostIsNotQuery(string baseType, string action, int expected) =>
        Assert.Equal(expected, ScanCode($"public class AccountController : {baseType} {{\n{action}\n}}").Count(f => f.RuleId == "CS-AUTH-QS-001"));

    [Fact]
    public void BuildOutput_TrackedPublishCopy_ScannedOnceWithSecretRulesOnly()
    {
        var findings = ScanTracked(new[]
        {
            ("Api/publish/appsettings.json", "{ \"ConnectionStrings\": { \"Default\": \"" + RealConn + "\" } }"),
            ("Api/publish/Web.config", "<system.web><compilation debug=\"true\" /></system.web>")
        });
        var f = Assert.Single(findings, x => x.RuleId == "CFG-SECRET-001");
        Assert.DoesNotContain("derleme çıktısında", f.Message);
        Assert.DoesNotContain(findings, x => x.RuleId == "CFG-ERR-001");
    }

    [Fact]
    public void BuildOutput_AreaNamedPublish_IsSource() =>
        Assert.DoesNotContain(ScanTracked(new[] { ("Web/Areas/Publish/Views/Web.config", "<configuration />") }), x => x.RuleId == "CFG-BUILD-001");

    [Fact]
    public void BuiltInAnalyzerFinding_DisabledByTeamRule_IsDropped()
    {
        var rules = Directory.CreateDirectory(Path.Combine(_dir, ".secscan", "rules")).FullName;
        File.WriteAllText(Path.Combine(rules, "team.yaml"), "rules:\n  - id: CS-SWAGGER-001\n    disabled: true\n");
        Assert.DoesNotContain(ScanStartup("app.UseSwagger();"), f => f.RuleId == "CS-SWAGGER-001");
    }

    private void AssertRule(string ruleId, Severity severity, string statement, bool expected)
    {
        var findings = ScanCode(Method(statement)).Where(f => f.RuleId == ruleId).ToList();
        if (!expected)
        {
            Assert.Empty(findings);
            return;
        }
        Assert.Equal(severity, Assert.Single(findings).Severity);
    }

    [Theory]
    // Aynı adlı sabit başka bir sınıfta: bu metottaki değişken ya da parametre sabit sayılmaz.
    [InlineData("public class Repo { public void M(dynamic db, string id) { var sql = \"DELETE FROM T WHERE Id=\" + id; db.Database.ExecuteSqlRaw(sql); } }", 1)]
    [InlineData("public class Repo { public void M(dynamic db, string sql) { db.Database.ExecuteSqlRaw(sql); } }", 1)]
    [InlineData("public class Repo { private string sql; public void M(dynamic db) { db.Database.ExecuteSqlRaw(sql); } }", 1)]
    [InlineData("public class Repo { public void M(dynamic db, Request request) { db.Database.ExecuteSqlRaw(request.sql); } }", 1)]
    [InlineData("public class Repo { public void M(dynamic db, string[] all) { foreach (var sql in all) db.Database.ExecuteSqlRaw(sql); } }", 1)]
    [InlineData("public class Repo { const string sql = \"DELETE FROM T\"; public void M(dynamic db, string id) { var sql = \"X\" + id; db.Database.ExecuteSqlRaw(sql); } }", 1)]
    // Gerçek sabitler sessiz kalır.
    [InlineData("public class Repo { public void M(dynamic db) { const string sql = \"DELETE FROM T\"; db.Database.ExecuteSqlRaw(sql); } }", 0)]
    [InlineData("public class Repo { public void M(dynamic db) { db.Database.ExecuteSqlRaw(Texts.sql); } }", 0)]
    [InlineData("public class Repo : Texts { public void M(dynamic db) { db.Database.ExecuteSqlRaw(sql); } }", 0)]
    [InlineData("using static App.Texts; public class Repo { public void M(dynamic db) { db.Database.ExecuteSqlRaw(sql); } }", 0)]
    [InlineData("using Q = App.Texts; public class Repo { public void M(dynamic db) { db.Database.ExecuteSqlRaw(Q.sql); } }", 0)]
    [InlineData("public partial class Repo { const string own = \"DELETE FROM T\"; } public partial class Repo { public void M(dynamic db) { db.Database.ExecuteSqlRaw(own); } }", 0)]
    public void DynamicRawSql_ConstantOfSameNameElsewhere(string code, int expected) =>
        Assert.Equal(expected, ScanFiles(
                ("Texts.cs", "public class Texts { public const string sql = \"DELETE FROM U\"; }"),
                ("Repo.cs", code))
            .Count(f => f.RuleId == "CS-SQLI-004"));
}
