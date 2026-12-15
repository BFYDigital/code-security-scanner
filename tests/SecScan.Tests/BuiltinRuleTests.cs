using SecScan.Core;
using SecScan.Rules;

namespace SecScan.Tests;

/// <summary>Yerleşik kural metinleri (builtin.yaml), kural aileleri (aliases) ve RuleTexts.Apply.</summary>
public sealed class BuiltinRuleTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-builtin-" + Guid.NewGuid().ToString("N"));

    public BuiltinRuleTests() => Directory.CreateDirectory(_dir);

    public void Dispose()
    {
        foreach (var f in Directory.EnumerateFiles(_dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
        Directory.Delete(_dir, recursive: true);
    }

    private string Write(string rel, string content)
    {
        var full = Path.Combine(_dir, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
        return full;
    }

    [Fact]
    public void BuiltinRules_EveryIdHasYamlEntry()
    {
        var rules = RuleLoader.Load(new[] { RuleLoader.BuiltInDir });
        foreach (var id in BuiltinRules.All)
        {
            var text = rules.TextOf(id);
            Assert.True(text is not null, $"{id}: metin yok");
            Assert.False(string.IsNullOrWhiteSpace(text!.Title), $"{id}: başlık boş");
            Assert.False(string.IsNullOrWhiteSpace(text.Description), $"{id}: açıklama boş");
            Assert.False(string.IsNullOrWhiteSpace(text.Remediation), $"{id}: düzeltme boş");
        }
    }

    [Fact]
    public void MissingText_KeepsFindingAndReportsId()
    {
        var rules = RuleLoader.Load(new[] { RuleLoader.BuiltInDir });
        var f = new Finding { RuleId = "CS-X-999", Title = "", Severity = Severity.Low, Category = "SAST", Message = "m" };
        var missing = RuleTexts.Apply(new[] { f }, rules);
        Assert.Equal("CS-X-999", f.Title);
        Assert.Equal(new[] { "CS-X-999" }, missing);
    }

    [Fact]
    public void Apply_FillsOnlyEmptyFields()
    {
        var rules = RuleLoader.Load(new[] { RuleLoader.BuiltInDir });
        var f = new Finding { RuleId = BuiltinRules.ScaVuln, Title = "Zafiyetli bağımlılık: X 1.0", Severity = Severity.High, Category = "SCA", Message = "m", Remediation = "özel" };
        Assert.Empty(RuleTexts.Apply(new[] { f }, rules));
        Assert.Equal("Zafiyetli bağımlılık: X 1.0", f.Title);
        Assert.Equal("özel", f.Remediation);
        Assert.Equal("m", f.Detail);
    }

    [Fact]
    public async Task UserYaml_OverridesBuiltinTitle()
    {
        var src = Path.Combine(_dir, "proj");
        Write("proj/Startup.cs", "public class S { public void Configure(dynamic app) { app.UseSwagger(); } }");
        Write("proj/.secscan/rules/team.yaml", "builtin:\n  - id: CS-SWAGGER-001\n    title: \"Ekip başlığı\"\n");
        var result = await ScanRunner.RunAsync(new ScanOptions { SourcePath = src, Sca = false, IgnoreUserRules = true });
        var f = Assert.Single(result.Findings, x => x.RuleId == "CS-SWAGGER-001");
        Assert.Equal("Ekip başlığı", f.Title);
        Assert.False(string.IsNullOrWhiteSpace(f.Remediation));
    }

    [Fact]
    public async Task DisabledBuiltin_NoFindingAndNoMissingTextWarning()
    {
        var src = Path.Combine(_dir, "proj");
        Write("proj/Startup.cs", "public class S { public void Configure(dynamic app) { app.UseSwagger(); } }");
        Write("proj/.secscan/rules/team.yaml", "builtin:\n  - id: CS-SWAGGER-001\n    disabled: true\n");
        var logs = new List<string>();
        Log.Sink = logs.Add;
        try
        {
            var result = await ScanRunner.RunAsync(new ScanOptions { SourcePath = src, Sca = false, IgnoreUserRules = true });
            Assert.DoesNotContain(result.Findings, x => x.RuleId == "CS-SWAGGER-001");
        }
        finally { Log.Sink = null; }
        Assert.DoesNotContain(logs, l => l.Contains("Kural metni bulunamadı"));
    }

    [Fact]
    public void TitleOnlyOverride_KeepsEarlierDisable()
    {
        Write("user/off.yaml", "builtin:\n  - id: CS-SWAGGER-001\n    disabled: true\n");
        Write("proj/title.yaml", "builtin:\n  - id: CS-SWAGGER-001\n    title: \"Ekip başlığı\"\n");
        var rules = RuleLoader.Load(new[] { RuleLoader.BuiltInDir, Path.Combine(_dir, "user"), Path.Combine(_dir, "proj") });
        Assert.Contains("CS-SWAGGER-001", rules.DisabledIds);
        Assert.DoesNotContain(rules.Builtin, b => b.Id == "CS-SWAGGER-001");

        // Açıkça "disabled: false" yazan sonraki tanım yeniden açar.
        Write("proj2/on.yaml", "builtin:\n  - id: CS-SWAGGER-001\n    disabled: false\n");
        var again = RuleLoader.Load(new[] { RuleLoader.BuiltInDir, Path.Combine(_dir, "user"), Path.Combine(_dir, "proj"), Path.Combine(_dir, "proj2") });
        Assert.DoesNotContain("CS-SWAGGER-001", again.DisabledIds);
        Assert.Equal("Ekip başlığı", again.TextOf("CS-SWAGGER-001")!.Title);
    }

    [Fact]
    public void PatternRule_MessageReadAsDescription()
    {
        Write("r/p.yaml", "rules:\n  - id: T-1\n    title: T\n    patterns: ['x']\n    message: X\n");
        var rules = RuleLoader.Load(new[] { Path.Combine(_dir, "r") });
        Assert.Equal("X", rules.TextOf("T-1")!.Description);
    }

    [Fact]
    public void Aliases_FamilyOf()
    {
        Write("r/a.yaml", "aliases:\n  CS-AUTH-001: [CS-AUTH-004]\n");
        var rules = RuleLoader.Load(new[] { Path.Combine(_dir, "r") });
        Assert.Equal("CS-AUTH-001", rules.FamilyOf("CS-AUTH-004"));
        Assert.Equal("CS-SQLI-001", rules.FamilyOf("CS-SQLI-001"));
    }

    [Fact]
    public void Digest_ChangesWhenRuleFileChanges()
    {
        var path = Write("r/a.yaml", "aliases:\n  A: [B]\n");
        var dirs = new[] { Path.Combine(_dir, "r") };
        var d1 = RuleLoader.Load(dirs).Digest;
        Assert.Equal(d1, RuleLoader.Load(dirs).Digest);
        File.WriteAllText(path, "aliases:\n  A: [C]\n");
        Assert.NotEqual(d1, RuleLoader.Load(dirs).Digest);
    }

    [Fact]
    public void Caution_ReadForPatternRules()
    {
        var rules = RuleLoader.Load(new[] { RuleLoader.BuiltInDir });
        Assert.False(string.IsNullOrWhiteSpace(rules.TextOf("CS-TLS-001")!.Caution));
        Assert.False(string.IsNullOrWhiteSpace(rules.TextOf("CFG-JWT-001")!.Caution));
        Assert.False(string.IsNullOrWhiteSpace(rules.TextOf("CS-SQLI-001")!.Caution));
        Assert.False(string.IsNullOrWhiteSpace(rules.TextOf("CS-AUTH-QS-001")!.Caution));
    }
}
