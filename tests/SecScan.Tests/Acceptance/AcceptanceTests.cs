using SecScan.Core;
using SecScan.Rules;

namespace SecScan.Tests.Acceptance;

public sealed class AcceptanceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-acc-" + Guid.NewGuid().ToString("N"));

    public AcceptanceTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static Finding F(string rule, string file, Severity sev, string category = "SAST", string message = "m") => new()
    {
        RuleId = rule, Title = rule, Severity = sev, Category = category, File = file, Line = 1, Message = message,
        Project = file.Contains('/') ? file[..file.IndexOf('/')] : null // ProjectIndex'in yazacağı proje kimliği (test için birinci klasör)
    };

    private void Project(string relDir)
    {
        Directory.CreateDirectory(Path.Combine(_dir, relDir));
        File.WriteAllText(Path.Combine(_dir, relDir, Path.GetFileName(relDir) + ".csproj"), "<Project />");
    }

    [Fact]
    public void Measure_MatchesItemByAnyRuleAndGlob()
    {
        var e = Expectations.Parse("""
            source: /x
            items:
              - no: 1
                rules: [CS-A-001, CS-B-001]
                severity: critical
                file: "**/X.cs"
            """);

        var report = AcceptanceMetrics.Measure(e, new[] { F("CS-B-001", "src/X.cs", Severity.High) }, _dir, TimeSpan.Zero);

        var item = Assert.Single(report.Items);
        Assert.True(item.Matched);
        Assert.Equal("CS-B-001", item.MatchedRule);
        Assert.Equal(-1, item.SeverityDelta);
    }

    [Fact]
    public void Measure_GlobMismatch_IsUnmatched()
    {
        var e = Expectations.Parse("""
            source: /x
            items:
              - no: 1
                rules: [CS-B-001]
                file: "**/Y.cs"
            """);

        var report = AcceptanceMetrics.Measure(e, new[] { F("CS-B-001", "src/X.cs", Severity.High) }, _dir, TimeSpan.Zero);

        Assert.False(Assert.Single(report.Items).Matched);
    }

    [Fact]
    public void Measure_UnknownRuleId_IsUnmatchedNotCrash()
    {
        var e = Expectations.Parse("""
            source: /x
            items:
              - no: 7
                rules: [YOK-001]
                severity: high
            """);

        var report = AcceptanceMetrics.Measure(e, new[] { F("CS-B-001", "src/X.cs", Severity.High) }, _dir, TimeSpan.Zero);

        var item = Assert.Single(report.Items);
        Assert.False(item.Matched);
        Assert.Null(item.SeverityDelta);
    }

    [Fact]
    public void Measure_ManualItem_IsPending()
    {
        var e = Expectations.Parse("""
            source: /x
            items:
              - no: 3
                manual: MC-USER-EDIT
            """);

        var report = AcceptanceMetrics.Measure(e, Array.Empty<Finding>(), _dir, TimeSpan.Zero);

        Assert.Equal("bekleniyor", Assert.Single(report.Items).Status);
    }

    [Fact]
    public void Measure_NegativeWithFinding_IsViolation()
    {
        var e = Expectations.Parse("""
            source: /x
            negatives:
              - name: hata sayfası yalnız geliştirmede
                rules: [CS-ERR-002]
                file: "**/Api/Startup.cs"
            """);

        var report = AcceptanceMetrics.Measure(e,
            new[] { F("CS-ERR-002", "src/Api/Startup.cs", Severity.Medium), F("CS-ERR-002", "src/Other/Startup.cs", Severity.Medium) },
            _dir, TimeSpan.Zero);

        Assert.Equal(new[] { "hata sayfası yalnız geliştirmede" }, report.NegativeViolations);
    }

    [Fact]
    public void Measure_CountsCriticalHighCodeGroupsPerProject()
    {
        Project("A");
        Project("B");
        var findings = new[]
        {
            F("R1", "A/x.cs", Severity.High), F("R1", "A/sub/y.cs", Severity.Critical),
            F("R2", "A/x.cs", Severity.Medium),
            F("R1", "B/x.cs", Severity.High), F("R3", "B/appsettings.json", Severity.Critical, "CONFIG"),
            F("SCA-VULN", "A/A.csproj", Severity.Critical, "SCA", "pkg 1.0 (doğrudan bağımlılık) — x"),
            F("R4", "loose.cs", Severity.High)
        };

        var report = AcceptanceMetrics.Measure(new Expectations(), findings, _dir, TimeSpan.Zero);

        Assert.Equal(1, report.CriticalHighCodeGroupsByProject["A"]);
        Assert.Equal(2, report.CriticalHighCodeGroupsByProject["B"]);
        Assert.Equal(1, report.CriticalHighCodeGroupsByProject["(projede yok)"]);
        Assert.Equal(5, report.CodeGroups);
        Assert.Equal(1, report.ScaDirectGroups);
        Assert.Equal(0, report.ScaIndirectGroups);
    }

    private static ProjectInfo Pi(string id, string name, ProjectRole role, params string[] users) => new()
    {
        Id = id, Name = name, Dir = id, Kind = ProjectKind.Csproj, Role = role, UsingApplications = users.ToList()
    };

    private static Finding Card(string project, string rule, Severity sev, string cat = "SAST", int n = 1) => new()
    {
        RuleId = rule, Title = rule, Severity = sev, Confidence = Confidence.Medium, Category = cat, File = project + "/x" + n + ".cs",
        Line = n, Message = "m", Project = project
    };

    private static Triage.ReportModel Model(IEnumerable<ProjectInfo> projects, params Finding[] findings)
    {
        var raw = Raw(findings);
        raw.Projects.AddRange(projects);
        return Triage.Triage.Build(raw, new Triage.TriageOptions());
    }

    [Fact]
    public void Measure_CountsCardsPerApplicationSection()
    {
        var model = Model(
            new[]
            {
                Pi("api", "Api", ProjectRole.Application, "api"), Pi("legacy", "Legacy", ProjectRole.Application, "legacy"),
                Pi("core", "Core", ProjectRole.Library, "api"), Pi("shared", "Shared", ProjectRole.Library, "api", "legacy")
            },
            Card("api", "R1", Severity.High), Card("api", "R1", Severity.Critical, n: 2), // tek kart
            Card("api", "R2", Severity.Medium),                                        // sayılmaz: düşük önem
            Card("core", "R3", Severity.Critical),                                     // Api'nin kendi kütüphanesi: Api'ye sayılır
            Card("shared", "R4", Severity.Critical),                                   // paylaşılan: hiçbir uygulamaya sayılmaz
            Card("api", "SCA-VULN", Severity.Critical, "SCA"),                         // paket kartı: sayılmaz
            Card("legacy", "R5", Severity.High));

        var report = AcceptanceMetrics.Measure(new Expectations(), model, _dir, TimeSpan.Zero);

        Assert.Equal(2, report.CriticalHighCodeCardsByApplication["Api"]);
        Assert.Equal(1, report.CriticalHighCodeCardsByApplication["Legacy"]);
        Assert.Equal(2, report.CriticalHighCodeCardsByApplication.Count);
    }

    [Fact]
    public void Measure_DuplicateApplicationNames_UseReportLabels()
    {
        var model = Model(
            new[] { Pi("a/web", "Web", ProjectRole.Application, "a/web"), Pi("b/web", "Web", ProjectRole.Application, "b/web") },
            Card("a/web", "R1", Severity.High), Card("b/web", "R1", Severity.High));

        var report = AcceptanceMetrics.Measure(new Expectations(), model, _dir, TimeSpan.Zero);

        Assert.Equal(new[] { "Web (a/web)", "Web (b/web)" }, report.CriticalHighCodeCardsByApplication.Keys);
    }

    [Fact]
    public void Markdown_ListsTop10ForReview()
    {
        var model = Model(
            new[] { Pi("api", "Api", ProjectRole.Application, "api") },
            Card("api", "CS-TOP-001", Severity.Critical), Card("api", "CS-LOW-001", Severity.Low));

        var report = AcceptanceMetrics.Measure(new Expectations(), model, _dir, TimeSpan.Zero);
        var md = report.ToMarkdown();

        var first = report.Top10.First();
        Assert.Equal("CS-TOP-001", first.RuleId);
        Assert.Equal("Api", first.Project);
        Assert.False(string.IsNullOrWhiteSpace(first.Title));
        Assert.Contains("Öncelikli 10", md);
        Assert.Contains("CS-TOP-001", md);
        Assert.Contains("| Api |", md);
    }

    [Fact]
    public void Markdown_ContainsItemsAndTotals()
    {
        var e = Expectations.Parse("""
            source: /x
            items:
              - no: 12
                rules: [CS-B-001]
                severity: high
            """);
        var report = AcceptanceMetrics.Measure(e, new[] { F("CS-B-001", "x.cs", Severity.High) }, _dir, TimeSpan.FromSeconds(94));

        var md = report.ToMarkdown();

        Assert.Contains("| 12 |", md);
        Assert.Contains("CS-B-001", md);
        Assert.Contains("94", md);
    }

    [Fact]
    public void RuleDirs_IgnoreUserRules_ExcludesUserDir()
    {
        var dirs = ScanRunner.RuleDirs(new ScanOptions { SourcePath = _dir, IgnoreUserRules = true });

        Assert.DoesNotContain(RuleLoader.UserDir, dirs);
        Assert.Contains(Path.Combine(_dir, ".secscan", "rules"), dirs);
        Assert.Contains(RuleLoader.UserDir, ScanRunner.RuleDirs(new ScanOptions { SourcePath = _dir }));
    }

    private static RawResult Raw(params Finding[] findings)
    {
        var r = new RawResult();
        r.Findings.AddRange(findings);
        return r;
    }

    private static Finding Snip(string rule, string file, int line, Severity sev, string snippet, bool notInProject = false)
    {
        return new Finding
        {
            RuleId = rule, Title = rule, Severity = sev, Category = "SAST", File = file, Line = line, Message = "m",
            Snippet = snippet, NotInProject = notInProject, Project = file[..file.IndexOf('/')]
        };
    }

    [Fact]
    public void RawDiff_ReportsAddedRemovedAndSeverityChanged()
    {
        var before = Raw(
            Snip("R-KEEP", "A/k.cs", 3, Severity.High, "keep()"),
            Snip("R-GONE", "A/g.cs", 5, Severity.High, "gone()"),
            Snip("R-DEMOTE", "A/d.cs", 7, Severity.High, "demote()"));
        var after = Raw(
            Snip("R-KEEP", "A/k.cs", 30, Severity.High, "keep()"),
            Snip("R-NEW", "A/n.cs", 9, Severity.Medium, "fresh()"),
            Snip("R-DEMOTE", "A/d.cs", 7, Severity.High, "demote()", notInProject: true));

        var diff = RawDiff.Compare(before, after);

        var added = Assert.Single(diff.Added);
        Assert.Equal("R-NEW", added.RuleId);
        Assert.Equal("A/n.cs", added.File);
        Assert.Equal(9, added.Line);
        Assert.Equal(Severity.Medium, added.After);
        var removed = Assert.Single(diff.Removed);
        Assert.Equal("R-GONE", removed.RuleId);
        Assert.Equal(Severity.High, removed.Before);
        var changed = Assert.Single(diff.SeverityChanged);
        Assert.Equal("R-DEMOTE", changed.RuleId);
        Assert.Equal(Severity.High, changed.Before);
        Assert.Equal(Severity.Medium, changed.After);

        var md = diff.ToMarkdown();
        Assert.Contains("R-NEW", md);
        Assert.Contains("A/n.cs:9", md);
        Assert.Contains("A/g.cs:5", md);
        Assert.Contains("A/d.cs:7", md);
    }

    [Fact]
    public void RawDiff_IdenticalRaw_Empty()
    {
        var raw = Raw(Snip("R1", "A/x.cs", 1, Severity.High, "x()"), Snip("R2", "A/y.cs", 2, Severity.Low, "y()"));

        var diff = RawDiff.Compare(raw, raw);

        Assert.Empty(diff.Added);
        Assert.Empty(diff.Removed);
        Assert.Empty(diff.SeverityChanged);
    }

    [Fact]
    public void ReadAnySupported_Schema1_LoadsLeniently_StrictStillThrows()
    {
        var path = Path.Combine(_dir, "old.json");
        File.WriteAllText(path, """{ "SchemaVersion": 1, "Source": "s", "Findings": [] }""");

        var raw = RawStore.ReadAnySupported(path);

        Assert.Equal("s", raw.Source);
        Assert.Empty(raw.Projects);
        Assert.Empty(raw.GlobalAuth);
        Assert.Throws<RawSchemaException>(() => RawStore.Read(path));

        File.WriteAllText(path, """{ "SchemaVersion": 0, "Findings": [] }""");
        Assert.Throws<RawSchemaException>(() => RawStore.ReadAnySupported(path));
    }

    [Fact]
    public void WriteAndCompare_BaselineAtRawOutputPath_IsRejected()
    {
        var baseline = Raw(Snip("R-OLD", "A/o.cs", 1, Severity.High, "old()"));
        var dir = Path.Combine(_dir, "raw");
        var path = RawStore.Write(baseline, dir);
        var scan = Raw(Snip("R-NEW", "A/n.cs", 1, Severity.High, "new()"));

        Assert.Throws<InvalidOperationException>(() => AcceptanceRawIo.WriteAndCompare(scan, dir, path));
        Assert.Equal("R-OLD", RawStore.Read(path).Findings.Single().RuleId); // taban çizgisi ezilmedi
    }

    [Fact]
    public void WriteAndCompare_BaselineElsewhere_DiffsAgainstOldContentAndWrites()
    {
        var baselinePath = RawStore.Write(Raw(Snip("R-OLD", "A/o.cs", 1, Severity.High, "old()")), Path.Combine(_dir, "base"));
        var scan = Raw(Snip("R-NEW", "A/n.cs", 1, Severity.High, "new()"));
        var dir = Path.Combine(_dir, "out");

        var diff = AcceptanceRawIo.WriteAndCompare(scan, dir, baselinePath)!;

        Assert.Equal("R-NEW", Assert.Single(diff.Added).RuleId);
        Assert.Equal("R-OLD", Assert.Single(diff.Removed).RuleId);
        Assert.True(File.Exists(Path.Combine(dir, RawStore.FileName)));
    }

    [Fact]
    public void RawDiff_EmptyDiffAndNullFile_RenderSensibly()
    {
        var empty = RawDiff.Compare(Raw(), Raw()).ToMarkdown();
        Assert.Contains("Eklenen: 0", empty);
        Assert.DoesNotContain("###", empty);

        var noFile = new Finding { RuleId = "R-DAST", Title = "t", Severity = Severity.High, Category = "DAST", File = null, Line = 1, Message = "m" };
        var md = RawDiff.Compare(Raw(), Raw(noFile)).ToMarkdown();
        Assert.Contains("R-DAST", md);
        Assert.Contains("(dosya yok):1", md);
    }

    [AcceptanceFact]
    public async Task Acceptance_MeasuresReferenceProject()
    {
        var e = Expectations.Load(Environment.GetEnvironmentVariable(AcceptanceFactAttribute.Variable)!);
        var options = new ScanOptions { SourcePath = e.Source, Sca = true, Offline = false, IgnoreUserRules = true };
        options.ExtraRuleDirs.AddRange(e.RuleDirs);

        var raw = await ScanRunner.ScanAsync(options);
        var diff = AcceptanceRawIo.WriteAndCompare(raw, e.RawOutput, e.CompareWith);
        var model = Triage.Triage.Build(raw, new Triage.TriageOptions { MinSeverity = options.MinSeverity });
        var result = model.Result;
        var md = AcceptanceMetrics.Measure(e, model, e.Source, result.Duration).ToMarkdown();
        if (diff is not null) md += Environment.NewLine + diff.ToMarkdown();

        if (e.Output is not null) File.AppendAllText(e.Output, md + Environment.NewLine);
        Console.WriteLine(md);
    }
}
