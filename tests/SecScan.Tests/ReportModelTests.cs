using SecScan.Core;
using SecScan.Rules;
using SecScan.Triage;

namespace SecScan.Tests;

public sealed class ReportModelTests
{
    private static ProjectInfo P(string id, ProjectRole role, params string[] users) => new()
    {
        Id = id, Name = id, Dir = id, Kind = ProjectKind.Csproj, Role = role, UsingApplications = users.ToList()
    };

    private static Finding F(string project, Severity sev = Severity.Medium, string rule = "R1", string cat = "SAST", int line = 1,
        bool notIn = false) => new()
    {
        RuleId = rule, Title = rule, Severity = sev, Confidence = Confidence.Medium, Category = cat, File = project + "/x.cs",
        Line = line, Message = "m", Project = project, NotInProject = notIn
    };

    private static ReportModel Build(IEnumerable<ProjectInfo> projects, params Finding[] findings)
    {
        var raw = new RawResult();
        raw.Projects.AddRange(projects);
        raw.Findings.AddRange(findings);
        return Triage.Triage.Build(raw, new TriageOptions());
    }

    [Fact]
    public void AppGroups_InAppSection()
    {
        var m = Build(new[] { P("a", ProjectRole.Application, "a") }, F("a"));
        var app = Assert.Single(m.Applications);
        Assert.Single(app.Groups);
        Assert.Empty(m.SharedLibraries);
    }

    [Fact]
    public void LibraryUsedByOneApp_InThatAppSection()
    {
        var m = Build(new[] { P("a", ProjectRole.Application, "a"), P("lib", ProjectRole.Library, "a") }, F("lib"));
        var lib = Assert.Single(Assert.Single(m.Applications).OwnLibraries);
        Assert.Single(lib.Groups);
        Assert.Empty(m.SharedLibraries);
    }

    [Fact]
    public void LibraryUsedByTwoApps_InSharedOnce()
    {
        var m = Build(new[] { P("a", ProjectRole.Application, "a"), P("b", ProjectRole.Application, "b"), P("lib", ProjectRole.Library, "a", "b") }, F("lib"));
        var lib = Assert.Single(m.SharedLibraries);
        Assert.Equal(new[] { "a", "b" }, lib.UsingApplications);
        Assert.Single(lib.Groups);
        Assert.All(m.Applications, a => Assert.Empty(a.OwnLibraries));
    }

    [Fact]
    public void UnusedLibrary_InSharedWithNoUserNote()
    {
        var m = Build(new[] { P("a", ProjectRole.Application, "a"), P("lib", ProjectRole.Library) }, F("lib"));
        var lib = Assert.Single(m.SharedLibraries);
        Assert.Empty(lib.UsingApplications);
    }

    [Fact]
    public void TestProject_InTestSection()
    {
        var m = Build(new[] { P("a", ProjectRole.Application, "a"), P("t", ProjectRole.Test) }, F("t"));
        Assert.Single(Assert.Single(m.TestProjects).Groups);
        Assert.Empty(Assert.Single(m.Applications).Groups);
    }

    [Fact]
    public void Summary_SeparatesOwnAndShared()
    {
        var m = Build(new[]
        {
            P("a", ProjectRole.Application, "a"), P("b", ProjectRole.Application, "b"), P("lib", ProjectRole.Library, "a", "b")
        }, F("a", Severity.High), F("lib", Severity.Critical), F("b", Severity.Low));
        var a = m.Summary.Single(s => s.App == "a");
        Assert.Equal(1, a.Own[Severity.High]);
        Assert.Single(a.Own);
        Assert.Equal(1, a.Shared[Severity.Critical]);
        var b = m.Summary.Single(s => s.App == "b");
        Assert.Equal(1, b.Own[Severity.Low]);
        Assert.Equal(1, b.Shared[Severity.Critical]);
    }

    [Fact]
    public void Top10_TakesHighestTen_Deterministic()
    {
        var findings = Enumerable.Range(0, 15).Select(i => F("a", i < 3 ? Severity.Critical : Severity.Low, rule: "R" + i)).ToArray();
        var projects = new[] { P("a", ProjectRole.Application, "a") };
        var m1 = Build(projects, findings);
        var m2 = Build(projects, findings.Reverse().ToArray());
        Assert.Equal(10, m1.Top10.Count);
        Assert.All(m1.Top10.Take(3), g => Assert.Equal(Severity.Critical, g.Severity));
        Assert.Equal(m1.Top10.Select(g => g.GroupId), m2.Top10.Select(g => g.GroupId));
    }

    [Fact]
    public void NotInProjectFindings_Counted()
    {
        var m = Build(new[] { P("a", ProjectRole.Application, "a") }, F("a", notIn: true), F("a", rule: "R2", notIn: true), F("a", rule: "R3"));
        Assert.Equal(2, m.NotInProjectFindings);
    }

    [Fact]
    public void EveryGroupInExactlyOneSection_NothingLost()
    {
        var projects = new[]
        {
            P("a", ProjectRole.Application, "a"), P("b", ProjectRole.Application, "b"), P("own", ProjectRole.Library, "a"),
            P("sh", ProjectRole.Library, "a", "b"), P("t", ProjectRole.Test), P("orphan", ProjectRole.Library)
        };
        var findings = new[]
        {
            F("a"), F("a", rule: "R2"), F("own"), F("sh"), F("t"), F("orphan"), F("."), F("missing"),
            F("a", rule: "SCA-1", cat: "SCA"), F("lib-gone", rule: "R3", line: 4)
        };
        findings[6] = new Finding { RuleId = "R9", Title = "R9", Severity = Severity.Medium, Category = "DAST", Message = "m" };
        var m = Build(projects, findings);
        var all = m.Applications.SelectMany(a => a.Groups.Concat(a.OwnLibraries.SelectMany(l => l.Groups)))
            .Concat(m.SharedLibraries.SelectMany(l => l.Groups)).Concat(m.TestProjects.SelectMany(t => t.Groups))
            .Concat(m.Packages.Main.Concat(m.Packages.Secondary).Select(p => p.Group)).ToList();
        var expected = Grouping.Build(m.Result.Findings, new Dictionary<string, RuleText>());
        Assert.Equal(expected.Count, all.Count);
        Assert.Equal(all.Count, all.Select(g => g.GroupId).Distinct().Count());
        Assert.Equal(m.Result.Findings.Count, all.Sum(g => g.Items.Sum(i => i.Findings.Count)));
        Assert.Contains(m.Applications, a => a.App.Id == ".");
        Assert.Contains(m.Applications, a => a.App.Id == "missing");
        Assert.Single(m.Packages.Main);
        Assert.Equal(".", m.Applications[^1].App.Id);
    }

    [Fact]
    public void Warnings_AreResultWarnings()
    {
        var raw = new RawResult { Warnings = { "w" } };
        var m = Triage.Triage.Build(raw, new TriageOptions());
        Assert.Same(m.Result.Warnings, m.Warnings);
    }

    [Fact]
    public void Grouping_NullId_Throws()
    {
        var f = F("a");
        Assert.Throws<InvalidOperationException>(() => Grouping.Build(new[] { f }, new Dictionary<string, RuleText>()));
    }
}
