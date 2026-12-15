using SecScan.Core;
using SecScan.Rules;
using SecScan.Triage;

namespace SecScan.Tests;

public sealed class GroupingTests
{
    private static readonly IReadOnlyDictionary<string, RuleText> NoRules = new Dictionary<string, RuleText>();

    private static Finding F(string rule, string? project, string? file, int line, Severity sev = Severity.Medium,
        string group = "G-1", string item = "I-1", string? detail = null, string snippet = "s", Confidence conf = Confidence.Medium) => new()
    {
        RuleId = rule, Title = rule, Severity = sev, Confidence = conf, Category = "SAST", File = file, Line = line,
        Snippet = snippet, Message = detail ?? "m", Detail = detail, Project = project, GroupId = group, ItemId = item, RuleFamily = rule
    };

    [Fact]
    public void SameRuleSameProject_OneGroup()
    {
        var g = Grouping.Build(new[]
        {
            F("R1", "a", "a/x.cs", 1, group: "G-A", item: "I-1"),
            F("R1", "a", "a/y.cs", 2, group: "G-A", item: "I-2")
        }, NoRules);
        var group = Assert.Single(g);
        Assert.Equal(2, group.PlaceCount);
        Assert.Equal(2, group.FileCount);
        Assert.Equal("a", group.Project);
    }

    [Fact]
    public void SameRuleDifferentProjects_TwoGroups()
    {
        var g = Grouping.Build(new[]
        {
            F("R1", "a", "a/x.cs", 1, group: "G-A"),
            F("R1", "b", "b/x.cs", 1, group: "G-B")
        }, NoRules);
        Assert.Equal(2, g.Count);
    }

    [Fact]
    public void SameItemFromTwoEndpoints_OneItemWithTwoDetails()
    {
        var g = Grouping.Build(new[]
        {
            F("R1", "a", "a/x.cs", 5, Severity.Medium, item: "I-9", detail: "GET /b"),
            F("R1", "a", "a/x.cs", 5, Severity.High, item: "I-9", detail: "GET /a"),
            F("R1", "a", "a/x.cs", 5, Severity.High, item: "I-9", detail: "GET /a")
        }, NoRules);
        var item = Assert.Single(Assert.Single(g).Items);
        Assert.Equal(Severity.High, item.Severity);
        Assert.Equal(new[] { "GET /a", "GET /b" }, item.Details);
        Assert.Equal(3, item.Findings.Count);
    }

    [Fact]
    public void Distribution_CountsItems()
    {
        var list = new List<Finding>
        {
            F("R1", "a", "a/h1.cs", 1, Severity.High, item: "I-h1"),
            F("R1", "a", "a/h2.cs", 1, Severity.High, item: "I-h2")
        };
        for (var i = 0; i < 4; i++) list.Add(F("R1", "a", $"a/m{i}.cs", 1, Severity.Medium, item: "I-m" + i));
        list.Add(F("R1", "a", "a/h1.cs", 1, Severity.High, item: "I-h1", detail: "other"));
        var group = Assert.Single(Grouping.Build(list, NoRules));
        Assert.Equal(Severity.High, group.Severity);
        Assert.Equal(2, group.Distribution[Severity.High]);
        Assert.Equal(4, group.Distribution[Severity.Medium]);
        Assert.Equal(6, group.PlaceCount);
    }

    [Fact]
    public void Group_FindingWithoutFile_GoesToRootProject()
    {
        var group = Assert.Single(Grouping.Build(new[] { F("DAST-1", null, null, 0, group: "G-D") }, NoRules));
        Assert.Equal(".", group.Project);
        Assert.Equal(0, group.FileCount);
        Assert.Single(group.Items);
    }

    [Fact]
    public void Text_FromRulesOrRuleIdFallback()
    {
        var rules = new Dictionary<string, RuleText> { ["R1"] = new("R1", "Baslik", "Acik", null, null, null, null, null, new(), "R1") };
        var g = Grouping.Build(new[] { F("R1", "a", "a/x.cs", 1, group: "G-A"), F("R2", "a", "a/x.cs", 1, group: "G-B", item: "I-2") }, rules);
        Assert.Equal("Baslik", g.Single(x => x.RuleId == "R1").Text.Title);
        Assert.Equal("R2", g.Single(x => x.RuleId == "R2").Text.Title);
    }

    [Fact]
    public void Ordering_IsDeterministic()
    {
        var input = new List<Finding>
        {
            F("R1", "a", "a/z.cs", 3, Severity.Medium, group: "G-3", item: "I-1"),
            F("R2", "a", "a/b.cs", 9, Severity.High, group: "G-2", item: "I-2", conf: Confidence.Low),
            F("R3", "a", "a/b.cs", 2, Severity.High, group: "G-1", item: "I-3", conf: Confidence.High),
            F("R3", "a", "a/a.cs", 7, Severity.High, group: "G-1", item: "I-4", conf: Confidence.High),
            F("R3", "a", "a/b.cs", 1, Severity.Critical, group: "G-1", item: "I-5", conf: Confidence.High)
        };
        var a = Grouping.Build(input, NoRules);
        var b = Grouping.Build(Enumerable.Reverse(input).ToList(), NoRules);
        Assert.Equal(new[] { "G-1", "G-2", "G-3" }, a.Select(x => x.GroupId));
        Assert.Equal(a.Select(x => x.GroupId), b.Select(x => x.GroupId));
        Assert.Equal(new[] { "I-5", "I-4", "I-3" }, a[0].Items.Select(x => x.ItemId));
        Assert.Equal(a[0].Items.Select(x => x.ItemId), b[0].Items.Select(x => x.ItemId));
    }
}
