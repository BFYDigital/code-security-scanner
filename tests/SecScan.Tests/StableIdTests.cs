using System.Text.RegularExpressions;
using SecScan.Core;
using SecScan.Triage;

namespace SecScan.Tests;

public sealed class StableIdTests
{
    private static string Family(string ruleId) => ruleId;

    private static Finding Code(int line = 10, string file = "src/Api/X.cs", string project = "src/Api/Api.csproj",
        string member = "Api.X.Run", string snippet = "var q = a + b;", string rule = "SQLI-1", string title = "t") => new()
    {
        RuleId = rule, Title = title, Severity = Severity.High, Category = "SAST", File = file, Line = line,
        Snippet = snippet, Message = "m", Member = member, Project = project
    };

    private static Finding Endpoint(string member, string project = "src/Api/Api.csproj") => new()
    {
        RuleId = "EP-1", Title = "t", Severity = Severity.Medium, Category = "SAST", File = "src/Api/C.cs", Line = 5,
        Message = "m", Member = member, HttpMethod = "GET", Project = project
    };

    private static Finding Sca(string version = "1.0", string project = "src/Api/Api.csproj") => new()
    {
        RuleId = "CVE-1", Title = "t", Severity = Severity.High, Category = "SCA", File = project, Message = "m",
        Project = project, Package = new PackageInfo("nuget", "Newtonsoft.Json", version, true, "GHSA-1")
    };

    private static Finding One(Finding f) { StableIds.Assign(new[] { f }, Family); return f; }

    [Fact]
    public void ItemId_UnchangedWhenLinesInsertedAbove()
    {
        Assert.Equal(One(Code(line: 10)).ItemId, One(Code(line: 25)).ItemId);
    }

    [Fact]
    public void GroupId_UnchangedWhenTitleChanges()
    {
        Assert.Equal(One(Code(title: "a")).GroupId, One(Code(title: "b")).GroupId);
    }

    [Fact]
    public void ScaGroupId_UnchangedWhenVersionChanges()
    {
        var a = One(Sca("1.0")); var b = One(Sca("1.1"));
        Assert.Equal(a.GroupId, b.GroupId);
        Assert.Equal(a.ItemId, b.ItemId);
    }

    [Fact]
    public void ItemId_DiffersForSameNamedControllersInDifferentAreas()
    {
        var a = One(Endpoint("Areas.A.HomeController.Index")); var b = One(Endpoint("Areas.B.HomeController.Index"));
        Assert.Equal(a.GroupId, b.GroupId);
        Assert.NotEqual(a.ItemId, b.ItemId);
    }

    [Fact]
    public void Ids_SameForWindowsAndMacPaths()
    {
        var w = One(Code(file: @"Src\Api\X.cs", project: @"Src\Api\Api.csproj"));
        var m = One(Code(file: "src/api/x.cs", project: "src/api/api.csproj"));
        Assert.Equal(w.GroupId, m.GroupId);
        Assert.Equal(w.ItemId, m.ItemId);
    }

    [Fact]
    public void ItemId_DiffersWhenSnippetDiffers()
    {
        Assert.NotEqual(One(Code(snippet: "var q = a + b;")).ItemId, One(Code(snippet: "var q = a + c;")).ItemId);
    }

    [Fact]
    public void ItemId_IgnoresWhitespaceDifferences()
    {
        Assert.Equal(One(Code(snippet: "a  b")).ItemId, One(Code(snippet: " a b ")).ItemId);
        Assert.Equal(One(Code(snippet: "a\t\tb")).ItemId, One(Code(snippet: "a b")).ItemId);
    }

    [Fact]
    public void ItemId_UsesMaskedSnippet()
    {
        var m1 = SecScan.Analyzers.SecretMasker.Mask("var s = \"Password=hunter2zz\";");
        var m2 = SecScan.Analyzers.SecretMasker.Mask("var s = \"Password=correcthorse\";");
        Assert.DoesNotContain("hunter2zz", m1);
        Assert.DoesNotContain("correcthorse", m2);
        Assert.Equal(m1, m2);
        Assert.Equal(One(Code(snippet: m1)).ItemId, One(Code(snippet: m2)).ItemId);
    }

    private static Finding Config(string file = "config/app.json", string project = "p1/p1.csproj", string snippet = "\"Debug\": true") => new()
    {
        RuleId = "CFG-1", Title = "t", Severity = Severity.Low, Category = "CONFIG", File = file, Line = 3,
        Snippet = snippet, Message = "m", Project = project
    };

    [Fact]
    public void ConfigItemId_IgnoresProject_ButNotFile()
    {
        var a = One(Config(project: "p1/p1.csproj")); var b = One(Config(project: "p2/p2.csproj"));
        Assert.Equal(a.ItemId, b.ItemId);
        Assert.NotEqual(a.GroupId, b.GroupId);
        Assert.NotEqual(a.ItemId, One(Config(file: "config/other.json")).ItemId);
        Assert.NotEqual(a.ItemId, One(Config(snippet: "\"Debug\": false")).ItemId);
    }

    [Fact]
    public void ScaIds_FallBackToRuleId_AndSeparatePackagesAndProjects()
    {
        var withAdv = One(Sca());
        var noAdv = Sca(); noAdv.Package = noAdv.Package! with { AdvisoryId = null };
        One(noAdv);
        Assert.Equal(withAdv.GroupId, noAdv.GroupId);
        Assert.NotEqual(withAdv.ItemId, noAdv.ItemId);
        var noAdv2 = Sca(); noAdv2.Package = noAdv2.Package! with { AdvisoryId = null };
        Assert.Equal(noAdv.ItemId, One(noAdv2).ItemId);
        var otherRule = Sca(); otherRule.Package = otherRule.Package! with { AdvisoryId = null };
        var orf = new Finding { RuleId = "CVE-2", Title = "t", Severity = Severity.High, Category = "SCA", File = otherRule.File, Message = "m", Project = otherRule.Project, Package = otherRule.Package };
        Assert.NotEqual(noAdv.ItemId, One(orf).ItemId);

        var otherPkg = Sca(); otherPkg.Package = otherPkg.Package! with { Name = "Serilog" };
        One(otherPkg);
        Assert.NotEqual(withAdv.GroupId, otherPkg.GroupId);
        Assert.NotEqual(withAdv.ItemId, otherPkg.ItemId);
        var otherProj = One(Sca(project: "src/Web/Web.csproj"));
        Assert.NotEqual(withAdv.GroupId, otherProj.GroupId);
        Assert.NotEqual(withAdv.ItemId, otherProj.ItemId);
    }

    [Fact]
    public void EndpointItemId_DiffersByHttpMethod()
    {
        var get = One(Endpoint("Api.C.Index"));
        var post = Endpoint("Api.C.Index"); post.HttpMethod = "POST"; One(post);
        Assert.Equal(get.GroupId, post.GroupId);
        Assert.NotEqual(get.ItemId, post.ItemId);
    }

    [Fact]
    public void ItemId_SequenceSuffixDoesNotCollideWithSnippetEndingInHashN()
    {
        var plain1 = Code(line: 10, snippet: "x"); var plain2 = Code(line: 20, snippet: "x");
        var tricky = Code(line: 30, snippet: "x#1");
        StableIds.Assign(new[] { plain1, plain2, tricky }, Family);
        Assert.NotEqual(plain2.ItemId, tricky.ItemId);
    }

    [Fact]
    public void ItemId_SameTextTwiceInMember_GetsSequence()
    {
        var late = Code(line: 30); var early = Code(line: 10);
        var list = new List<Finding> { late, early };
        StableIds.Assign(list, Family);
        Assert.NotEqual(early.ItemId, late.ItemId);
        Assert.Equal(One(Code(line: 10)).ItemId, early.ItemId);
        var again = new List<Finding> { Code(line: 30), Code(line: 10) };
        StableIds.Assign(again, Family);
        Assert.Equal(late.ItemId, again[0].ItemId);
        Assert.Equal(early.ItemId, again[1].ItemId);
    }

    [Fact]
    public void Ids_Format()
    {
        var f = One(Code());
        Assert.Matches(new Regex("^G-[0-9a-f]{16}$"), f.GroupId);
        Assert.Matches(new Regex("^I-[0-9a-f]{16}$"), f.ItemId);
        Assert.Equal("SQLI-1", f.RuleFamily);
    }
}
