using SecScan.Core;
using SecScan.Rules;
using SecScan.Sca;
using SecScan.Triage;

namespace SecScan.Tests;

public sealed class PackageGroupingTests
{
    private static Finding Sca(string project = "a/a.csproj", string name = "Pkg", string version = "1.0", string advisory = "GHSA-1",
        Severity sev = Severity.High, bool direct = true, string scope = "unknown", string? fix = "2.0", double? epss = null,
        bool kev = false, bool mal = false) => new()
    {
        RuleId = "SCA-VULN", Title = "t", Severity = sev, Category = "SCA", File = project, Project = project, Message = "m",
        Package = new PackageInfo("NuGet", name, version, direct, advisory, scope, false, fix, epss, kev, mal)
    };

    private static PackageSection Place(params Finding[] findings)
    {
        StableIds.Assign(findings, id => id);
        var groups = Grouping.Build(findings, new Dictionary<string, RuleText>());
        return PackageGrouping.Place(groups);
    }

    private static ReportModel Model(params Finding[] findings)
    {
        var raw = new RawResult();
        raw.Findings.AddRange(findings);
        return Triage.Triage.Build(raw, new TriageOptions());
    }

    [Fact]
    public void SamePackageTwoProjects_TwoGroups()
    {
        var s = Place(Sca("a/a.csproj"), Sca("b/b.csproj"));
        Assert.Equal(2, s.Main.Count);
        Assert.Equal(new[] { "a/a.csproj", "b/b.csproj" }, s.Main.Select(p => p.Group.Project).OrderBy(x => x));
    }

    [Fact]
    public void ThreeAdvisoriesOnePackage_OneCard_MaxSeverity()
    {
        var s = Place(Sca(advisory: "A1", sev: Severity.Low), Sca(advisory: "A2", sev: Severity.Critical), Sca(advisory: "A3", sev: Severity.Medium));
        var card = Assert.Single(s.Main);
        Assert.Equal(Severity.Critical, card.Group.Severity);
        Assert.Equal(3, card.Group.PlaceCount);
    }

    [Fact]
    public void RecommendedVersion_ClosesAllAdvisories()
    {
        var s = Place(Sca(advisory: "A1", fix: "2.1.0"), Sca(advisory: "A2", fix: "10.0.1"), Sca(advisory: "A3", fix: "2.9"));
        var card = Assert.Single(s.Main);
        Assert.Equal("10.0.1", card.RecommendedVersion);
        Assert.False(card.RecommendedUnknown);
    }

    [Fact]
    public void RecommendedVersion_UnknownWhenAnyMissing()
    {
        var s = Place(Sca(advisory: "A1", fix: "2.1.0"), Sca(advisory: "A2", fix: null));
        var card = Assert.Single(s.Main);
        Assert.True(card.RecommendedUnknown);
        Assert.Null(card.RecommendedVersion);
    }

    [Fact]
    public void Versions_DistinctAndSortedByVersionComparer()
    {
        var s = Place(Sca(version: "10.0", advisory: "A1"), Sca(version: "9.1", advisory: "A2"), Sca(version: "9.1", advisory: "A3"));
        Assert.Equal(new[] { "9.1", "10.0" }, Assert.Single(s.Main).Versions);
    }

    [Fact]
    public void IndirectPackage_InSecondary()
    {
        var s = Place(Sca(direct: false));
        Assert.Empty(s.Main);
        Assert.False(Assert.Single(s.Secondary).Direct);
    }

    [Fact]
    public void DirectPackage_AnyDirectFindingMakesGroupDirect()
    {
        var s = Place(Sca(advisory: "A1", direct: false), Sca(advisory: "A2", direct: true));
        Assert.True(Assert.Single(s.Main).Direct);
    }

    [Fact]
    public void DevPackage_InSecondary_ButKevEpssMaliciousKeepItMain()
    {
        Assert.Single(Place(Sca(scope: "dev")).Secondary);
        Assert.Single(Place(Sca(scope: "test")).Secondary);
        Assert.Single(Place(Sca(scope: "dev", epss: 0.0999)).Secondary);
    }

    [Fact]
    public void DevPackageWithKev_InMain() => Assert.Single(Place(Sca(scope: "dev", kev: true)).Main);

    [Fact]
    public void DevPackageWithEpss10Percent_InMain() => Assert.Single(Place(Sca(scope: "dev", epss: 0.10)).Main);

    [Fact]
    public void IndirectWithKev_InMain() => Assert.Single(Place(Sca(direct: false, kev: true)).Main);

    [Fact]
    public void MaliciousDevPackage_MainAndCritical()
    {
        var s = Place(Sca(scope: "dev", advisory: "MAL-2024-1", sev: Severity.Critical, mal: true, fix: null));
        var card = Assert.Single(s.Main);
        Assert.Equal(Severity.Critical, card.Group.Severity);
        Assert.Empty(s.Secondary);
    }

    [Fact]
    public void SecondaryHighStillFailsOnHigh()
    {
        var m = Model(Sca(direct: false, sev: Severity.High));
        Assert.Single(m.Packages.Secondary);
        Assert.Equal(Severity.High, m.Packages.Secondary[0].Group.Severity);
        Assert.True(Triage.Triage.FailsOn(m.Result, Severity.High));
    }

    [Fact]
    public void ScopeDevPlusTest_GroupIsDev_AndSecondary()
    {
        var s = Place(Sca(advisory: "A1", scope: "dev"), Sca(advisory: "A2", scope: "test"));
        var card = Assert.Single(s.Secondary);
        Assert.Equal("dev", card.Scope);
        Assert.Empty(s.Main);
    }

    [Fact]
    public void ScopeProdPlusDev_GroupIsProd_AndMain()
    {
        var s = Place(Sca(advisory: "A1", scope: "dev"), Sca(advisory: "A2", scope: "prod"));
        Assert.Equal("prod", Assert.Single(s.Main).Scope);
    }

    [Fact]
    public void Top10_ExcludesSecondaryPackages()
    {
        var m = Model(Sca(name: "Direct", direct: true, sev: Severity.Low), Sca(name: "Indirect", direct: false, sev: Severity.Critical));
        Assert.Single(m.Top10);
        Assert.Equal("Low", m.Top10[0].Severity.ToString());
        Assert.Single(m.Packages.Secondary);
        Assert.Empty(m.Summary);
    }

    [Fact]
    public void FanOut_OneFindingPerProject_FileAndProjectAreManifest()
    {
        var users = new[]
        {
            new PackageRef("NuGet", "Pkg", "1.0", true, "a/a.csproj"),
            new PackageRef("NuGet", "Pkg", "1.0", false, "b/b.csproj"),
            new PackageRef("NuGet", "Pkg", "1.0", false, "b/b.csproj")
        };
        var list = ScaScanner.FanOut(users[0], users, u => new Finding
        {
            RuleId = "SCA-VULN", Title = "t", Severity = Severity.High, Category = "SCA", Message = u.Direct ? "doğrudan" : "geçişli",
            Package = new PackageInfo(u.Ecosystem, u.Name, u.Version, u.Direct, "GHSA-1")
        });
        Assert.Equal(2, list.Count);
        var a = list.Single(f => f.File == "a/a.csproj");
        var b = list.Single(f => f.File == "b/b.csproj");
        Assert.Equal("a/a.csproj", a.Project);
        Assert.Equal("b/b.csproj", b.Project);
        Assert.True(a.Package!.Direct);
        Assert.False(b.Package!.Direct);
        Assert.Equal("doğrudan", a.Message);
        Assert.Equal("geçişli", b.Message);
    }

    [Fact]
    public void FanOut_ProjectKeptByAnnotate()
    {
        var u = new PackageRef("NuGet", "Pkg", "1.0", true, "a/a.csproj");
        var f = ScaScanner.FanOut(u, new[] { u }, x => new Finding { RuleId = "R", Title = "t", Severity = Severity.High, Category = "SCA", Message = "m" }).Single();
        SecScan.Core.ScanRunner.Annotate(new List<Finding> { f }, null, null, null);
        Assert.Equal("a/a.csproj", f.Project);
    }
}

public sealed class PackageProjectMappingTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-pkgmap-" + Guid.NewGuid().ToString("N"));
    public PackageProjectMappingTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private ProjectIndex Index(params string[] files)
    {
        foreach (var f in files)
        {
            var full = Path.Combine(_dir, f);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, f.EndsWith(".json") ? "{}" : "<x/>");
        }
        return ProjectIndex.Build(new SecScan.Core.SourceFiles(_dir, Array.Empty<string>()));
    }

    private static Finding Sca(string file, string name = "jquery", string version = "3.0.0", bool direct = true, string adv = "GHSA-1") => new()
    {
        RuleId = "SCA-VULN", Title = "t", Severity = Severity.High, Category = "SCA", File = file, Project = file,
        Message = direct ? "doğrudan" : "geçişli", Package = new PackageInfo("npm", name, version, direct, adv)
    };

    private List<Finding> Run(ProjectIndex idx, params Finding[] fs)
    {
        var list = fs.ToList();
        ScanRunner.Annotate(list, new SecScan.Core.SourceFiles(_dir, Array.Empty<string>()), null, idx);
        ScanRunner.CollapseSca(list);
        return list;
    }

    [Fact]
    public void ClientJsFiles_SameAdvisory_OneFindingOwnedByCsproj()
    {
        var idx = Index("Web/Web.csproj", "Web/wwwroot/lib/jquery/dist/jquery.js", "Web/wwwroot/lib/jquery/dist/jquery.min.js");
        var r = Run(idx, Sca("Web/wwwroot/lib/jquery/dist/jquery.min.js"), Sca("Web/wwwroot/lib/jquery/dist/jquery.js"));
        var f = Assert.Single(r);
        Assert.Equal("Web/Web.csproj", f.Project);
        Assert.Equal("Web/wwwroot/lib/jquery/dist/jquery.js", f.File);
    }

    [Fact]
    public void CollapsedDirect_IsAnyDirect_MessageFromDirectOne()
    {
        var idx = Index("Web/Web.csproj", "Web/packages.config");
        var r = Run(idx, Sca("Web/Web.csproj", direct: false), Sca("Web/packages.config", direct: true));
        var f = Assert.Single(r);
        Assert.True(f.Package!.Direct);
        Assert.Equal("doğrudan", f.Message);
        Assert.Equal("Web/Web.csproj", f.File);
    }

    [Fact]
    public void DifferentVersionsInOneProject_StaySeparate()
    {
        var idx = Index("Web/Web.csproj");
        Assert.Equal(2, Run(idx, Sca("Web/Web.csproj", version: "1.0"), Sca("Web/Web.csproj", version: "2.0")).Count);
    }

    [Fact]
    public void PackagesConfig_ProjectIsOwningCsproj()
    {
        var idx = Index("Web/Web.csproj", "Web/packages.config");
        Assert.Equal("Web/Web.csproj", Assert.Single(Run(idx, Sca("Web/packages.config"))).Project);
    }

    [Fact]
    public void Npm_FolderWithoutCsproj_ProjectIsFolderProject()
    {
        var idx = Index("Front/package.json", "Front/package-lock.json");
        var expected = idx.OwnerOf("Front/package.json");
        Assert.NotEqual("Front/package.json", expected);
        var r = Run(idx, Sca("Front/package-lock.json"), Sca("Front/package.json"));
        var f = Assert.Single(r);
        Assert.Equal(expected, f.Project);
        Assert.Equal("Front/package-lock.json", f.File);
    }

    [Fact]
    public void MalAdvisory_IsCriticalAndMalicious()
    {
        Assert.Equal((Severity.Critical, true), ScaScanner.ApplyThreat(Severity.Low, "MAL-2024-1", false));
        Assert.Equal((Severity.Critical, false), ScaScanner.ApplyThreat(Severity.Low, "GHSA-1", true));
        Assert.Equal((Severity.Low, false), ScaScanner.ApplyThreat(Severity.Low, "GHSA-1", false));
    }
    [Fact]
    public void PackagelessSca_DifferentRulesSameProject_SeparateGroups()
    {
        Finding Eol(string rule, string file, int line, string snippet) => new()
        {
            RuleId = rule, Title = $"{rule} başlığı", Severity = Severity.High, Category = "SCA", File = file, Line = line,
            Project = "web/web.csproj", Snippet = snippet, Message = "m"
        };
        var a = Eol("SCA-EOL-FRAMEWORK", "web/web.csproj", 1, "net5.0");
        var b = Eol("SCA-EOL-IMAGE-A", "web/Dockerfile", 1, "FROM a:5.0");
        var c = Eol("SCA-EOL-IMAGE-B", "web/Dockerfile", 2, "FROM b:14");
        var d = Eol("SCA-EOL-IMAGE-B", "web/Dockerfile", 3, "FROM b:12");
        StableIds.Assign(new[] { a, b, c, d }, id => id);
        Assert.Equal(3, new[] { a, b, c, d }.Select(f => f.GroupId).Distinct().Count());
        Assert.Equal(c.GroupId, d.GroupId);
        Assert.NotEqual(c.ItemId, d.ItemId);
        Assert.Equal(4, new[] { a, b, c, d }.Select(f => f.ItemId).Distinct().Count());
    }

    [Fact]
    public async Task PackagelessSca_FrameworkAndImagesInOneFolder_SeparateCards()
    {
        var dir = Path.Combine(Path.GetTempPath(), "secscan-eol-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "Web"));
            File.WriteAllText(Path.Combine(dir, "Web", "Web.csproj"),
                "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><PropertyGroup><TargetFramework>net5.0</TargetFramework></PropertyGroup></Project>");
            File.WriteAllText(Path.Combine(dir, "Web", "Dockerfile"), "FROM mcr.microsoft.com/dotnet/aspnet:5.0\nFROM node:14\n");
            var raw = await ScanRunner.ScanAsync(new ScanOptions { SourcePath = dir, Sast = false, Config = false, Sca = true, Offline = true, IgnoreUserRules = true });
            var model = Triage.Triage.Build(raw, new TriageOptions());
            var eol = model.Groups.Where(g => g.Category == "SCA").ToList();
            var rules = raw.Findings.Where(f => f.Category == "SCA").Select(f => f.RuleId).Distinct().OrderBy(x => x, StringComparer.Ordinal).ToList();
            Assert.True(rules.Count >= 3, string.Join(",", rules));
            Assert.Equal(rules, eol.Select(g => g.RuleId).OrderBy(x => x, StringComparer.Ordinal).ToList());
            foreach (var g in eol)
                Assert.All(g.Items.SelectMany(i => i.Findings), f => Assert.Equal(g.RuleId, f.RuleId));
            var top = model.Top10.Where(g => g.Category == "SCA").Select(g => g.RuleId).OrderBy(x => x, StringComparer.Ordinal).ToList();
            Assert.Equal(rules, top);
            // Kart başlığı kendi kaydının başlığı (çatı / imaj adı).
            var cards = model.Packages.Main.Concat(model.Packages.Secondary).ToList();
            Assert.Equal(raw.Findings.Where(f => f.Category == "SCA").Select(f => f.Title).OrderBy(x => x, StringComparer.Ordinal),
                cards.Select(p => SecScan.Reporting.Reporter.Title(p.Group, p)).OrderBy(x => x, StringComparer.Ordinal));
            Assert.Contains(cards, p => SecScan.Reporting.Reporter.Title(p.Group, p).Contains("net5.0"));
            Assert.Contains(cards, p => SecScan.Reporting.Reporter.Title(p.Group, p).Contains("node:14"));
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
