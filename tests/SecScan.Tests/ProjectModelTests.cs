using SecScan.Analyzers.CSharp;
using SecScan.Core;

namespace SecScan.Tests;

public sealed class ProjectModelTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-gauth-" + Guid.NewGuid().ToString("N"));

    public ProjectModelTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private void Write(string rel, string content)
    {
        var full = Path.Combine(_dir, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
    }

    private static string Sdk(params string[] refs) =>
        "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><ItemGroup>" +
        string.Join("", refs.Select(r => $"<ProjectReference Include=\"{r}\" />")) + "</ItemGroup></Project>";

    private const string CtlTemplate = "using Microsoft.AspNetCore.Mvc; public class __Controller : Controller { public IActionResult Index() => View(); }";

    private static string Ctl(string n) => CtlTemplate.Replace("__", n);

    private (CSharpProject Cs, ProjectIndex Index, IReadOnlyDictionary<string, GlobalAuthInfo> Auth) Run()
    {
        var files = new SourceFiles(_dir, Array.Empty<string>());
        var cs = CSharpProject.Load(files);
        var index = ProjectIndex.Build(files);
        index.ClassifyRoles(cs);
        return (cs, index, GlobalAuthDetector.Detect(cs, index));
    }

    private void TwoApps(string aProgram)
    {
        Write("A/A.csproj", Sdk());
        Write("A/Program.cs", aProgram);
        Write("A/Controllers/HomeController.cs", Ctl("Home"));
        Write("B/B.csproj", Sdk());
        Write("B/Program.cs", "class Program{ static void Main(){} }");
        Write("B/Controllers/OtherController.cs", Ctl("Other"));
    }

    [Fact]
    public void FallbackPolicyInAppA_DoesNotProtectAppB()
    {
        TwoApps("class Program{ void M(O o){ o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build(); } }");
        var (_, _, auth) = Run();
        Assert.True(auth["A/A.csproj"].Protected);
        Assert.Single(auth["A/A.csproj"].Evidence);
        Assert.Matches(@"^A/Program\.cs:1 — FallbackPolicy$", auth["A/A.csproj"].Evidence[0]);
        Assert.False(auth["B/B.csproj"].Protected);
    }

    [Fact]
    public void LibraryHelperCalledByApp_Protects()
    {
        Write("A/A.csproj", Sdk("../Lib/Lib.csproj"));
        Write("A/Program.cs", "class Program{ void M(S services){\n services.AddOurAuth(); } }");
        Write("A/Controllers/HomeController.cs", Ctl("Home"));
        Write("Lib/Lib.csproj", Sdk());
        Write("Lib/Ext.cs", "static class Ext { public static void AddOurAuth(this S s){ s.Configure(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build()); } }");
        var (_, _, auth) = Run();
        Assert.True(auth["A/A.csproj"].Protected);
        Assert.Contains("A/Program.cs:2", auth["A/A.csproj"].Evidence[0]);
    }

    [Fact]
    public void LibraryHelperNotCalled_DoesNotProtect()
    {
        Write("A/A.csproj", Sdk("../Lib/Lib.csproj"));
        Write("A/Program.cs", "class Program{ void M(S services){ services.AddOther(); } }");
        Write("A/Controllers/HomeController.cs", Ctl("Home"));
        Write("Lib/Lib.csproj", Sdk());
        Write("Lib/Ext.cs", "static class Ext { public static void AddOurAuth(this S s){ s.Configure(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build()); } }");
        var (_, _, auth) = Run();
        Assert.False(auth["A/A.csproj"].Protected);
    }

    [Fact]
    public void GlobalFiltersAuthorizeAttribute_ProtectsLegacyApp()
    {
        Write("Site/Web.config", "<configuration/>");
        Write("Site/Controllers/HomeController.cs", Ctl("Home"));
        Write("Site/App_Start/FilterConfig.cs",
            "class FilterConfig { static void RegisterGlobalFilters(GlobalFilterCollection filters){ filters.Add(new AuthorizeAttribute()); } }");
        var (_, _, auth) = Run();
        Assert.True(auth["Site"].Protected);
        Assert.Contains("Site/App_Start/FilterConfig.cs:1", auth["Site"].Evidence[0]);
    }

    [Fact]
    public void CustomGlobalFilter_RecordedNotProtecting()
    {
        Write("A/A.csproj", Sdk());
        Write("A/Program.cs", "class Program{ void M(C config){ config.Filters.Add(new AuthFilter()); } }");
        Write("A/Controllers/HomeController.cs", Ctl("Home"));
        var (_, _, auth) = Run();
        Assert.False(auth["A/A.csproj"].Protected);
        Assert.Contains("AuthFilter", auth["A/A.csproj"].GlobalFilters);
    }

    [Fact]
    public void ControllerInSharedLibrary_ProtectedOnlyIfAllAppsProtected()
    {
        Write("A/A.csproj", Sdk("../Lib/Lib.csproj"));
        Write("A/Program.cs", "class Program{ void M(O o){ o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build(); } }");
        Write("A/Controllers/HomeController.cs", Ctl("Home"));
        Write("B/B.csproj", Sdk("../Lib/Lib.csproj"));
        Write("B/Program.cs", "class Program{ static void Main(){} }");
        Write("B/Controllers/OtherController.cs", Ctl("Other"));
        Write("Lib/Lib.csproj", Sdk());
        Write("Lib/Controllers/SharedController.cs", Ctl("Shared"));
        var (cs, index, auth) = Run();
        var pred = GlobalAuthDetector.Predicate(cs, index, auth);
        Assert.True(pred("A/Controllers/HomeController.cs"));
        Assert.False(pred("B/Controllers/OtherController.cs"));
        Assert.False(pred("Lib/Controllers/SharedController.cs"));

        Write("B/Program.cs", "class Program{ void M(O o){ o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build(); } }");
        var (cs2, index2, auth2) = Run();
        var pred2 = GlobalAuthDetector.Predicate(cs2, index2, auth2);
        Assert.True(pred2("Lib/Controllers/SharedController.cs"));

        var ep = new EndpointAnalyzer(cs2, pred2);
        ep.Run();
        Assert.All(ep.Endpoints, e => Assert.Equal("global-policy", e.Auth));
    }

    private bool AppProtected(string program)
    {
        Write("A/A.csproj", Sdk());
        Write("A/Program.cs", program);
        Write("A/Controllers/HomeController.cs", Ctl("Home"));
        return Run().Auth["A/A.csproj"].Protected;
    }

    [Fact] public void AuthorizeFilterInAddControllers_Protects() =>
        Assert.True(AppProtected("class P{ void M(S s){ s.AddControllers(o => o.Filters.Add(new AuthorizeFilter(pol))); } }"));

    [Fact] public void MapControllersRequireAuthorization_Protects() =>
        Assert.True(AppProtected("class P{ void M(E e){ e.MapControllers().RequireAuthorization(); } }"));

    [Fact] public void GlobalFiltersFiltersAddAuthorize_Protects() =>
        Assert.True(AppProtected("class P{ void M(){ GlobalFilters.Filters.Add(new AuthorizeAttribute()); } }"));

    [Fact] public void CommentedFallbackPolicy_DoesNotProtect() =>
        Assert.False(AppProtected("class P{ void M(O o){\n // o.FallbackPolicy = new AuthorizationPolicyBuilder().Build();\n } }"));

    [Fact] public void FallbackPolicyNull_DoesNotProtect() =>
        Assert.False(AppProtected("class P{ void M(O o){ o.FallbackPolicy = null; } }"));

    [Fact]
    public void GenericConfigureCall_DoesNotMatchNonExtensionConfigure()
    {
        Write("A/A.csproj", Sdk("../Lib/Lib.csproj"));
        Write("A/Program.cs", "class P{ void M(S services){ services.Configure<MyOpts>(c => { }); } }");
        Write("A/Controllers/HomeController.cs", Ctl("Home"));
        Write("Lib/Lib.csproj", Sdk());
        Write("Lib/AuthSetup.cs", "class AuthSetup : IConfigureOptions<AuthorizationOptions> { public void Configure(AuthorizationOptions o) { o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build(); } }");
        Assert.False(Run().Auth["A/A.csproj"].Protected);
    }

    [Fact]
    public void RootFolderApp_ProtectedByOwnFilterConfig()
    {
        Write("Web.config", "<configuration/>");
        Write("Controllers/HomeController.cs", Ctl("Home"));
        Write("App_Start/FilterConfig.cs", "class FilterConfig { static void R(GlobalFilterCollection filters){ filters.Add(new AuthorizeAttribute()); } }");
        var (cs, index, auth) = Run();
        Assert.True(GlobalAuthDetector.Predicate(cs, index, auth)("Controllers/HomeController.cs"));
        var ep = new EndpointAnalyzer(cs, GlobalAuthDetector.Predicate(cs, index, auth));
        ep.Run();
        Assert.Equal("global-policy", ep.Endpoints.Single().Auth);
    }

    [Fact]
    public void LooseController_NotProtectedByOtherApp()
    {
        Write("A/A.csproj", Sdk());
        Write("A/Program.cs", "class P{ void M(O o){ o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build(); } }");
        Write("A/Controllers/HomeController.cs", Ctl("Home"));
        Write("loose/LooseController.cs", Ctl("Loose"));
        var (cs, index, auth) = Run();
        var pred = GlobalAuthDetector.Predicate(cs, index, auth);
        Assert.True(pred("A/Controllers/HomeController.cs"));
        Assert.False(pred("loose/LooseController.cs"));
    }

    private const string AuthBase = "using Microsoft.AspNetCore.Authorization; using Microsoft.AspNetCore.Mvc; [Authorize] public class BaseController : Controller { }";
    private const string PlainBase = "using Microsoft.AspNetCore.Mvc; public class BaseController : Controller { }";
    private static string Child(string n) => $"using Microsoft.AspNetCore.Mvc; public class {n}Controller : BaseController {{ [HttpPost] public IActionResult Save() => Ok(); }}";

    private EndpointAnalyzer RunEndpoints()
    {
        var (cs, index, _) = Run();
        var ep = new EndpointAnalyzer(cs, null, new ClassResolver(cs, index));
        ep.Run();
        return ep;
    }

    [Fact]
    public void SameNamedBaseController_InheritsFromOwnProject()
    {
        Write("A/A.csproj", Sdk());
        Write("A/BaseController.cs", AuthBase);
        Write("A/AController.cs", Child("A"));
        Write("B/B.csproj", Sdk());
        Write("B/BaseController.cs", PlainBase);
        Write("B/BController.cs", Child("B"));
        var ep = RunEndpoints();
        Assert.Equal("authenticated", ep.Endpoints.Single(e => e.Controller == "AController").Auth);
        Assert.Equal("anonymous", ep.Endpoints.Single(e => e.Controller == "BController").Auth);
        Assert.Contains(ep.Findings, f => f.RuleId == "CS-AUTH-001" && f.File?.StartsWith("B/") == true);
        Assert.DoesNotContain(ep.Findings, f => f.RuleId == "CS-AUTH-001" && f.File?.StartsWith("A/") == true);
    }

    [Fact]
    public void AmbiguousBaseInClosure_NoInheritance()
    {
        Write("App/App.csproj", Sdk("../L1/L1.csproj", "../L2/L2.csproj"));
        Write("App/AppController.cs", Child("App"));
        Write("L1/L1.csproj", Sdk());
        Write("L1/BaseController.cs", AuthBase);
        Write("L2/L2.csproj", Sdk());
        Write("L2/BaseController.cs", AuthBase);
        var ep = RunEndpoints();
        Assert.Equal("anonymous", ep.Endpoints.Single().Auth);
        Assert.Contains(ep.Findings, f => f.RuleId == "CS-AUTH-001");
    }

    [Fact]
    public void BaseInReferencedLibrary_Inherited()
    {
        Write("App/App.csproj", Sdk("../Lib/Lib.csproj"));
        Write("App/AppController.cs", Child("App"));
        Write("Lib/Lib.csproj", Sdk());
        Write("Lib/BaseController.cs", AuthBase);
        Write("Other/Other.csproj", Sdk());
        Write("Other/BaseController.cs", PlainBase);
        var ep = RunEndpoints();
        Assert.Equal("authenticated", ep.Endpoints.Single().Auth);
        Assert.DoesNotContain(ep.Findings, f => f.RuleId == "CS-AUTH-001");
    }

    [Fact]
    public void PartialBase_PartsMerged_ChildInherits()
    {
        Write("A/A.csproj", Sdk());
        Write("A/Base1.cs", "using Microsoft.AspNetCore.Authorization; using Microsoft.AspNetCore.Mvc; [Authorize] public partial class BaseController : Controller { }");
        Write("A/Base2.cs", "public partial class BaseController { void X(){} }");
        Write("A/AController.cs", Child("A"));
        var ep = RunEndpoints();
        Assert.Equal("authenticated", ep.Endpoints.Single().Auth);
        Assert.DoesNotContain(ep.Findings, f => f.RuleId == "CS-AUTH-001");
    }

    private const string NsBase = "using Microsoft.AspNetCore.Authorization; using Microsoft.AspNetCore.Mvc; namespace __ { [Authorize] public class BaseController : Controller { } }";

    [Fact]
    public void TwoBasesInDifferentNamespaces_UsingPicksOne()
    {
        Write("A/A.csproj", Sdk());
        Write("A/Base1.cs", NsBase.Replace("__", "One"));
        Write("A/Base2.cs", "using Microsoft.AspNetCore.Mvc; namespace Two { public class BaseController : Controller { } }");
        Write("A/AController.cs", "using One; using Microsoft.AspNetCore.Mvc; namespace Web { public class AController : BaseController { [HttpPost] public IActionResult Save() => Ok(); } }");
        Assert.Equal("authenticated", RunEndpoints().Endpoints.Single().Auth);
    }

    [Fact]
    public void TwoBasesInDifferentNamespaces_NoMatchingUsing_NoInheritance()
    {
        Write("A/A.csproj", Sdk());
        Write("A/Base1.cs", NsBase.Replace("__", "One"));
        Write("A/Base2.cs", NsBase.Replace("__", "Two"));
        Write("A/AController.cs", "using Microsoft.AspNetCore.Mvc; namespace Web { public class AController : BaseController { [HttpPost] public IActionResult Save() => Ok(); } }");
        var ep = RunEndpoints();
        Assert.Equal("anonymous", ep.Endpoints.Single().Auth);
        Assert.Contains(ep.Findings, f => f.RuleId == "CS-AUTH-001");
    }

    [Fact]
    public void CyclicBaseClasses_Terminate()
    {
        Write("A/A.csproj", Sdk());
        Write("A/AController.cs", "using Microsoft.AspNetCore.Mvc; public class AController : BController { [HttpPost] public IActionResult Save() => Ok(); }");
        Write("A/BController.cs", "using Microsoft.AspNetCore.Mvc; public class BController : AController { [HttpPost] public IActionResult Go() => Ok(); }");
        var ep = RunEndpoints();
        Assert.Equal(2, ep.Endpoints.Count);
    }

    private const string UnauthCtl = "using Microsoft.AspNetCore.Mvc; public class __Controller : Controller { [HttpPost] public IActionResult Save() => Ok(); }";

    private void LegacyWithOrphan()
    {
        Write("L/L.csproj", "<Project ToolsVersion=\"15.0\"><ItemGroup><Compile Include=\"InCtl.cs\" /></ItemGroup></Project>");
        Write("L/InCtl.cs", UnauthCtl.Replace("__", "In"));
        Write("L/Old/OutCtl.cs", UnauthCtl.Replace("__", "Out"));
        Write("L/Web.config", "<configuration><system.web><customErrors mode=\"Off\"/></system.web></configuration>");
    }

    private Task<RawResult> ScanAll() => ScanRunner.ScanAsync(new ScanOptions
    {
        SourcePath = _dir, SourceLabel = "t", Sca = false, Sast = true, Config = true, Dast = false, IgnoreUserRules = true
    }, CancellationToken.None);

    [Fact]
    public void NotInProjectFinding_DemotedOneLevel()
    {
        Finding F(Severity s, bool not) => new() { RuleId = "X-1", Title = "t", Severity = s, Category = "SAST", Message = "m" + s, File = "A/X.cs", Line = 1, NotInProject = not };
        var raw = new RawResult { Findings = { F(Severity.Critical, true), F(Severity.Info, true), F(Severity.High, false), F(Severity.Low, true) } };
        var r = SecScan.Triage.Triage.Run(raw, new SecScan.Triage.TriageOptions());
        Assert.Equal(new[] { Severity.High, Severity.Info, Severity.High, Severity.Info }, r.Findings.Select(f => f.Severity).ToArray());
        Assert.Equal(Severity.Critical, raw.Findings[0].Severity); // ham dosya değişmez
        var hidden = SecScan.Triage.Triage.Run(raw, new SecScan.Triage.TriageOptions { MinSeverity = Severity.Critical });
        Assert.Empty(hidden.Findings); // eşik, düşürülmüş önem üzerinden uygulanır
        Assert.Equal(4, hidden.HiddenByMinSeverity.Count);
    }

    [Fact]
    public async Task NotInProject_OnlyForCsFiles()
    {
        LegacyWithOrphan();
        var raw = await ScanAll();
        Assert.Contains(raw.Findings, f => f.File == "L/Old/OutCtl.cs" && f.NotInProject);
        Assert.Contains(raw.Findings, f => f.File == "L/InCtl.cs" && !f.NotInProject);
        var cfg = raw.Findings.Where(f => f.File == "L/Web.config").ToList();
        Assert.NotEmpty(cfg);
        Assert.All(raw.Findings.Where(f => f.File is null || !f.File.EndsWith(".cs")), f => Assert.False(f.NotInProject));
    }

    [Fact]
    public async Task Endpoint_NotInProjectLabelled()
    {
        LegacyWithOrphan();
        var raw = await ScanAll();
        var o = raw.Endpoints.Single(e => e.File == "L/Old/OutCtl.cs");
        var i = raw.Endpoints.Single(e => e.File == "L/InCtl.cs");
        Assert.True(o.NotInProject);
        Assert.False(i.NotInProject);
        Assert.Equal("L/L.csproj", i.Project);
        Assert.Equal("L/L.csproj", o.Project);
    }

    private const string EntryPoint = "class Program{ static void Main(){} }";

    [Fact]
    public void HostWithControllersInReferencedLibrary_IsApplication()
    {
        Write("Host/Host.csproj", Sdk("../Ctl/Ctl.csproj"));
        Write("Host/Program.cs", EntryPoint);
        Write("Host/Startup.cs", "class Startup{ void M(O o){ o.FallbackPolicy = P; } }");
        Write("Ctl/Ctl.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>");
        Write("Ctl/HomeController.cs", Ctl("Home"));
        var (cs, index, auth) = Run();
        Assert.Equal(ProjectRole.Application, index.Projects.Single(p => p.Id == "Host/Host.csproj").Role);
        Assert.Equal(new[] { "Host/Host.csproj" }, index.Projects.Single(p => p.Id == "Ctl/Ctl.csproj").UsingApplications);
        Assert.True(GlobalAuthDetector.Predicate(cs, index, auth)("Ctl/HomeController.cs"));
    }

    [Fact]
    public void ToolReferencingAWebApplication_IsNotApplication()
    {
        Write("Web/Web.csproj", Sdk());
        Write("Web/Program.cs", EntryPoint);
        Write("Web/HomeController.cs", Ctl("Home"));
        Write("Tool/Tool.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><ProjectReference Include=\"../Web/Web.csproj\" /></ItemGroup></Project>");
        Write("Tool/Program.cs", EntryPoint);
        var (_, index, _) = Run();
        Assert.Equal(ProjectRole.Library, index.Projects.Single(p => p.Id == "Tool/Tool.csproj").Role);
        Assert.Equal(new[] { "Web/Web.csproj" }, index.Projects.Single(p => p.Id == "Web/Web.csproj").UsingApplications);
    }
}
