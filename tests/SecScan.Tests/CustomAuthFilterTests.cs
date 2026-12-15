using SecScan.Analyzers.CSharp;
using SecScan.Core;

namespace SecScan.Tests;

/// <summary>Projede tanımlı yetki filtreleri uygulama başına çözülür: bir uygulamanın filtresi veya global kaydı diğerini korumaz.</summary>
public sealed class CustomAuthFilterTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-cauth-" + Guid.NewGuid().ToString("N"));

    public CustomAuthFilterTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private const string Rejecting =
        "public class Auth : ActionFilterAttribute { public override void OnActionExecuting(HttpActionContext c) { c.Response = new HttpResponseMessage(HttpStatusCode.Unauthorized); } }";
    private const string Logging =
        "public class Auth : ActionFilterAttribute { public override void OnActionExecuting(HttpActionContext c) { System.Console.WriteLine(c); } }";

    private static string Sdk(params string[] refs) =>
        "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><ItemGroup>" +
        string.Join("", refs.Select(r => $"<ProjectReference Include=\"{r}\" />")) + "</ItemGroup></Project>";

    private static string Ctl(string name, string attribute = "") =>
        $"public class {name}Controller : ApiController {{ [HttpPost] {attribute} public void Add(Model m) {{ }} }}";

    private void Write(string rel, string content)
    {
        var full = Path.Combine(_dir, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
    }

    private void App(string name)
    {
        Write($"{name}/{name}.csproj", Sdk());
        Write($"{name}/Program.cs", "class Program { static void Main() { } }");
    }

    private async Task<RawResult> Scan() => await ScanRunner.ScanAsync(new ScanOptions
    {
        SourcePath = _dir, SourceLabel = "t", Sca = false, Sast = true, Config = false, Dast = false, IgnoreUserRules = true
    });

    private static string AuthOf(RawResult raw, string controller) => raw.Endpoints.Single(e => e.Controller == controller + "Controller").Auth;

    [Fact]
    public async Task AttributeFilter_RecognizedInFullScan()
    {
        App("A");
        Write("A/Auth.cs", Rejecting);
        Write("A/PageController.cs", Ctl("Page", "[Auth]"));
        var raw = await Scan();
        Assert.Equal("filter:Auth", AuthOf(raw, "Page"));
        Assert.DoesNotContain(raw.Findings, f => f.RuleId == "CS-AUTH-001");
    }

    [Fact]
    public async Task FilterFromReferencedLibrary_Recognized()
    {
        Write("A/A.csproj", Sdk("../Lib/Lib.csproj"));
        Write("A/Program.cs", "class Program { static void Main() { } }");
        Write("A/PageController.cs", Ctl("Page", "[Auth]"));
        Write("Lib/Lib.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"></Project>");
        Write("Lib/Auth.cs", "namespace Lib; " + Rejecting);
        Assert.Equal("filter:Auth", AuthOf(await Scan(), "Page"));
    }

    [Fact]
    public async Task SameNamedFilter_JudgedByOwnProject()
    {
        App("A");
        Write("A/Auth.cs", Rejecting);
        Write("A/PageController.cs", Ctl("Page", "[Auth]"));
        App("B");
        Write("B/Auth.cs", Logging);
        Write("B/OrderController.cs", Ctl("Order", "[Auth]"));
        var raw = await Scan();
        Assert.Equal("filter:Auth", AuthOf(raw, "Page"));
        Assert.Equal("anonymous", AuthOf(raw, "Order"));
        Assert.Contains(raw.Findings, f => f.RuleId == "CS-AUTH-001" && f.File == "B/OrderController.cs");
    }

    [Theory]
    [InlineData("config.Filters.Add(new Auth());")]
    [InlineData("config.Filters.Add<Auth>();")]
    public async Task GlobalRegistration_ProtectsOnlyItsOwnApplication(string registration)
    {
        App("A");
        Write("A/Auth.cs", Rejecting);
        Write("A/WebApiConfig.cs", $"public static class WebApiConfig {{ public static void Register(HttpConfiguration config) {{ {registration} }} }}");
        Write("A/PageController.cs", Ctl("Page"));
        App("B");
        Write("B/OrderController.cs", Ctl("Order"));
        var raw = await Scan();
        Assert.Equal("global-policy", AuthOf(raw, "Page"));
        Assert.Equal("anonymous", AuthOf(raw, "Order"));
        Assert.True(raw.GlobalAuth["A/A.csproj"].Protected);
        Assert.Contains("A/WebApiConfig.cs:1", Assert.Single(raw.GlobalAuth["A/A.csproj"].Evidence));
        Assert.False(raw.GlobalAuth["B/B.csproj"].Protected);
    }

    [Fact]
    public async Task GlobalRegistrationOfLoggingFilter_DoesNotProtect()
    {
        App("A");
        Write("A/Auth.cs", Logging);
        Write("A/WebApiConfig.cs", "public static class WebApiConfig { public static void Register(HttpConfiguration config) { config.Filters.Add(new Auth()); } }");
        Write("A/PageController.cs", Ctl("Page"));
        var raw = await Scan();
        Assert.Equal("anonymous", AuthOf(raw, "Page"));
        Assert.False(raw.GlobalAuth["A/A.csproj"].Protected);
    }

    [Fact]
    public async Task CommentedCustomFilter_CriticalOnlyWhereItIsAnAuthFilter()
    {
        App("A");
        Write("A/Auth.cs", Rejecting);
        Write("A/PageController.cs", "//[Auth]\n" + Ctl("Page"));
        App("B");
        Write("B/Auth.cs", Logging);
        Write("B/OrderController.cs", "//[Auth]\n" + Ctl("Order"));
        var raw = await Scan();
        Assert.True(raw.Endpoints.Single(e => e.Controller == "PageController").AuthCommentedOut);
        Assert.False(raw.Endpoints.Single(e => e.Controller == "OrderController").AuthCommentedOut);
    }

    [Fact]
    public async Task PartialFilterClass_PartsAreJudgedTogether()
    {
        App("A");
        Write("A/Auth.cs", "public partial class Auth : ActionFilterAttribute { }");
        Write("A/Auth.Impl.cs", "public partial class Auth { public override void OnActionExecuting(HttpActionContext c) { c.Response = new HttpResponseMessage(HttpStatusCode.Unauthorized); } }");
        Write("A/PageController.cs", Ctl("Page", "[Auth]"));
        Assert.Equal("filter:Auth", AuthOf(await Scan(), "Page"));
    }

    [Fact]
    public async Task AttributeSuffixWins_OverSameNamedPlainClass()
    {
        App("A");
        Write("A/Page.cs", "public class Page { public int Id { get; set; } }");
        Write("A/PageAttribute.cs", Rejecting.Replace("class Auth", "class PageAttribute"));
        Write("A/ItemController.cs", Ctl("Item", "[Page]"));
        Assert.Equal("filter:Page", AuthOf(await Scan(), "Item"));
    }
}
