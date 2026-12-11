using SecScan.Analyzers.CSharp;
using SecScan.Core;

namespace SecScan.Tests;

public sealed class UsageAnalyzerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-ua-" + Guid.NewGuid().ToString("N"));

    public UsageAnalyzerTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private const string Code = """
        public static class FileHelper
        {
            public static async Task<string> UploadImageFromForm(IFormFile f)   // nobody calls it
            {
                await f.CopyToAsync(fs);
                return Helper2();
            }
            private static string Helper2() => "x";                             // only called from dead code
            public static string UsedHelper() => "y";
            public static string FromView() => "v";
            public static string ByReflection() => "r";
            static void A() => B();                                              // dead cycle
            static void B() => A();
            public static void Page_Load() { }                                   // event handler name
        }

        public class HomeController : Controller
        {
            public IActionResult Index() { FileHelper.UsedHelper(); return View(); }  // action = entry point
            private string Typo = typeof(FileHelper).GetMethod("ByReflection").Name;
        }

        public class Worker : BackgroundService
        {
            public Task StartWork() => Task.CompletedTask;                       // may implement external interface
        }
        """;

    private (CSharpProject, SourceFiles) Load()
    {
        File.WriteAllText(Path.Combine(_dir, "Code.cs"), Code);
        File.WriteAllText(Path.Combine(_dir, "Index.cshtml"), "@FileHelper.FromView()");
        var files = new SourceFiles(_dir, Array.Empty<string>());
        return (CSharpProject.Load(files), files);
    }

    [Fact]
    public void DeadMethods_AreUnreachableFromEntryPointsViewsAndStrings()
    {
        var (project, files) = Load();
        var dead = UsageAnalyzer.DeadMethods(project, files).Select(m => m.Identifier.Text).ToHashSet();

        Assert.Equal(new HashSet<string> { "UploadImageFromForm", "Helper2", "A", "B" }, dead);
    }

    [Fact]
    public void MarkUnused_TagsFindingInsideDeadMethod_KeepsSeverity()
    {
        var (project, files) = Load();
        var line = Code.Split('\n').Select((l, i) => (l, i)).First(x => x.l.Contains("CopyToAsync")).i + 1;
        var inDead = new Finding { RuleId = "R", Title = "t", Severity = Severity.High, Category = "SAST", Message = "m", File = "Code.cs", Line = line };
        var inLive = new Finding { RuleId = "R", Title = "t", Severity = Severity.High, Category = "SAST", Message = "m", File = "Code.cs", Line = line + 5 };

        Assert.Equal(1, UsageAnalyzer.MarkUnused(project, files, new[] { inDead, inLive }));
        Assert.True(inDead.Unused);
        Assert.Equal("FileHelper.UploadImageFromForm", inDead.UnusedMember);
        Assert.Equal(Severity.High, inDead.Severity);
        Assert.Contains(UsageAnalyzer.Tag, inDead.Tags);
        Assert.False(inLive.Unused);
    }
}
