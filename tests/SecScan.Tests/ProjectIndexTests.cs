using SecScan.Analyzers.CSharp;
using SecScan.Core;

namespace SecScan.Tests;

public sealed class ProjectIndexTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-pidx-" + Guid.NewGuid().ToString("N"));

    public ProjectIndexTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private ProjectIndex Index(params string[] files)
    {
        foreach (var f in files)
        {
            var full = Path.Combine(_dir, f);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, f.EndsWith(".json") ? "{}" : "<x/>");
        }
        return ProjectIndex.Build(new SourceFiles(_dir, Array.Empty<string>()));
    }

    [Fact]
    public void OwnerOf_NearestCsproj()
    {
        var idx = Index("Api/Api.csproj", "Api/Controllers/A.cs", "Core/Core.csproj", "Core/Deep/Er/B.cs");
        Assert.Equal("Api/Api.csproj", idx.OwnerOf("Api/Controllers/A.cs"));
        Assert.Equal("Core/Core.csproj", idx.OwnerOf("Core/Deep/Er/B.cs"));
        var api = idx.Projects.Single(p => p.Id == "Api/Api.csproj");
        Assert.Equal("Api", api.Name);
        Assert.Equal("Api", api.Dir);
        Assert.Equal(ProjectKind.Csproj, api.Kind);
    }

    [Fact]
    public void OwnerOf_ClientAppInsideCsprojDir_BelongsToCsproj()
    {
        var idx = Index("Api/Api.csproj", "Api/ClientApp/package.json", "Api/ClientApp/src/a.js");
        Assert.Equal("Api/Api.csproj", idx.OwnerOf("Api/ClientApp/src/a.js"));
    }

    [Fact]
    public void OwnerOf_NoCsproj_UsesWebConfigFolder()
    {
        var idx = Index("Site/Web.config", "Site/Views/a.cshtml", "Spa/package.json", "Spa/src/a.js");
        Assert.Equal("Site", idx.OwnerOf("Site/Views/a.cshtml"));
        Assert.Equal("Spa", idx.OwnerOf("Spa/src/a.js"));
        Assert.Equal(ProjectKind.WebConfig, idx.Projects.Single(p => p.Id == "Site").Kind);
        Assert.Equal("Site", idx.Projects.Single(p => p.Id == "Site").Name);
    }

    [Fact]
    public void OwnerOf_Nothing_IsRoot()
    {
        var idx = Index("Api/Api.csproj", "loose/a.cs");
        Assert.Equal(".", idx.OwnerOf("loose/a.cs"));
    }

    [Fact]
    public void OwnerOf_Null_IsRoot()
    {
        Assert.Equal(".", Index("Api/Api.csproj").OwnerOf(null));
    }

    [Fact]
    public void OwnerOf_BackslashPath_SameAsSlash()
    {
        var idx = Index("Api/Api.csproj", "Api/Controllers/A.cs");
        Assert.Equal(idx.OwnerOf("Api/Controllers/A.cs"), idx.OwnerOf("Api\\Controllers\\A.cs"));
        Assert.Equal("Api/Api.csproj", idx.OwnerOf("Api\\Controllers\\A.cs"));
    }

    private SourceFiles Files => new(_dir, Array.Empty<string>());

    private void Write(string rel, string content)
    {
        var full = Path.Combine(_dir, rel);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        File.WriteAllText(full, content);
    }

    private ProjectIndex Build() => ProjectIndex.Build(Files);

    private static string Sdk(params string[] items) =>
        "<Project Sdk=\"Microsoft.NET.Sdk.Web\"><ItemGroup>" + string.Join("", items) + "</ItemGroup></Project>";

    private static string Legacy(params string[] items) =>
        "<Project xmlns=\"http://schemas.microsoft.com/developer/msbuild/2003\"><ItemGroup>" + string.Join("", items) + "</ItemGroup></Project>";

    private static string PRef(string path) => $"<ProjectReference Include=\"{path}\" />";

    [Fact]
    public void ProjectReference_BackslashAndCase_Resolves()
    {
        Write("Api/Api.csproj", Sdk(PRef("..\\core\\Core.csproj")));
        Write("Core/Core.csproj", Sdk());
        Write("Api/Program.cs", "class P{}");
        var idx = Build();
        var api = idx.Projects.Single(p => p.Id == "Api/Api.csproj");
        Assert.Equal(new[] { "Core/Core.csproj" }, api.References);
        Assert.True(api.SdkStyle);
    }

    [Fact]
    public void ProjectReference_OutsideRoot_Ignored()
    {
        Write("Api/Api.csproj", Sdk(PRef("..\\..\\Other\\Other.csproj"), PRef("..\\Missing\\M.csproj")));
        Assert.Empty(Build().Projects.Single().References);
    }

    private void ChainFixture()
    {
        Write("Api/Api.csproj", Sdk(PRef("../Business/Business.csproj")));
        Write("Business/Business.csproj", Sdk(PRef("../DataAccess/DataAccess.csproj")));
        Write("DataAccess/DataAccess.csproj", Sdk());
        Write("Admin/Admin.csproj", Sdk());
    }

    [Fact]
    public void Closure_IsTransitive()
    {
        ChainFixture();
        var c = Build().Closure("Api/Api.csproj");
        Assert.True(c.SetEquals(new[] { "Api/Api.csproj", "Business/Business.csproj", "DataAccess/DataAccess.csproj" }));
        Assert.DoesNotContain("Admin/Admin.csproj", c);
    }

    [Fact]
    public void Closure_Cycle_Terminates()
    {
        Write("A/A.csproj", Sdk(PRef("../B/B.csproj")));
        Write("B/B.csproj", Sdk(PRef("../A/A.csproj")));
        Assert.Equal(2, Build().Closure("A/A.csproj").Count);
    }

    [Fact]
    public void Roles_ApplicationLibraryTest()
    {
        Write("Api/Api.csproj", Sdk());
        Write("Api/Program.cs", "class Program{}");
        Write("Api/Controllers/HomeController.cs", "class HomeController{}");
        Write("Lib/Lib.csproj", Sdk());
        Write("Lib/Things/FooController.cs", "class FooController{}");
        Write("Tool/Tool.csproj", Sdk());
        Write("Tool/Program.cs", "class Program{}");
        Write("Tests/Tests.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup></Project>");
        Write("Tests2/Tests2.csproj", Sdk("<PackageReference Include=\"Microsoft.NET.Test.Sdk\" Version=\"17\" />"));
        Write("Site/Web.config", "<configuration/>");
        Write("Spa/package.json", "{}");
        var files = Files;
        var idx = ProjectIndex.Build(files);
        idx.ClassifyRoles(CSharpProject.Load(files));
        ProjectRole R(string id) => idx.Projects.Single(p => p.Id == id).Role;
        Assert.Equal(ProjectRole.Application, R("Api/Api.csproj"));
        Assert.Equal(ProjectRole.Library, R("Lib/Lib.csproj"));
        Assert.Equal(ProjectRole.Library, R("Tool/Tool.csproj"));
        Assert.Equal(ProjectRole.Test, R("Tests/Tests.csproj"));
        Assert.Equal(ProjectRole.Test, R("Tests2/Tests2.csproj"));
        Assert.Equal(ProjectRole.Application, R("Site"));
        Assert.Equal(ProjectRole.Application, R("Spa"));
    }

    [Fact]
    public void UsingApplications_ForSharedLibrary()
    {
        ChainFixture();
        Write("Api/Program.cs", "class Program{}");
        Write("Api/Controllers/AController.cs", "class AController{}");
        Write("Admin/Startup.cs", "class Startup{}");
        Write("Admin/Controllers/BController.cs", "class BController{}");
        Write("Admin/Admin.csproj", Sdk(PRef("../DataAccess/DataAccess.csproj")));
        var files = Files;
        var idx = ProjectIndex.Build(files);
        idx.ClassifyRoles(CSharpProject.Load(files));
        List<string> U(string id) => idx.Projects.Single(p => p.Id == id).UsingApplications;
        Assert.Equal(new[] { "Admin/Admin.csproj", "Api/Api.csproj" }, U("DataAccess/DataAccess.csproj").OrderBy(x => x));
        Assert.Equal(new[] { "Api/Api.csproj" }, U("Business/Business.csproj"));
        Assert.Equal(new[] { "Api/Api.csproj" }, U("Api/Api.csproj"));
    }

    [Fact]
    public void LegacyCsproj_FileNotIncluded_IsNotInProject()
    {
        Write("Old/Old.csproj", Legacy("<Compile Include=\"A.cs\" />"));
        Write("Old/A.cs", "class A{}");
        Write("Old/B.cs", "class B{}");
        var idx = Build();
        Assert.True(idx.IsInProject("Old/A.cs"));
        Assert.False(idx.IsInProject("Old/B.cs"));
        Assert.Equal("Old/Old.csproj", idx.OwnerOf("Old/B.cs"));
        Assert.Equal(1, idx.Projects.Single().NotInProjectFiles);
    }

    [Fact]
    public void LegacyCsproj_WildcardInclude_AllInProject()
    {
        Write("Old/Old.csproj", Legacy("<Compile Include=\"**\\*.cs\" />"));
        Write("Old/A.cs", "class A{}");
        Write("Old/Sub/Deep/B.cs", "class B{}");
        var idx = Build();
        Assert.True(idx.IsInProject("Old/A.cs"));
        Assert.True(idx.IsInProject("Old/Sub/Deep/B.cs"));
        Assert.Equal(0, idx.Projects.Single().NotInProjectFiles);
    }

    [Fact]
    public void SdkCsproj_CompileRemove_IsNotInProject()
    {
        Write("Web/Web.csproj", Sdk("<Compile Remove=\"Legacy\\**\\*.cs\" />"));
        Write("Web/A.cs", "class A{}");
        Write("Web/Legacy/Old/B.cs", "class B{}");
        var idx = Build();
        Assert.True(idx.IsInProject("Web/A.cs"));
        Assert.False(idx.IsInProject("Web/Legacy/Old/B.cs"));
    }

    [Fact]
    public void NonCsFile_AlwaysInProject()
    {
        Write("Old/Old.csproj", Legacy());
        Write("Old/a.cshtml", "x");
        Assert.True(Build().IsInProject("Old/a.cshtml"));
    }

    [Fact]
    public void LinkedFile_BelongsToLinkingProjects()
    {
        Write("Shared/X.cs", "class X{}");
        Write("Old1/Old1.csproj", Legacy("<Compile Include=\"..\\Shared\\X.cs\"><Link>X.cs</Link></Compile>"));
        Write("Old2/Old2.csproj", Legacy("<Compile Include=\"..\\Shared\\X.cs\"><Link>X.cs</Link></Compile>"));
        var idx = Build();
        Assert.Equal(new[] { "Old1/Old1.csproj", "Old2/Old2.csproj" }, idx.ProjectsOf("Shared/X.cs"));
        Assert.Equal("Old1/Old1.csproj", idx.OwnerOf("Shared/X.cs"));
        Assert.True(idx.IsInProject("Shared/X.cs"));
        Assert.Equal(new[] { "Shared/X.cs" }, idx.Projects.Single(p => p.Id == "Old1/Old1.csproj").LinkedFiles);
    }

    [Fact]
    public void BrokenCsproj_FallsBackWithoutCrash()
    {
        Write("Bad/Bad.csproj", "<Project><oops");
        Write("Bad/A.cs", "class A{}");
        Write("Odd/Odd.csproj", "<Other/>");
        Write("Odd/B.cs", "class B{}");
        var lines = new List<string>();
        var old = Log.Sink;
        Log.Sink = lines.Add;
        ProjectIndex idx;
        try { idx = Build(); }
        finally { Log.Sink = old; }
        Assert.Equal("Bad/Bad.csproj", idx.OwnerOf("Bad/A.cs"));
        Assert.True(idx.IsInProject("Bad/A.cs"));
        Assert.True(idx.IsInProject("Odd/B.cs"));
        Assert.All(idx.Projects, p => Assert.Empty(p.References));
        Assert.Contains(lines, l => l.Contains("Bad/Bad.csproj"));
        Assert.Contains(lines, l => l.Contains("Odd/Odd.csproj"));
    }

    [Fact]
    public void ImportSdk_IsSdkStyle()
    {
        Write("Web/Web.csproj", "<Project><Import Project=\"Sdk.props\" Sdk=\"Microsoft.NET.Sdk\" /><Import Project=\"Sdk.targets\" Sdk=\"Microsoft.NET.Sdk\" /></Project>");
        Write("Web/A.cs", "class A{}");
        var idx = Build();
        Assert.True(idx.Projects.Single().SdkStyle);
        Assert.True(idx.IsInProject("Web/A.cs"));
    }

    [Fact]
    public void FolderProjects_NotCreatedUnderCsproj()
    {
        Write("Mvc/Mvc.csproj", Legacy());
        Write("Mvc/Web.config", "<configuration/>");
        Write("Mvc/Views/Web.config", "<configuration/>");
        Write("Api/Api.csproj", Sdk());
        Write("Api/ClientApp/package.json", "{}");
        Write("Spa/package.json", "{}");
        var ids = Build().Projects.Select(p => p.Id).OrderBy(x => x).ToArray();
        Assert.Equal(new[] { "Api/Api.csproj", "Mvc/Mvc.csproj", "Spa" }, ids);
    }

    [Fact]
    public void Build_ManyExplicitIncludes_IsFast()
    {
        for (var p = 0; p < 20; p++)
        {
            var items = Enumerable.Range(0, 1000).Select(i => $"<Compile Include=\"Sub\\F{i}.cs\" />").ToArray();
            Write($"P{p}/P{p}.csproj", Legacy(items));
            for (var i = 0; i < 1000; i++) Write($"P{p}/Sub/F{i}.cs", "class C{}");
        }
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var idx = Build();
        sw.Stop();
        Assert.True(idx.IsInProject("P3/Sub/F10.cs"));
        Assert.True(sw.ElapsedMilliseconds < 3000, $"Build {sw.ElapsedMilliseconds} ms");
    }

    [Fact]
    public void Files_AreInStableOrder()
    {
        foreach (var f in new[] { "b/z.cs", "b/a.cs", "a/c.cs", "ab/d.cs", "B.cs", "a.cs" }) Write(f, "");
        var files = new SourceFiles(_dir, Array.Empty<string>());
        // Göreli '/' yoluna göre: Windows ve macOS'ta aynı sıra.
        Assert.Equal(new[] { "B.cs", "a.cs", "a/c.cs", "ab/d.cs", "b/a.cs", "b/z.cs" }, files.Files.Select(files.Relative));
    }

    [Fact]
    public void TwoCsprojsInOneFolder_FileCompiledByEither_IsInProject()
    {
        Write("App/App.csproj", Sdk("<Compile Remove=\"New/**\" />"));
        Write("App/App2.csproj", Sdk("<Compile Remove=\"Old/**\" /><ProjectReference Include=\"../Core/Core.csproj\" />"));
        Write("Core/Core.csproj", Sdk(""));
        Write("App/New/A.cs", "class A{}");
        Write("App/Old/B.cs", "class B{}");
        Write("App/Program.cs", "class Program{}");
        var idx = ProjectIndex.Build(new SourceFiles(_dir, Array.Empty<string>()));
        Assert.True(idx.IsInProject("App/New/A.cs"));
        Assert.True(idx.IsInProject("App/Old/B.cs"));
        // Klasör tek proje olarak kalır; ikinci csproj'un referansları da sayılır.
        var app = Assert.Single(idx.Projects, p => p.Dir == "App");
        Assert.Equal("App/App.csproj", app.Id);
        Assert.Equal(new[] { "Core/Core.csproj" }, app.References);
    }

    [Fact]
    public void TwoCsprojsInOneFolder_FileRemovedFromBoth_IsNotInProject()
    {
        Write("App/App.csproj", Sdk("<Compile Remove=\"Old/**\" />"));
        Write("App/App2.csproj", Sdk("<Compile Remove=\"Old/**\" />"));
        Write("App/Old/B.cs", "class B{}");
        Assert.False(ProjectIndex.Build(new SourceFiles(_dir, Array.Empty<string>())).IsInProject("App/Old/B.cs"));
    }

    [Fact]
    public void ReferenceToSecondCsprojInFolder_ResolvesToFolderProject()
    {
        Write("App/App.csproj", Sdk(""));
        Write("App/App2.csproj", Sdk(""));
        Write("Web/Web.csproj", Sdk("<ProjectReference Include=\"../App/App2.csproj\" />"));
        var idx = ProjectIndex.Build(new SourceFiles(_dir, Array.Empty<string>()));
        Assert.Equal(new[] { "App/App.csproj" }, idx.Projects.Single(p => p.Dir == "Web").References);
    }

    [Theory]
    [InlineData("<ItemGroup><Compile Remove=\"Win/**\" Condition=\"'$(OS)' != 'Windows_NT'\" /></ItemGroup>", true)]
    [InlineData("<ItemGroup Condition=\"'$(Configuration)' == 'Debug'\"><Compile Remove=\"Win/**\" /></ItemGroup>", true)]
    [InlineData("<Choose><When Condition=\"'$(X)' == '1'\"><ItemGroup><Compile Remove=\"Win/**\" /></ItemGroup></When></Choose>", true)]
    [InlineData("<PropertyGroup Condition=\"'$(X)' == '1'\"><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup>", true)]
    [InlineData("<ItemGroup><Compile Remove=\"Win/**\" /></ItemGroup>", false)]
    [InlineData("<PropertyGroup><EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup>", false)]
    public void ConditionalExclusion_DoesNotTakeFileOutOfProject(string body, bool inProject)
    {
        Write("App/App.csproj", "<Project Sdk=\"Microsoft.NET.Sdk\">" + body + "</Project>");
        Write("App/Win/A.cs", "class A{}");
        Assert.Equal(inProject, ProjectIndex.Build(new SourceFiles(_dir, Array.Empty<string>())).IsInProject("App/Win/A.cs"));
    }
}
