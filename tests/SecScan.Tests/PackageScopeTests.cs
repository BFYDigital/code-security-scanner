using SecScan.Core;
using SecScan.Sca;

namespace SecScan.Tests;

public sealed class PackageScopeTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-scope-" + Guid.NewGuid().ToString("N"));
    public PackageScopeTests() => Directory.CreateDirectory(_dir);
    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private PackageCollector Collect(params (string Path, string Content)[] files)
    {
        foreach (var (path, content) in files)
        {
            var full = Path.Combine(_dir, path);
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            File.WriteAllText(full, content);
        }
        var c = new PackageCollector();
        c.Collect(new SourceFiles(_dir, Array.Empty<string>()));
        return c;
    }

    private static PackageRef Pkg(PackageCollector c, string name) => c.Packages.Single(p => p.Name == name);

    private const string PkgJson = """{"name":"x","dependencies":{"app-lib":"^1.0.0"},"devDependencies":{"tool-lib":"^2.0.0"}}""";

    [Fact]
    public void LockV3_DevFlag_IndirectIsDev()
    {
        var c = Collect(("package.json", PkgJson), ("package-lock.json", """
{"lockfileVersion":3,"packages":{
 "":{"name":"x"},
 "node_modules/app-lib":{"version":"1.0.0"},
 "node_modules/tool-lib":{"version":"2.0.0","dev":true},
 "node_modules/tool-lib/node_modules/inner-lib":{"version":"3.0.0","dev":true},
 "node_modules/shared-lib":{"version":"4.0.0"}}}
"""));
        Assert.Equal("prod", Pkg(c, "app-lib").Scope);
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
        Assert.Equal("dev", Pkg(c, "inner-lib").Scope);
        Assert.False(Pkg(c, "inner-lib").Direct);
        Assert.Equal("prod", Pkg(c, "shared-lib").Scope);
    }

    [Fact]
    public void LockV3_DevOptional_IsDev()
    {
        var c = Collect(("package.json", PkgJson), ("package-lock.json",
            """{"lockfileVersion":3,"packages":{"":{},"node_modules/opt-lib":{"version":"1.2.3","devOptional":true}}}"""));
        Assert.Equal("dev", Pkg(c, "opt-lib").Scope);
    }

    [Fact]
    public void LockV1_DevFlag_IsDev()
    {
        var c = Collect(("package.json", PkgJson), ("package-lock.json", """
{"lockfileVersion":1,"dependencies":{
 "app-lib":{"version":"1.0.0","dependencies":{"nested-lib":{"version":"1.1.0"}}},
 "tool-lib":{"version":"2.0.0","dev":true,"dependencies":{"inner-lib":{"version":"3.0.0","dev":true}}}}}
"""));
        Assert.Equal("prod", Pkg(c, "app-lib").Scope);
        Assert.Equal("prod", Pkg(c, "nested-lib").Scope);
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
        Assert.Equal("dev", Pkg(c, "inner-lib").Scope);
    }

    [Fact]
    public void Pnpm6_DevFlag()
    {
        var c = Collect(("package.json", PkgJson), ("pnpm-lock.yaml", """
lockfileVersion: '6.0'
packages:
  /app-lib@1.0.0:
    resolution: {integrity: sha512-x}
    dev: false
  /tool-lib@2.0.0:
    resolution: {integrity: sha512-y}
    dev: true
"""));
        Assert.Equal("prod", Pkg(c, "app-lib").Scope);
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
    }

    [Fact]
    public void Pnpm9_GraphWalk_DevOnlyReachable()
    {
        var c = Collect(("package.json", PkgJson), ("pnpm-lock.yaml", """
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      app-lib:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      tool-lib:
        specifier: ^2.0.0
        version: 2.0.0
packages:
  app-lib@1.0.0:
    resolution: {integrity: sha512-x}
  tool-lib@2.0.0:
    resolution: {integrity: sha512-y}
  inner-lib@3.0.0:
    resolution: {integrity: sha512-z}
snapshots:
  app-lib@1.0.0: {}
  tool-lib@2.0.0:
    dependencies:
      inner-lib: 3.0.0
  inner-lib@3.0.0: {}
"""));
        Assert.Equal("prod", Pkg(c, "app-lib").Scope);
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
        Assert.Equal("dev", Pkg(c, "inner-lib").Scope);
        Assert.False(Pkg(c, "inner-lib").Approximate);
    }

    private const string YarnLock = """
# yarn lockfile v1

app-lib@^1.0.0:
  version "1.0.0"
  dependencies:
    shared-lib "^4.0.0"

tool-lib@^2.0.0:
  version "2.0.0"
  dependencies:
    shared-lib "^4.0.0"
    dev-only-lib "^5.0.0"

shared-lib@^4.0.0:
  version "4.0.0"

dev-only-lib@^5.0.0:
  version "5.0.0"
""";

    [Fact]
    public void YarnLock_OnlyDevRoot_IsDev()
    {
        var c = Collect(("package.json", PkgJson), ("yarn.lock", YarnLock));
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
        Assert.Equal("dev", Pkg(c, "dev-only-lib").Scope);
    }

    [Fact]
    public void YarnLock_BothRoots_IsProd()
    {
        var c = Collect(("package.json", PkgJson), ("yarn.lock", YarnLock));
        Assert.Equal("prod", Pkg(c, "app-lib").Scope);
        Assert.Equal("prod", Pkg(c, "shared-lib").Scope);
        Assert.False(Pkg(c, "shared-lib").Approximate);
    }

    [Fact]
    public void YarnLock_ScopedNamesLikeProtocols_EmittedButGitEntryIsGraphNodeOnly()
    {
        var c = Collect(("package.json", """{"dependencies":{"@github/foo":"^1.0.0","@httptoolkit/bar":"^2.0.0","git-dep":"git+https://example.org/x.git#abc"}}"""), ("yarn.lock", """
# yarn lockfile v1

"@github/foo@^1.0.0":
  version "1.0.0"

"@httptoolkit/bar@^2.0.0":
  version "2.0.0"
  dependencies:
    "@gitbeaker/core" "^3.0.0"

"@gitbeaker/core@^3.0.0":
  version "3.0.0"

"git-dep@git+https://example.org/x.git#abc":
  version "0.1.0"
  dependencies:
    shared-lib "^4.0.0"

"http-dep@https://example.org/y.tgz":
  version "0.2.0"

shared-lib@^4.0.0:
  version "4.0.0"
"""));
        Assert.Equal("1.0.0", Pkg(c, "@github/foo").Version);
        Assert.Equal("2.0.0", Pkg(c, "@httptoolkit/bar").Version);
        Assert.Equal("prod", Pkg(c, "@gitbeaker/core").Scope);
        Assert.False(Pkg(c, "@gitbeaker/core").Approximate);
        Assert.DoesNotContain(c.Packages, p => p.Name is "git-dep" or "http-dep");
        // git girdisi paket değil ama grafikte düğüm: bağımlılığı üretim kökünden erişilir.
        Assert.Equal("prod", Pkg(c, "shared-lib").Scope);
        Assert.False(Pkg(c, "shared-lib").Approximate);
    }

    [Fact]
    public void YarnLock_Unreadable_ProdApproximate()
    {
        // package.json okunamıyor: grafik köksüz kalır.
        var c = Collect(("package.json", "{ not json"), ("yarn.lock", YarnLock));
        var p = Pkg(c, "shared-lib");
        Assert.Equal("prod", p.Scope);
        Assert.True(p.Approximate);
    }

    [Fact]
    public void NoLock_DevDependency_IsDev()
    {
        var c = Collect(("package.json", PkgJson));
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
        Assert.Equal("prod", Pkg(c, "app-lib").Scope);
    }

    [Fact]
    public void NuGet_PrivateAssetsAll_IsDev()
    {
        var c = Collect(("App/App.csproj", """
<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
  <PackageReference Include="Runtime.Lib" Version="1.0.0" />
  <PackageReference Include="Analyzer.Lib" Version="2.0.0" PrivateAssets="all" />
  <PackageReference Include="Build.Lib" Version="3.0.0"><PrivateAssets>All</PrivateAssets></PackageReference>
</ItemGroup></Project>
"""));
        Assert.Equal("prod", Pkg(c, "Runtime.Lib").Scope);
        Assert.Equal("dev", Pkg(c, "Analyzer.Lib").Scope);
        Assert.Equal("dev", Pkg(c, "Build.Lib").Scope);
    }

    [Fact]
    public void PackagesConfig_DevelopmentDependency_IsDev()
    {
        var c = Collect(("Legacy/packages.config", """
<?xml version="1.0"?><packages>
<package id="Run.Lib" version="1.0.0" targetFramework="net461" />
<package id="Dev.Lib" version="2.0.0" targetFramework="net461" developmentDependency="true" />
</packages>
"""));
        Assert.Equal("prod", Pkg(c, "Run.Lib").Scope);
        Assert.Equal("dev", Pkg(c, "Dev.Lib").Scope);
    }

    [Fact]
    public void TestProject_AllPackagesTest()
    {
        var c = Collect(
            ("Tests/A.Tests.csproj", """
<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
  <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.0.0" />
  <PackageReference Include="Mock.Lib" Version="1.0.0" />
</ItemGroup></Project>
"""),
            ("Tests/B.csproj", """
<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><IsTestProject>true</IsTestProject></PropertyGroup><ItemGroup>
  <PackageReference Include="Other.Lib" Version="1.0.0" />
</ItemGroup></Project>
"""),
            ("Web/Web.csproj", """<Project><ItemGroup><PackageReference Include="Web.Lib" Version="1.0.0" /></ItemGroup></Project>"""));
        Assert.Equal("test", Pkg(c, "Mock.Lib").Scope);
        Assert.Equal("test", Pkg(c, "Microsoft.NET.Test.Sdk").Scope);
        Assert.Equal("test", Pkg(c, "Other.Lib").Scope);
        Assert.Equal("prod", Pkg(c, "Web.Lib").Scope);
    }

    [Fact]
    public void CentralPackageVersions_StayUnknown()
    {
        var c = Collect(("Directory.Packages.props", """<Project><ItemGroup><PackageVersion Include="Central.Lib" Version="1.0.0" /></ItemGroup></Project>"""));
        Assert.Equal("unknown", Pkg(c, "Central.Lib").Scope);
    }

    [Fact]
    public void YarnLock_ProdRootThroughWorkspaceEntry_TransitiveIsProd()
    {
        var c = Collect(("package.json", """{"dependencies":{"ws-lib":"workspace:*"},"devDependencies":{"tool-lib":"^2.0.0"}}"""), ("yarn.lock", """
__metadata:
  version: 6

"ws-lib@workspace:*":
  version: 0.0.0-use.local
  resolution: "ws-lib@workspace:packages/ws-lib"
  dependencies:
    shared-pkg: ^1.0.0
  languageName: unknown
  linkType: soft

"tool-lib@npm:^2.0.0":
  version: 2.0.0
  dependencies:
    shared-pkg: ^1.0.0

"shared-pkg@npm:^1.0.0":
  version: 1.0.0
"""));
        Assert.Equal("prod", Pkg(c, "shared-pkg").Scope);
        Assert.False(Pkg(c, "shared-pkg").Approximate);
        Assert.DoesNotContain(c.Packages, p => p.Name == "ws-lib");
    }

    [Fact]
    public void YarnLock_Berry_ScopedNameAndMultiSpecifierHeader()
    {
        var c = Collect(("package.json", """{"dependencies":{"@scope/app-lib":"^1.1.0"},"devDependencies":{"tool-lib":"^2.0.0"}}"""), ("yarn.lock", """
__metadata:
  version: 6

"@scope/app-lib@npm:^1.0.0, @scope/app-lib@npm:^1.1.0":
  version: 1.1.0
  resolution: "@scope/app-lib@npm:1.1.0"
  dependencies:
    "@scope/dep-lib": ^2.0.0

"@scope/dep-lib@npm:^2.0.0":
  version: 2.0.0

"tool-lib@npm:^2.0.0":
  version: 2.0.0
"""));
        Assert.Equal("prod", Pkg(c, "@scope/app-lib").Scope);
        Assert.Equal("prod", Pkg(c, "@scope/dep-lib").Scope);
        Assert.False(Pkg(c, "@scope/dep-lib").Approximate);
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
    }

    [Fact]
    public void YarnLock_CyclicGraph_Terminates()
    {
        var c = Collect(("package.json", PkgJson), ("yarn.lock", """
app-lib@^1.0.0:
  version "1.0.0"
  dependencies:
    cyc-b "^1.0.0"

cyc-b@^1.0.0:
  version "1.0.0"
  dependencies:
    app-lib "^1.0.0"

tool-lib@^2.0.0:
  version "2.0.0"
"""));
        Assert.Equal("prod", Pkg(c, "cyc-b").Scope);
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
    }

    [Fact]
    public void Pnpm9_PackageInProdAndDevRoots_IsProd()
    {
        var c = Collect(("package.json", PkgJson), ("pnpm-lock.yaml", """
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      app-lib:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      app-lib:
        specifier: ^1.0.0
        version: 1.0.0
      tool-lib:
        specifier: ^2.0.0
        version: 2.0.0
packages:
  app-lib@1.0.0:
    resolution: {integrity: sha512-x}
  tool-lib@2.0.0:
    resolution: {integrity: sha512-y}
snapshots:
  app-lib@1.0.0: {}
  tool-lib@2.0.0: {}
"""));
        Assert.Equal("prod", Pkg(c, "app-lib").Scope);
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
    }

    [Fact]
    public void Pnpm9_SubImporterProdDep_AlsoReachedFromDev_IsProd()
    {
        var c = Collect(("package.json", PkgJson), ("pnpm-lock.yaml", """
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      app-lib:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      tool-lib:
        specifier: ^2.0.0
        version: 2.0.0
  packages/sub:
    dependencies:
      x-lib:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  app-lib@1.0.0:
    resolution: {integrity: sha512-x}
  tool-lib@2.0.0:
    resolution: {integrity: sha512-y}
  x-lib@1.0.0:
    resolution: {integrity: sha512-z}
snapshots:
  app-lib@1.0.0: {}
  tool-lib@2.0.0:
    dependencies:
      x-lib: 1.0.0
  x-lib@1.0.0: {}
"""));
        Assert.Equal("prod", Pkg(c, "x-lib").Scope);
        Assert.False(Pkg(c, "x-lib").Approximate);
    }

    [Fact]
    public void Pnpm9_AliasEdges_ResolveToRealPackage()
    {
        var c = Collect(("package.json", PkgJson), ("pnpm-lock.yaml", """
lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      app-lib:
        specifier: ^1.0.0
        version: 1.0.0
    devDependencies:
      dev-alias:
        specifier: npm:real-dev@3.0.0
        version: real-dev@3.0.0
      tool-lib:
        specifier: ^2.0.0
        version: 2.0.0
packages:
  app-lib@1.0.0:
    resolution: {integrity: sha512-x}
  tool-lib@2.0.0:
    resolution: {integrity: sha512-y}
  real-dev@3.0.0:
    resolution: {integrity: sha512-r}
  inner-lib@4.0.0:
    resolution: {integrity: sha512-i}
snapshots:
  app-lib@1.0.0: {}
  tool-lib@2.0.0:
    dependencies:
      alias-in: real-dev@3.0.0
  real-dev@3.0.0:
    dependencies:
      inner-lib: 4.0.0
  inner-lib@4.0.0: {}
"""));
        Assert.Equal("dev", Pkg(c, "real-dev").Scope);
        Assert.False(Pkg(c, "real-dev").Approximate);
        Assert.Equal("dev", Pkg(c, "inner-lib").Scope);
        Assert.False(Pkg(c, "inner-lib").Approximate);
    }

    [Fact]
    public void Pnpm6_PackageInProdAndDevRoots_IsProd()
    {
        var c = Collect(("package.json", """{"dependencies":{"both-lib":"^1.0.0"},"devDependencies":{"both-lib":"^1.0.0"}}"""), ("pnpm-lock.yaml", """
lockfileVersion: '6.0'
packages:
  /both-lib@1.0.0:
    resolution: {integrity: sha512-x}
    dev: false
"""));
        Assert.Equal("prod", Pkg(c, "both-lib").Scope);
    }

    [Fact]
    public void LockV2_PacketsAndLegacyDependencies_PacketsWin()
    {
        var c = Collect(("package.json", PkgJson), ("package-lock.json", """
{"lockfileVersion":2,
 "packages":{"":{},"node_modules/tool-lib":{"version":"2.0.0","dev":true}},
 "dependencies":{"tool-lib":{"version":"2.0.0"},"legacy-lib":{"version":"9.0.0"}}}
"""));
        Assert.Equal("dev", Pkg(c, "tool-lib").Scope);
        Assert.DoesNotContain(c.Packages, p => p.Name == "legacy-lib");
    }

    [Theory]
    [InlineData("prod,dev", "prod")]
    [InlineData("dev,unknown", "unknown")]
    [InlineData("dev,test", "dev")]
    [InlineData("test,test", "test")]
    [InlineData("test,unknown,dev", "unknown")]
    [InlineData("test,prod", "prod")]
    public void ScopeMerge_Precedence(string scopes, string expected) =>
        Assert.Equal(expected, PackageScope.Merge(scopes.Split(',')));

    [Fact]
    public void FanOut_SameProjectSeveralRefs_MergesScope()
    {
        var users = new[]
        {
            new PackageRef("npm", "p", "1.0.0", true, "a/package.json", false, "dev"),
            new PackageRef("npm", "p", "1.0.0", false, "a/package.json", false, "prod"),
        };
        var f = ScaScanner.FanOut(users[0], users, u => new Finding
        {
            RuleId = "R", Title = "t", Severity = Severity.High, Category = "SCA", Message = "m",
            Package = new PackageInfo(u.Ecosystem, u.Name, u.Version, u.Direct, "A", u.Scope, u.Approximate)
        }).Single();
        Assert.Equal("prod", f.Package!.Scope);
    }

    [Fact]
    public void CollapseSca_MergesScope()
    {
        Finding F(string file, string scope) => new()
        {
            RuleId = "R", Title = "t", Severity = Severity.High, Category = "SCA", Message = "m", File = file, Project = "a",
            Package = new PackageInfo("npm", "p", "1.0.0", true, "A", scope)
        };
        var list = new List<Finding> { F("a/package.json", "dev"), F("a/yarn.lock", "unknown") };
        ScanRunner.CollapseSca(list);
        Assert.Equal("unknown", Assert.Single(list).Package!.Scope);
    }
}
