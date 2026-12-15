using Microsoft.CodeAnalysis.CSharp;
using SecScan.Analyzers.CSharp;
using SecScan.Core;
using SecScan.Reporting;

namespace SecScan.Tests;

public sealed class MemberLocatorTests
{
    private static string? At(string code, string marker)
    {
        var tree = CSharpSyntaxTree.ParseText(code);
        var line = code.Split('\n').ToList().FindIndex(l => l.Contains(marker)) + 1;
        Assert.True(line > 0);
        return MemberLocator.MemberAt(tree, line);
    }

    [Fact]
    public void MemberAt_Method_IncludesNamespaceAndType()
    {
        var code = "namespace A.B;\nclass C\n{\n    void M()\n    {\n        var x = 1; // HERE\n    }\n}\n";
        Assert.Equal("A.B.C.M", At(code, "HERE"));
    }

    [Fact]
    public void MemberAt_NestedType()
    {
        var code = "namespace A;\nclass Outer\n{\n    class Inner\n    {\n        int P { get { return 1; /* HERE */ } }\n    }\n}\n";
        Assert.Equal("A.Outer.Inner.P", At(code, "HERE"));
    }

    [Fact]
    public void MemberAt_BlockNamespace()
    {
        var code = "namespace A\n{\n    namespace B\n    {\n        class C\n        {\n            C() { var x = 1; /* HERE */ }\n        }\n    }\n}\n";
        Assert.Equal("A.B.C.C", At(code, "HERE"));
    }

    [Fact]
    public void MemberAt_OutsideMembers_ReturnsType()
    {
        var code = "namespace A;\n[Obsolete] // HERE\nclass C\n{\n    void M() { }\n}\n";
        Assert.Equal("A.C", At(code, "HERE"));
        var blank = "namespace A;\nclass C\n{\n\n    void M() { }\n}\n";
        Assert.Equal("A.C", MemberLocator.MemberAt(CSharpSyntaxTree.ParseText(blank), 4));
    }

    [Fact]
    public void MemberAt_OutsideTypes_ReturnsNull()
    {
        var code = "using System; // HERE\nnamespace A;\nclass C { }\n";
        Assert.Null(At(code, "HERE"));
    }

    [Fact]
    public async Task EndpointFinding_HasHttpMethodAndMember()
    {
        var dir = Path.Combine(Path.GetTempPath(), "secscan-ep-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(dir, "Api"));
        try
        {
            File.WriteAllText(Path.Combine(dir, "Api", "Api.csproj"), "<Project/>");
            File.WriteAllText(Path.Combine(dir, "Api", "ItemsController.cs"), """
                using Microsoft.AspNetCore.Mvc;
                namespace Shop.Web;
                public class ItemsController : ControllerBase
                {
                    [HttpGet("list")]
                    public string List() { return "x"; }
                }
                """);
            var result = await ScanRunner.RunAsync(new ScanOptions
            {
                SourcePath = dir, Sca = false, Sast = true, Config = false, Dast = false, IgnoreUserRules = true
            });
            var f = result.Findings.First(x => x.RuleId == "CS-AUTH-001");
            Assert.Equal("GET", f.HttpMethod);
            Assert.Contains("Shop.Web", f.Member);
            Assert.Equal("Shop.Web.ItemsController.List", f.Member);
            Assert.Equal("Api/Api.csproj", f.Project);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void BuildTreeMap_CaseVariantPaths_FirstWins()
    {
        var a = CSharpSyntaxTree.ParseText("class A {}");
        var b = CSharpSyntaxTree.ParseText("class B {}");
        var map = ScanRunner.BuildTreeMap(new List<(Microsoft.CodeAnalysis.SyntaxTree Tree, string RelativePath)> { (a, "Foo.cs"), (b, "foo.cs") });
        Assert.Single(map);
        Assert.Same(a, map["FOO.cs"]);
    }

    [Fact]
    public void Annotate_WithoutSourceFiles_ProjectIsRoot()
    {
        var f = new Finding { RuleId = "X", Title = "t", Severity = Severity.Low, Category = "DAST", Message = "m" };
        var g = new Finding { RuleId = "X", Title = "t", Severity = Severity.Low, Category = "DAST", Message = "m", File = "a/b.cs", Line = 3 };
        ScanRunner.Annotate(new List<Finding> { f, g }, null, null, null);
        Assert.Equal(".", f.Project);
        Assert.Equal(".", g.Project);
        Assert.Null(g.Member);
    }
}
