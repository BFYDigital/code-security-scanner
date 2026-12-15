using SecScan.Rules;
using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;

namespace SecScan.Analyzers.CSharp;

/// <summary>
/// Uygulama başlangıcındaki ortam koşulsuz ayarlar: geliştirici hata sayfası (CS-ERR-002), Swagger (CS-SWAGGER-001),
/// wwwroot dışındaki klasörün statik dosya olarak açılması (CS-STATIC-001). Koşul kapsamı sözdiziminden okunur;
/// <c>#if DEBUG</c> içindeki kod ayrıştırılmadığı için zaten görülmez.
/// </summary>
public sealed class StartupAnalyzer
{
    private static readonly Regex SensitiveFolder = new(@"(?i)upload|log|cache|backup|temp|files", RegexOptions.Compiled);

    private readonly CSharpProject _project;

    public StartupAnalyzer(CSharpProject project) => _project = project;

    public IEnumerable<Finding> Analyze()
    {
        foreach (var (tree, _) in _project.Trees)
        {
            var swaggerReported = false;
            foreach (var inv in tree.GetRoot().DescendantNodes().OfType<InvocationExpressionSyntax>())
            {
                var name = CSharpProject.InvokedName(inv);
                if (name == "UseDeveloperExceptionPage" && !IsEnvironmentGuarded(inv))
                {
                    if (Create(inv, BuiltinRules.ErrDeveloperPage, Severity.Medium, Confidence.High,
                            "UseDeveloperExceptionPage() ortam koşulu olmadan çağrılıyor; üretimde stack trace, kaynak kod parçaları ve sunucu yolları gösterilir.") is { } f) yield return f;
                }
                else if (name is "UseSwagger" or "UseSwaggerUI" && !swaggerReported && !IsEnvironmentGuarded(inv))
                {
                    if (Create(inv, BuiltinRules.SwaggerOpen, Severity.Medium, Confidence.Medium,
                            "Swagger ortam koşulu olmadan açılıyor; API'nin tüm uçları ve modelleri üretimde dışarıya haritalanır.") is { } f)
                    {
                        swaggerReported = true;
                        yield return f;
                    }
                }
                else if (name == "UseStaticFiles" && inv.ArgumentList.Arguments.Count > 0)
                {
                    var args = inv.ArgumentList.ToString();
                    if (!args.Contains("PhysicalFileProvider", StringComparison.Ordinal)) continue;
                    var sensitive = SensitiveFolder.IsMatch(args);
                    if (Create(inv, BuiltinRules.StaticFolder,
                            sensitive ? Severity.Medium : Severity.Low, Confidence.Medium,
                            sensitive
                                ? "Adı yükleme, log, önbellek veya yedek klasörüne benzeyen bir klasör doğrudan URL ile indirilebilir durumda."
                                : "wwwroot dışındaki bir klasör doğrudan URL ile indirilebilir durumda; içine yanlışlıkla konan dosyalar da açılır.") is { } f)
                        yield return f;
                }
            }
        }
    }

    /// <summary>
    /// Çağrı yalnız üretim dışı ortamda çalışan bir dalda mı? then-dalı için koşulun doğru olması, else-dalı için
    /// yanlış olması üretim dışını gerektirmeli (ör. <c>if (env.IsDevelopment())</c> veya <c>if (!env.IsDevelopment()) … else</c>).
    /// </summary>
    private static bool IsEnvironmentGuarded(SyntaxNode node)
    {
        for (var child = node; child.Parent is { } parent; child = parent)
        {
            if (parent is IfStatementSyntax ifs && ifs.Statement == child && ImpliesNonProduction(ifs.Condition, true)) return true;
            if (parent is ElseClauseSyntax { Parent: IfStatementSyntax elseIf } && ImpliesNonProduction(elseIf.Condition, false)) return true;
            if (parent is MemberDeclarationSyntax) break;
        }
        return false;
    }

    /// <summary>Koşul <paramref name="value"/> değerini aldığında ortamın üretim olmadığı kesin mi?</summary>
    private static bool ImpliesNonProduction(ExpressionSyntax e, bool value)
    {
        switch (e)
        {
            case ParenthesizedExpressionSyntax p:
                return ImpliesNonProduction(p.Expression, value);
            case PrefixUnaryExpressionSyntax u when u.IsKind(SyntaxKind.LogicalNotExpression):
                return ImpliesNonProduction(u.Operand, !value);
            case BinaryExpressionSyntax b when b.IsKind(SyntaxKind.LogicalAndExpression):
                // a && b doğruysa ikisi de doğru; yanlışsa en az biri yanlış.
                return value
                    ? ImpliesNonProduction(b.Left, true) || ImpliesNonProduction(b.Right, true)
                    : ImpliesNonProduction(b.Left, false) && ImpliesNonProduction(b.Right, false);
            case BinaryExpressionSyntax b when b.IsKind(SyntaxKind.LogicalOrExpression):
                return value
                    ? ImpliesNonProduction(b.Left, true) && ImpliesNonProduction(b.Right, true)
                    : ImpliesNonProduction(b.Left, false) || ImpliesNonProduction(b.Right, false);
            case InvocationExpressionSyntax inv:
                return EnvironmentCheck(inv) switch
                {
                    EnvCheck.NonProduction => value,
                    EnvCheck.Production => !value,
                    _ => false
                };
            default:
                return false;
        }
    }

    private enum EnvCheck { None, NonProduction, Production }

    private static EnvCheck EnvironmentCheck(InvocationExpressionSyntax inv)
    {
        switch (CSharpProject.InvokedName(inv))
        {
            case "IsDevelopment" or "IsStaging":
                return EnvCheck.NonProduction;
            case "IsProduction":
                return EnvCheck.Production;
            case "IsEnvironment":
                var arg = inv.ArgumentList.Arguments.FirstOrDefault()?.ToString() ?? "";
                return arg.Contains("Production", StringComparison.OrdinalIgnoreCase) ? EnvCheck.Production : EnvCheck.NonProduction;
            default:
                return EnvCheck.None;
        }
    }

    private Finding? Create(InvocationExpressionSyntax inv, string id, Severity sev, Confidence conf, string message)
    {
        if (_project.IsSuppressed(inv, id)) return null;
        return new Finding
        {
            RuleId = id,
            Title = "",
            Severity = sev,
            Confidence = conf,
            Category = "SAST",
            File = _project.PathOf(inv),
            Line = CSharpProject.LineOf(inv),
            Snippet = _project.SnippetOf(inv),
            Message = message
        };
    }
}
