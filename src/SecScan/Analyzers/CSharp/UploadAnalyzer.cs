using System.Text.RegularExpressions;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;
using SecScan.Core;
using SecScan.Rules;
using RuleSet = SecScan.Rules.RuleSet;

namespace SecScan.Analyzers.CSharp;

/// <summary>Detects file upload handlers (IFormFile saved to disk) and checks the validation they perform.</summary>
public sealed class UploadAnalyzer
{
    private static readonly Regex ContentInspection = new(
        @"(Signature|MagicNumber|MagicBytes|magic|FileTypeChecker|FileFormatInspector|Image\.(Load|Identify|DetectFormat)|IsValid\w*Content|ReadHeader|Mime(Detective|Sniff))",
        RegexOptions.Compiled);

    private readonly CSharpProject _project;
    private readonly RuleSet _rules;

    public UploadAnalyzer(CSharpProject project, RuleSet rules)
    {
        _project = project;
        _rules = rules;
    }

    public IEnumerable<Finding> Analyze()
    {
        foreach (var (tree, _) in _project.Trees)
        {
            foreach (var method in tree.GetRoot().DescendantNodes().OfType<BaseMethodDeclarationSyntax>())
            {
                var body = (SyntaxNode?)method.Body ?? method.ExpressionBody;
                if (body is null) continue;

                var fileVars = method.ParameterList.Parameters
                    .Where(p => CSharpProject.IsFormFileType(p.Type))
                    .Select(p => p.Identifier.Text)
                    .ToHashSet(StringComparer.Ordinal);
                foreach (var loop in body.DescendantNodes().OfType<ForEachStatementSyntax>())
                    if (loop.Expression is IdentifierNameSyntax id && fileVars.Contains(id.Identifier.Text))
                        fileVars.Add(loop.Identifier.Text);

                var save = body.DescendantNodes().OfType<InvocationExpressionSyntax>().FirstOrDefault(inv =>
                {
                    var name = CSharpProject.InvokedName(inv);
                    if (name is not ("CopyTo" or "CopyToAsync" or "SaveAs" or "SaveAsAsync")) return false;
                    if (inv.Expression is not MemberAccessExpressionSyntax ma) return false;
                    return ma.Expression switch
                    {
                        IdentifierNameSyntax i => fileVars.Contains(i.Identifier.Text),
                        MemberAccessExpressionSyntax m => _project.FormFileMembers.Contains(m.Name.Identifier.Text),
                        _ => false
                    };
                });
                if (save is null) continue;

                var text = body.ToString();
                var invoked = body.DescendantNodes().OfType<InvocationExpressionSyntax>()
                    .Select(CSharpProject.InvokedName).Where(n => n is not null).Select(n => n!).ToList();

                // Validation often lives in a helper (IsAllowedUpload -> HasValidSignature); look two calls deep.
                var visited = new HashSet<string>(StringComparer.Ordinal);
                var frontier = invoked.Distinct().ToList();
                for (var depth = 0; depth < 2 && frontier.Count > 0; depth++)
                {
                    var next = new List<string>();
                    foreach (var name in frontier.Where(visited.Add))
                    {
                        if (!_project.MethodsByName.TryGetValue(name, out var callees)) continue;
                        foreach (var callee in callees.Where(c => c != method))
                        {
                            var cb = (SyntaxNode?)callee.Body ?? callee.ExpressionBody;
                            if (cb is null) continue;
                            text += "\n" + cb;
                            var calleeCalls = cb.DescendantNodes().OfType<InvocationExpressionSyntax>()
                                .Select(CSharpProject.InvokedName).Where(n => n is not null).Select(n => n!).ToList();
                            invoked.AddRange(calleeCalls);
                            next.AddRange(calleeCalls);
                        }
                    }
                    frontier = next.Distinct().ToList();
                }

                var hasValidator = invoked.Any(n => _rules.IsValidator("upload", n));
                var hasExtension = hasValidator || text.Contains("GetExtension(");
                var hasContentType = text.Contains(".ContentType");
                var hasInspection = invoked.Any(n => _rules.IsValidator("upload-content", n)) || ContentInspection.IsMatch(text);

                (string Id, string Title, Severity Sev, string Msg)? f = null;
                if (!hasExtension && !hasContentType)
                    f = ("CS-UPLOAD-001", "Kısıtlanmamış dosya yükleme", Severity.High,
                        "Yüklenen dosya diske yazılıyor ancak bu metotta uzantı/whitelist kontrolü görünmüyor. .aspx/.html/.svg gibi çalıştırılabilir veya XSS içeren dosyalar yüklenebilir.");
                else if (!hasExtension && hasContentType)
                    f = ("CS-UPLOAD-002", "Dosya türü yalnızca Content-Type ile doğrulanıyor", Severity.Medium,
                        "Content-Type başlığı istemci tarafından belirlenir ve kolayca sahtelenir; uzantı kontrolü yok.");
                else if (!hasInspection)
                    f = ("CS-UPLOAD-003", "Dosya içeriği (magic byte) doğrulanmıyor", Severity.Low,
                        "Uzantı/Content-Type kontrolü var ancak dosya içeriği doğrulanmıyor; çift uzantı, polyglot veya yanlış etiketlenmiş içerik whitelist'i atlatabilir.");
                if (f is null || _project.IsSuppressed(save, f.Value.Id)) continue;

                yield return new Finding
                {
                    RuleId = f.Value.Id,
                    Title = f.Value.Title,
                    Severity = f.Value.Sev,
                    Confidence = Confidence.Medium,
                    Category = "SAST",
                    File = _project.PathOf(save),
                    Line = CSharpProject.LineOf(save),
                    Snippet = _project.SnippetOf(save),
                    Message = f.Value.Msg,
                    Remediation = "Uzantıyı whitelist ile doğrulayın, dosya imzasını (magic bytes) kontrol edin, dosya adını sunucuda üretin (Guid), Path.GetFileName ile yol bileşenlerini atın, yükleme klasöründe script çalıştırmayı kapatın ve boyut sınırı koyun.",
                    Cwe = "CWE-434",
                    Owasp = "A04:2021 Insecure Design",
                    References = { "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html" }
                };
            }
        }
    }
}
