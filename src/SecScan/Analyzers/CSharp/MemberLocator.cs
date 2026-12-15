using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp.Syntax;

namespace SecScan.Analyzers.CSharp;

/// <summary>Bir satırı kapsayan üyeyi "Ad.Alani.Tip.Uye" biçiminde bulur (satır numarasından bağımsız kimlik için).</summary>
public static class MemberLocator
{
    /// <summary>Satır 1 tabanlıdır. Tip dışındaysa null; tip içinde ama üye dışındaysa tipin adı.</summary>
    public static string? MemberAt(SyntaxTree tree, int line)
    {
        var text = tree.GetText();
        if (line < 1 || line > text.Lines.Count) return null;
        var root = tree.GetRoot();
        var textLine = text.Lines[line - 1];
        var pos = textLine.Start;
        while (pos < textLine.End && char.IsWhiteSpace(text[pos])) pos++;
        if (pos >= root.FullSpan.End) pos = Math.Max(root.FullSpan.End - 1, 0);

        // Boş/yorum satırı bir sonraki üyeye ait sayılmasın: Span'i konumu kapsayan en derin düğüm.
        SyntaxNode? node = root;
        while (true)
        {
            var child = node.ChildNodes().FirstOrDefault(c => c.Span.Contains(pos));
            if (child is null) break;
            node = child;
        }
        string? member = null;
        var types = new List<string>();
        var namespaces = new List<string>();
        for (; node is not null; node = node.Parent)
        {
            switch (node)
            {
                case BaseTypeDeclarationSyntax t:
                    types.Add(t.Identifier.Text);
                    break;
                case DelegateDeclarationSyntax d:
                    types.Add(d.Identifier.Text);
                    break;
                case BaseNamespaceDeclarationSyntax ns:
                    namespaces.Add(ns.Name.ToString().Replace(" ", ""));
                    break;
                default:
                    if (member is null && types.Count == 0) member = NameOfMember(node);
                    break;
            }
        }
        if (types.Count == 0) return null;
        types.Reverse();
        namespaces.Reverse();
        var parts = new List<string>(namespaces);
        parts.AddRange(types);
        if (member is not null) parts.Add(member);
        return string.Join('.', parts);
    }

    private static string? NameOfMember(SyntaxNode n) => n switch
    {
        MethodDeclarationSyntax m => m.Identifier.Text,
        ConstructorDeclarationSyntax c => c.Identifier.Text,
        DestructorDeclarationSyntax d => "~" + d.Identifier.Text,
        PropertyDeclarationSyntax p => p.Identifier.Text,
        IndexerDeclarationSyntax => "this[]",
        EventDeclarationSyntax e => e.Identifier.Text,
        EventFieldDeclarationSyntax ef => ef.Declaration.Variables.FirstOrDefault()?.Identifier.Text,
        FieldDeclarationSyntax f => f.Declaration.Variables.FirstOrDefault()?.Identifier.Text,
        OperatorDeclarationSyntax o => "operator " + o.OperatorToken.Text,
        ConversionOperatorDeclarationSyntax co => "operator " + co.Type,
        EnumMemberDeclarationSyntax em => em.Identifier.Text,
        _ => null
    };
}
