using System.Text.RegularExpressions;

namespace SecScan.Core;

/// <summary>Enumerates project files once and serves them (with cached text) to analyzers.</summary>
public sealed class SourceFiles
{
    private static readonly string[] DefaultExcludes =
    {
        "**/bin/**", "**/obj/**", "**/node_modules/**", "**/.git/**", "**/.vs/**",
        "**/packages/**", "**/wwwroot/lib/**", "**/*.min.js", "**/Migrations/*.Designer.cs",
        "**/secscan-report/**", "**/TestResults/**"
    };

    private static readonly HashSet<string> TextExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".cshtml", ".razor", ".json", ".config", ".xml", ".csproj", ".props", ".targets",
        ".js", ".ts", ".tsx", ".jsx", ".vue", ".py", ".java", ".go", ".php", ".sql", ".yml", ".yaml",
        ".env", ".ini", ".properties", ".html", ".htm", ".ps1", ".sh", ".dockerfile",
        ".aspx", ".ascx", ".master", ".asax", ".ashx", ".asmx", ".svc"
    };

    private readonly Dictionary<string, string> _cache = new();
    private readonly List<Regex> _excludes;

    public string Root { get; }
    public IReadOnlyList<string> Files { get; }

    public SourceFiles(string root, IEnumerable<string> extraExcludes)
    {
        Root = Path.GetFullPath(root);
        _excludes = DefaultExcludes.Concat(extraExcludes).Select(Glob.ToRegex).ToList();
        Files = Enumerate().ToList();
    }

    private IEnumerable<string> Enumerate()
    {
        if (File.Exists(Root))
        {
            yield return Root;
            yield break;
        }

        var stack = new Stack<string>();
        stack.Push(Root);
        while (stack.Count > 0)
        {
            var dir = stack.Pop();
            string[] subDirs, files;
            try
            {
                subDirs = Directory.GetDirectories(dir);
                files = Directory.GetFiles(dir);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
            {
                continue;
            }

            foreach (var d in subDirs)
            {
                if (!IsExcluded(Relative(d) + "/")) stack.Push(d);
            }

            foreach (var f in files)
            {
                var name = Path.GetFileName(f);
                var ext = Path.GetExtension(f);
                if (!TextExtensions.Contains(ext) && !name.Equals("Dockerfile", StringComparison.OrdinalIgnoreCase)
                    && !name.StartsWith(".env", StringComparison.OrdinalIgnoreCase)) continue;
                if (IsExcluded(Relative(f))) continue;
                if (new FileInfo(f).Length > 3_000_000) continue;
                yield return f;
            }
        }
    }

    private bool IsExcluded(string relative) => _excludes.Any(r => r.IsMatch(relative));

    public string Relative(string fullPath)
    {
        var rel = File.Exists(Root) ? Path.GetFileName(fullPath) : Path.GetRelativePath(Root, fullPath);
        return rel.Replace('\\', '/');
    }

    public string Read(string fullPath)
    {
        if (_cache.TryGetValue(fullPath, out var text)) return text;
        try
        {
            text = File.ReadAllText(fullPath);
        }
        catch (IOException)
        {
            text = string.Empty;
        }
        _cache[fullPath] = text;
        return text;
    }

    public IEnumerable<string> WithExtension(params string[] extensions) =>
        Files.Where(f => extensions.Any(e => f.EndsWith(e, StringComparison.OrdinalIgnoreCase)));
}

public static class Glob
{
    /// <summary>Converts a glob (**, *, ?) evaluated against a '/'-separated relative path to a regex.</summary>
    public static Regex ToRegex(string glob)
    {
        glob = glob.Replace('\\', '/');
        var sb = new System.Text.StringBuilder("^");
        for (var i = 0; i < glob.Length; i++)
        {
            var c = glob[i];
            if (c == '*')
            {
                if (i + 1 < glob.Length && glob[i + 1] == '*')
                {
                    i++;
                    if (i + 1 < glob.Length && glob[i + 1] == '/')
                    {
                        i++;
                        sb.Append("(?:.*/)?");
                    }
                    else
                    {
                        sb.Append(".*");
                    }
                }
                else
                {
                    sb.Append("[^/]*");
                }
            }
            else if (c == '?')
            {
                sb.Append("[^/]");
            }
            else
            {
                sb.Append(Regex.Escape(c.ToString()));
            }
        }
        sb.Append('$');
        return new Regex(sb.ToString(), RegexOptions.IgnoreCase | RegexOptions.Compiled);
    }
}

public static class Suppression
{
    private static readonly Regex Marker = new(@"secscan-ignore(?::\s*(?<ids>[\w\-, ]+))?", RegexOptions.IgnoreCase);

    /// <summary>A finding is suppressed with "secscan-ignore" or "secscan-ignore: RULE-ID" on the same or previous line.</summary>
    public static bool IsSuppressed(string[] lines, int line, string ruleId)
    {
        for (var l = line; l >= line - 1 && l >= 1; l--)
        {
            if (l > lines.Length) continue;
            var m = Marker.Match(lines[l - 1]);
            if (!m.Success) continue;
            if (!m.Groups["ids"].Success) return true;
            if (m.Groups["ids"].Value.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
                .Any(id => id.Equals(ruleId, StringComparison.OrdinalIgnoreCase))) return true;
        }
        return false;
    }
}
