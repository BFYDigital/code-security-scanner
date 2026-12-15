using System.Diagnostics;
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

    /// <summary>
    /// Derleme çıktısındaki yapılandırma kopyaları (bin/publish altındaki config ve appsettings, dönüştürülmüş Web.config).
    /// "publish" küçük harfle aranır: büyük harfli "Publish" çoğunlukla kaynak klasördür (ör. MVC Area).
    /// </summary>
    private static readonly Regex BuildOutputConfig = new(
        @"(^|/)(bin|(?-i:publish))/(.*/)?([^/]+\.config|appsettings[^/]*\.json)$|(^|/)obj/(.*/)?TransformWebConfig/(.*/)?web\.config$",
        RegexOptions.IgnoreCase);

    private readonly Dictionary<string, string> _cache = new();
    private readonly List<Regex> _excludes;
    private readonly List<Regex> _userExcludes;

    public string Root { get; }
    public IReadOnlyList<string> Files { get; }

    /// <summary>
    /// Git'te izlenen derleme çıktısı yapılandırma dosyaları (tam yol). bin/obj normalde taranmaz; repoya girmiş
    /// kopyalar ise sunucuya da gider. Git yoksa veya klasör depo değilse boştur.
    /// </summary>
    public IReadOnlyList<string> BuildOutputFiles { get; }

    public SourceFiles(string root, IEnumerable<string> extraExcludes)
    {
        Root = Path.GetFullPath(root);
        _userExcludes = extraExcludes.Select(Glob.ToRegex).ToList();
        _excludes = DefaultExcludes.Select(Glob.ToRegex).Concat(_userExcludes).ToList();
        BuildOutputFiles = Directory.Exists(Root) ? TrackedBuildOutput().ToList() : new List<string>();
        // İzlenen kopyalar yalnız sır kurallarıyla taranır; normal listede ikinci kez yer almaz.
        var buildOutput = BuildOutputFiles.ToHashSet(StringComparer.Ordinal);
        // Diskten okunma sırası işletim sistemine göre değişir; göreli '/' yoluna göre sıralama her yerde aynı sonucu verir.
        Files = Enumerate().Where(f => !buildOutput.Contains(f)).OrderBy(Relative, StringComparer.Ordinal).ToList();
    }

    private IEnumerable<string> TrackedBuildOutput()
    {
        var tracked = GitTrackedFiles();
        if (tracked is null)
        {
            Log.Info("git bulunamadı veya klasör bir git deposu değil; derleme çıktısı klasörleri taranmadı.");
            return Array.Empty<string>();
        }
        return tracked
            .Select(rel => rel.Replace('\\', '/'))
            .Where(rel => BuildOutputConfig.IsMatch(rel) && !_userExcludes.Any(r => r.IsMatch(rel)))
            .Select(rel => Path.GetFullPath(Path.Combine(Root, rel)))
            .Where(f => File.Exists(f) && new FileInfo(f).Length <= 3_000_000);
    }

    /// <summary><c>git ls-files -z</c> çıktısı (köke göreli); hata, zaman aşımı veya depo yoksa null.</summary>
    private List<string>? GitTrackedFiles()
    {
        var git = GitLocator.Find(Root);
        if (git is null) return null;
        try
        {
            var psi = new ProcessStartInfo(git)
            {
                WorkingDirectory = Root,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };
            // Taranan deponun yapılandırması komut çalıştıramasın (fsmonitor kancası).
            foreach (var a in new[] { "-c", "core.fsmonitor=false", "ls-files", "-z" }) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p is null) return null;
            var stdout = p.StandardOutput.ReadToEndAsync();
            _ = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(30_000))
            {
                try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                return null;
            }
            return p.ExitCode == 0 ? stdout.Result.Split('\0', StringSplitOptions.RemoveEmptyEntries).ToList() : null;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            return null;
        }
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
    public static Regex ToRegex(string glob) => ToRegex(glob, true);

    public static Regex ToRegex(string glob, bool compiled)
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
        return new Regex(sb.ToString(), compiled ? RegexOptions.IgnoreCase | RegexOptions.Compiled : RegexOptions.IgnoreCase);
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
