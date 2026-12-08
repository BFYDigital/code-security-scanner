using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;

namespace SecScan.Web.Repos;

public enum RepoProvider { GitHub, GitLab, Bitbucket }

/// <summary>A saved link to a Git hosting account. The token is stored encrypted (ASP.NET Data Protection / DPAPI).</summary>
public sealed class RepoConnection
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public RepoProvider Provider { get; set; }
    public string Name { get; set; } = "";
    /// <summary>Self-hosted address (GitHub Enterprise / GitLab). Empty = cloud (github.com / gitlab.com / bitbucket.org).</summary>
    public string? BaseUrl { get; set; }
    /// <summary>Bitbucket: Atlassian account e-mail for API tokens (empty = Bearer, e.g. workspace/repository access tokens).</summary>
    public string? Username { get; set; }
    /// <summary>Bitbucket: limit listing to one workspace (required for workspace/repository access tokens).</summary>
    public string? Workspace { get; set; }
    public string ProtectedToken { get; set; } = "";
    public string TokenHint { get; set; } = "";
    public DateTime CreatedAt { get; set; } = DateTime.Now;
}

public sealed class ConnectionStore
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };
    private readonly IDataProtector _protector;
    private readonly string _file;
    private readonly object _lock = new();

    public ConnectionStore(IDataProtectionProvider dp, string file)
    {
        _protector = dp.CreateProtector("SecScan.RepoConnections.Token.v1");
        _file = file;
    }

    public static string DefaultFile => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SecScan", "connections.json");

    public List<RepoConnection> All()
    {
        lock (_lock)
        {
            if (!File.Exists(_file)) return new();
            try { return JsonSerializer.Deserialize<List<RepoConnection>>(File.ReadAllText(_file), Json) ?? new(); }
            catch (JsonException) { return new(); }
        }
    }

    public RepoConnection? Get(string id) => All().FirstOrDefault(c => c.Id == id);

    public string Token(RepoConnection c) => _protector.Unprotect(c.ProtectedToken);

    public void SetToken(RepoConnection c, string token)
    {
        c.ProtectedToken = _protector.Protect(token);
        c.TokenHint = token.Length > 8 ? "…" + token[^4..] : "••••";
    }

    public void Save(RepoConnection c)
    {
        lock (_lock)
        {
            var list = All();
            list.RemoveAll(x => x.Id == c.Id);
            list.Add(c);
            Write(list);
        }
    }

    public void Delete(string id)
    {
        lock (_lock)
        {
            var list = All();
            if (list.RemoveAll(x => x.Id == id) > 0) Write(list);
        }
    }

    private void Write(List<RepoConnection> list)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_file)!);
        var tmp = _file + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(list.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase), Json));
        File.Move(tmp, _file, overwrite: true);
    }
}
