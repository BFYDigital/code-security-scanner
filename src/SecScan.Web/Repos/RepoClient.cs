using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SecScan.Web.Repos;

public sealed record RepoInfo(string Id, string FullName, string CloneUrl, string? DefaultBranch, bool Private, string? WebUrl, DateTime? UpdatedAt);

/// <summary>User name/password pair git uses over HTTPS (sent as an Authorization header, never put into the URL).</summary>
public sealed record GitCredential(string User, string Password);

public sealed class RepoApiException(string message) : Exception(message);

/// <summary>Minimal REST client for GitHub (+Enterprise), GitLab (+self-hosted) and Bitbucket Cloud.</summary>
public sealed partial class RepoClient
{
    private const int MaxPages = 10;
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };

    private readonly RepoConnection _c;
    private readonly string _token;

    public RepoClient(RepoConnection connection, string token)
    {
        _c = connection;
        _token = token;
    }

    public static string? Validate(RepoConnection c)
    {
        if (string.IsNullOrWhiteSpace(c.Name)) return "Bağlantı adı girin.";
        if (!string.IsNullOrWhiteSpace(c.BaseUrl))
        {
            if (c.Provider == RepoProvider.Bitbucket)
                return "Bitbucket için yalnızca Bitbucket Cloud (bitbucket.org) desteklenir; sunucu adresini boş bırakın.";
            if (!Uri.TryCreate(c.BaseUrl, UriKind.Absolute, out var u) || u.Scheme is not ("https" or "http"))
                return "Sunucu adresi geçerli bir http/https adresi olmalı (örn. https://gitlab.sirket.com).";
        }
        if (!string.IsNullOrWhiteSpace(c.Workspace) && (!SlugRx().IsMatch(c.Workspace) || c.Workspace is "." or ".."))
            return "Workspace adı geçersiz.";
        return null;
    }

    /// <summary>Host of the web/git server; clone URLs returned by the API must point here (prevents sending the token elsewhere).</summary>
    public string GitHost => _c.Provider switch
    {
        RepoProvider.GitHub when string.IsNullOrWhiteSpace(_c.BaseUrl) => "github.com",
        RepoProvider.GitLab when string.IsNullOrWhiteSpace(_c.BaseUrl) => "gitlab.com",
        RepoProvider.Bitbucket => "bitbucket.org",
        _ => new Uri(_c.BaseUrl!).Host
    };

    private string ApiBase
    {
        get
        {
            var b = _c.BaseUrl?.Trim().TrimEnd('/');
            return _c.Provider switch
            {
                RepoProvider.GitHub => string.IsNullOrEmpty(b) ? "https://api.github.com"
                    : b.EndsWith("/api/v3", StringComparison.OrdinalIgnoreCase) ? b : b + "/api/v3",
                RepoProvider.GitLab => (string.IsNullOrEmpty(b) ? "https://gitlab.com" : b.EndsWith("/api/v4", StringComparison.OrdinalIgnoreCase) ? b[..^7] : b) + "/api/v4",
                _ => "https://api.bitbucket.org/2.0"
            };
        }
    }

    public GitCredential GitCredential => _c.Provider switch
    {
        RepoProvider.GitHub => new("x-access-token", _token),
        RepoProvider.GitLab => new("oauth2", _token),
        _ => new("x-token-auth", _token)
    };

    // ------------------------------------------------------------------ public API

    public async Task<string> TestAsync(CancellationToken ct = default)
    {
        string? account = _c.Provider switch
        {
            RepoProvider.GitHub => Str((await GetJsonAsync("/user", ct)).RootElement, "login"),
            RepoProvider.GitLab => Str((await GetJsonAsync("/user", ct)).RootElement, "username"),
            _ => !string.IsNullOrWhiteSpace(_c.Username) ? Str((await GetJsonAsync("/user", ct)).RootElement, "display_name") : _c.Workspace
        };
        var repos = await ListReposAsync(null, maxPages: 1, ct);
        return $"Bağlantı başarılı{(account is null ? "" : $" — hesap: {account}")}, {repos.Count}{(repos.Count >= 100 ? "+" : "")} repository erişilebilir.";
    }

    public Task<List<RepoInfo>> ListReposAsync(string? search, CancellationToken ct = default) => ListReposAsync(search, MaxPages, ct);

    private async Task<List<RepoInfo>> ListReposAsync(string? search, int maxPages, CancellationToken ct)
    {
        search = string.IsNullOrWhiteSpace(search) ? null : search.Trim();
        var list = new List<RepoInfo>();
        switch (_c.Provider)
        {
            case RepoProvider.GitHub:
                for (var page = 1; page <= maxPages; page++)
                {
                    using var doc = await GetJsonAsync($"/user/repos?per_page=100&sort=updated&page={page}", ct);
                    var items = doc.RootElement.EnumerateArray().Select(GitHubRepo).ToList();
                    list.AddRange(items);
                    if (items.Count < 100) break;
                }
                if (search is not null) list = list.Where(r => r.FullName.Contains(search, StringComparison.OrdinalIgnoreCase)).ToList();
                break;

            case RepoProvider.GitLab:
                for (var page = 1; page <= maxPages; page++)
                {
                    var q = search is null ? "" : "&search=" + Uri.EscapeDataString(search);
                    using var doc = await GetJsonAsync($"/projects?membership=true&simple=true&per_page=100&order_by=last_activity_at&page={page}{q}", ct);
                    var items = doc.RootElement.EnumerateArray().Select(GitLabRepo).ToList();
                    list.AddRange(items);
                    if (items.Count < 100) break;
                }
                break;

            default:
                var path = string.IsNullOrWhiteSpace(_c.Workspace)
                    ? "/repositories?role=member&pagelen=100&sort=-updated_on"
                    : $"/repositories/{Uri.EscapeDataString(_c.Workspace!)}?pagelen=100&sort=-updated_on";
                if (search is not null) path += "&q=" + Uri.EscapeDataString($"full_name~\"{search.Replace("\"", "")}\"");
                string? next = path;
                for (var page = 0; page < maxPages && next is not null; page++)
                {
                    using var doc = await GetJsonAsync(next, ct);
                    list.AddRange(doc.RootElement.GetProperty("values").EnumerateArray().Select(BitbucketRepo));
                    next = Str(doc.RootElement, "next");
                }
                break;
        }
        return list;
    }

    public async Task<RepoInfo> GetRepoAsync(string id, CancellationToken ct = default)
    {
        using var doc = await GetJsonAsync(RepoPath(id), ct);
        var repo = _c.Provider switch
        {
            RepoProvider.GitHub => GitHubRepo(doc.RootElement),
            RepoProvider.GitLab => GitLabRepo(doc.RootElement),
            _ => BitbucketRepo(doc.RootElement)
        };
        if (!Uri.TryCreate(repo.CloneUrl, UriKind.Absolute, out var u) || u.Scheme is not ("https" or "http")
            || !u.Host.Equals(GitHost, StringComparison.OrdinalIgnoreCase))
            throw new RepoApiException($"Repository klon adresi ({repo.CloneUrl}) bağlantı sunucusuyla ({GitHost}) eşleşmiyor.");
        return repo;
    }

    public async Task<List<string>> ListBranchesAsync(string id, CancellationToken ct = default)
    {
        var names = new List<string>();
        var basePath = RepoPath(id) + _c.Provider switch
        {
            RepoProvider.GitHub => "/branches?per_page=100",
            RepoProvider.GitLab => "/repository/branches?per_page=100",
            _ => "/refs/branches?pagelen=100&sort=-target.date"
        };
        if (_c.Provider == RepoProvider.Bitbucket)
        {
            string? next = basePath;
            for (var page = 0; page < MaxPages && next is not null; page++)
            {
                using var doc = await GetJsonAsync(next, ct);
                names.AddRange(doc.RootElement.GetProperty("values").EnumerateArray().Select(b => Str(b, "name")!));
                next = Str(doc.RootElement, "next");
            }
            return names;
        }
        for (var page = 1; page <= MaxPages; page++)
        {
            using var doc = await GetJsonAsync($"{basePath}&page={page}", ct);
            var items = doc.RootElement.EnumerateArray().Select(b => Str(b, "name")!).ToList();
            names.AddRange(items);
            if (items.Count < 100) break;
        }
        return names;
    }

    // ------------------------------------------------------------------ helpers

    private string RepoPath(string id)
    {
        if (_c.Provider == RepoProvider.GitLab)
        {
            if (!id.All(char.IsAsciiDigit) || id.Length == 0) throw new RepoApiException("Geçersiz GitLab proje kimliği.");
            return "/projects/" + id;
        }
        var parts = id.Split('/');
        if (parts.Length != 2 || !parts.All(p => SlugRx().IsMatch(p) && p is not ("." or ".."))) throw new RepoApiException("Geçersiz repository adı (sahip/repo biçiminde olmalı).");
        var escaped = Uri.EscapeDataString(parts[0]) + "/" + Uri.EscapeDataString(parts[1]);
        return (_c.Provider == RepoProvider.GitHub ? "/repos/" : "/repositories/") + escaped;
    }

    private async Task<JsonDocument> GetJsonAsync(string pathOrUrl, CancellationToken ct)
    {
        var url = pathOrUrl.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? pathOrUrl : ApiBase + pathOrUrl;
        // Pagination links come from the server: never send the token to a different origin.
        if (!new Uri(url).GetLeftPart(UriPartial.Authority).Equals(new Uri(ApiBase).GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase))
            throw new RepoApiException("Beklenmeyen API adresi: " + url);

        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        req.Headers.UserAgent.ParseAdd("SecScan/1.0");
        req.Headers.Accept.ParseAdd(_c.Provider == RepoProvider.GitHub ? "application/vnd.github+json" : "application/json");
        if (_c.Provider == RepoProvider.GitHub) req.Headers.Add("X-GitHub-Api-Version", "2022-11-28");
        req.Headers.Authorization = _c.Provider == RepoProvider.Bitbucket && !string.IsNullOrWhiteSpace(_c.Username)
            ? new AuthenticationHeaderValue("Basic", Convert.ToBase64String(Encoding.UTF8.GetBytes($"{_c.Username!.Trim()}:{_token}")))
            : new AuthenticationHeaderValue("Bearer", _token);

        HttpResponseMessage res;
        try { res = await Http.SendAsync(req, ct); }
        catch (HttpRequestException ex) { throw new RepoApiException($"{new Uri(url).Host} adresine bağlanılamadı: {ex.GetBaseException().Message}"); }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested) { throw new RepoApiException($"{new Uri(url).Host} zaman aşımı."); }

        using (res)
        {
            if (!res.IsSuccessStatusCode)
                throw new RepoApiException(res.StatusCode switch
                {
                    HttpStatusCode.Unauthorized => "Kimlik doğrulama başarısız: token geçersiz veya süresi dolmuş" +
                        (_c.Provider == RepoProvider.Bitbucket && string.IsNullOrWhiteSpace(_c.Username) ? " (Bitbucket API token için Atlassian e-postanızı girin)." : "."),
                    HttpStatusCode.Forbidden => "Erişim reddedildi: token kapsamlarını/izinlerini kontrol edin (repository okuma izni gerekir).",
                    HttpStatusCode.NotFound => "Bulunamadı (repository yok veya token'ın erişimi yok).",
                    _ => $"API hatası: {(int)res.StatusCode} {res.ReasonPhrase}"
                });
            var body = await res.Content.ReadAsStreamAsync(ct);
            return await JsonDocument.ParseAsync(body, cancellationToken: ct);
        }
    }

    private static RepoInfo GitHubRepo(JsonElement e) => new(
        Str(e, "full_name")!, Str(e, "full_name")!, Str(e, "clone_url")!, Str(e, "default_branch"),
        e.TryGetProperty("private", out var p) && p.ValueKind == JsonValueKind.True, Str(e, "html_url"), Date(e, "pushed_at") ?? Date(e, "updated_at"));

    private static RepoInfo GitLabRepo(JsonElement e) => new(
        e.GetProperty("id").GetRawText(), Str(e, "path_with_namespace")!, Str(e, "http_url_to_repo")!, Str(e, "default_branch"),
        Str(e, "visibility") is not "public", Str(e, "web_url"), Date(e, "last_activity_at"));

    private static RepoInfo BitbucketRepo(JsonElement e)
    {
        string? clone = null, web = null, branch = null;
        if (e.TryGetProperty("links", out var links))
        {
            if (links.TryGetProperty("clone", out var cl))
                clone = cl.EnumerateArray().Where(x => Str(x, "name") == "https").Select(x => Str(x, "href")).FirstOrDefault();
            if (links.TryGetProperty("html", out var h)) web = Str(h, "href");
        }
        if (e.TryGetProperty("mainbranch", out var mb) && mb.ValueKind == JsonValueKind.Object) branch = Str(mb, "name");
        var full = Str(e, "full_name")!;
        // Bitbucket puts the user name into the clone URL ("https://user@bitbucket.org/..."); strip it.
        clone = clone is null ? $"https://bitbucket.org/{full}.git" : new UriBuilder(clone) { UserName = "", Password = "" }.Uri.ToString();
        return new(full, full, clone, branch, e.TryGetProperty("is_private", out var p) && p.ValueKind == JsonValueKind.True, web, Date(e, "updated_on"));
    }

    private static string? Str(JsonElement e, string name) =>
        e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static DateTime? Date(JsonElement e, string name) =>
        DateTime.TryParse(Str(e, name), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out var d) ? d : null;

    [GeneratedRegex(@"^[A-Za-z0-9_.\-]{1,100}$")]
    private static partial Regex SlugRx();
}
