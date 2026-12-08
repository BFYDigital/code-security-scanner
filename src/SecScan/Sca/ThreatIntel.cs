using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecScan.Core;

namespace SecScan.Sca;

/// <summary>
/// Pulls up-to-date vulnerability intelligence:
///  - OSV.dev (aggregates GitHub Security Advisories, NVD, npm, NuGet ... advisories)
///  - CISA Known Exploited Vulnerabilities catalogue (actively exploited in the wild)
///  - FIRST EPSS (probability of exploitation in the next 30 days)
/// Results are cached under %LOCALAPPDATA%/SecScan/cache. Only package names/versions and CVE ids are sent.
/// </summary>
public sealed class ThreatIntel : IDisposable
{
    public const string KevUrl = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    private const string OsvBatch = "https://api.osv.dev/v1/querybatch";
    private const string OsvVuln = "https://api.osv.dev/v1/vulns/";
    private const string EpssUrl = "https://api.first.org/data/v1/epss?cve=";

    private readonly HttpClient _http;
    private readonly bool _offline;
    /// <summary>querybatch yanıtındaki "modified" zamanları; detay önbelleğinin güncelliğini doğrulamak için.</summary>
    private readonly Dictionary<string, DateTimeOffset> _modified = new(StringComparer.OrdinalIgnoreCase);

    public static string CacheDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecScan", "cache");

    public ThreatIntel(bool offline)
    {
        _offline = offline;
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("secscan/1.0");
        Directory.CreateDirectory(Path.Combine(CacheDir, "osv"));
    }

    public void Dispose() => _http.Dispose();

    /// <summary>Returns OSV vulnerability ids per package (same order as input).</summary>
    public async Task<List<List<string>>> QueryOsvAsync(IReadOnlyList<PackageRef> packages)
    {
        var result = packages.Select(_ => new List<string>()).ToList();
        if (_offline)
        {
            for (var i = 0; i < packages.Count; i++)
                result[i] = ReadCache<List<string>>(QueryCacheKey(packages[i]), TimeSpan.MaxValue) ?? new();
            return result;
        }

        for (var start = 0; start < packages.Count; start += 500)
        {
            var chunk = Enumerable.Range(start, Math.Min(500, packages.Count - start)).ToList();
            // OSV, bir sorgu için çok sayıda kayıt olduğunda sonucu sayfalar ve next_page_token döner.
            var pending = chunk.Select(i => (Index: i, Token: (string?)null)).ToList();
            var ok = true;
            for (var round = 0; pending.Count > 0 && round < 50; round++)
            {
                var queries = new JsonArray();
                foreach (var (index, token) in pending)
                {
                    var p = packages[index];
                    var q = new JsonObject
                    {
                        ["package"] = new JsonObject { ["name"] = p.Name, ["ecosystem"] = p.Ecosystem },
                        ["version"] = p.Version
                    };
                    if (token is not null) q["page_token"] = token;
                    queries.Add(q);
                }
                try
                {
                    using var resp = await _http.PostAsync(OsvBatch,
                        new StringContent(new JsonObject { ["queries"] = queries }.ToJsonString(), System.Text.Encoding.UTF8, "application/json"));
                    resp.EnsureSuccessStatusCode();
                    var json = JsonNode.Parse(await resp.Content.ReadAsStringAsync());
                    var results = json?["results"]?.AsArray() ?? new JsonArray();
                    var next = new List<(int Index, string? Token)>();
                    for (var i = 0; i < results.Count && i < pending.Count; i++)
                    {
                        foreach (var v in results[i]?["vulns"]?.AsArray() ?? new JsonArray())
                        {
                            if (v?["id"]?.GetValue<string>() is not { } id) continue;
                            result[pending[i].Index].Add(id);
                            if (DateTimeOffset.TryParse(v["modified"]?.GetValue<string>(), out var mod)) _modified[id] = mod;
                        }
                        if (results[i]?["next_page_token"]?.GetValue<string>() is { Length: > 0 } t) next.Add((pending[i].Index, t));
                    }
                    pending = next;
                }
                catch (Exception ex)
                {
                    Log.Warn($"OSV sorgusu başarısız ({ex.GetBaseException().Message}); önbellek kullanılıyor.");
                    ok = false;
                    break;
                }
            }
            foreach (var i in chunk)
            {
                if (ok) WriteCache(QueryCacheKey(packages[i]), result[i]);
                else result[i] = ReadCache<List<string>>(QueryCacheKey(packages[i]), TimeSpan.MaxValue) ?? new();
            }
        }
        return result;
    }

    public async Task<JsonNode?> GetOsvVulnAsync(string id)
    {
        var key = Path.Combine("osv", id + ".json");
        var cached = ReadCacheRaw(key, TimeSpan.MaxValue);
        if (cached is not null)
        {
            var node = JsonNode.Parse(cached);
            if (_offline) return node;
            // Sorgu yanıtı kaydın son değişiklik zamanını verdiyse önbellek ona göre doğrulanır; yoksa 3 gün geçerli.
            if (_modified.TryGetValue(id, out var latest))
            {
                if (DateTimeOffset.TryParse(node?["modified"]?.GetValue<string>(), out var cachedMod) && cachedMod >= latest) return node;
            }
            else if (ReadCacheRaw(key, TimeSpan.FromDays(3)) is not null)
            {
                return node;
            }
        }
        if (_offline) return null;
        try
        {
            var text = await _http.GetStringAsync(OsvVuln + Uri.EscapeDataString(id));
            WriteCacheRaw(key, text);
            return JsonNode.Parse(text);
        }
        catch (Exception ex)
        {
            Log.Debug($"OSV detay alınamadı {id}: {ex.Message}");
            return cached is null ? null : JsonNode.Parse(cached);
        }
    }

    public sealed record KevEntry(string Cve, string Name, string DateAdded, string Ransomware, string RequiredAction);

    public async Task<Dictionary<string, KevEntry>> GetKevAsync(bool forceRefresh = false)
    {
        var raw = forceRefresh ? null : ReadCacheRaw("kev.json", _offline ? TimeSpan.MaxValue : TimeSpan.FromHours(24));
        if (raw is null && !_offline)
        {
            try
            {
                raw = await _http.GetStringAsync(KevUrl);
                WriteCacheRaw("kev.json", raw);
            }
            catch (Exception ex)
            {
                Log.Warn($"CISA KEV indirilemedi: {ex.GetBaseException().Message}");
                raw = ReadCacheRaw("kev.json", TimeSpan.MaxValue);
            }
        }

        var map = new Dictionary<string, KevEntry>(StringComparer.OrdinalIgnoreCase);
        if (raw is null) return map;
        var json = JsonNode.Parse(raw);
        foreach (var v in json?["vulnerabilities"]?.AsArray() ?? new JsonArray())
        {
            var cve = v?["cveID"]?.GetValue<string>();
            if (cve is null) continue;
            map[cve] = new KevEntry(cve,
                v?["vulnerabilityName"]?.GetValue<string>() ?? "",
                v?["dateAdded"]?.GetValue<string>() ?? "",
                v?["knownRansomwareCampaignUse"]?.GetValue<string>() ?? "",
                v?["requiredAction"]?.GetValue<string>() ?? "");
        }
        return map;
    }

    public async Task<Dictionary<string, double>> GetEpssAsync(IEnumerable<string> cves)
    {
        var map = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        var list = cves.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var missing = new List<string>();
        foreach (var c in list)
        {
            var cached = ReadCache<double?>(Path.Combine("osv", "epss-" + c + ".json"), _offline ? TimeSpan.MaxValue : TimeSpan.FromDays(1));
            if (cached is not null) map[c] = cached.Value;
            else missing.Add(c);
        }
        if (_offline) return map;

        for (var i = 0; i < missing.Count; i += 80)
        {
            var batch = missing.Skip(i).Take(80).ToList();
            try
            {
                var json = JsonNode.Parse(await _http.GetStringAsync(EpssUrl + string.Join(',', batch)));
                foreach (var d in json?["data"]?.AsArray() ?? new JsonArray())
                {
                    var cve = d?["cve"]?.GetValue<string>();
                    if (cve is null || !double.TryParse(d?["epss"]?.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture, out var score)) continue;
                    map[cve] = score;
                    WriteCache(Path.Combine("osv", "epss-" + cve + ".json"), (double?)score);
                }
            }
            catch (Exception ex)
            {
                Log.Debug($"EPSS alınamadı: {ex.Message}");
            }
        }
        return map;
    }

    private static string QueryCacheKey(PackageRef p) =>
        Path.Combine("osv", $"q-{p.Ecosystem}-{string.Concat(p.Name.Split(Path.GetInvalidFileNameChars()))}-{p.Version}.json".ToLowerInvariant());

    private static T? ReadCache<T>(string key, TimeSpan ttl)
    {
        var raw = ReadCacheRaw(key, ttl);
        return raw is null ? default : JsonSerializer.Deserialize<T>(raw);
    }

    private static void WriteCache<T>(string key, T value) => WriteCacheRaw(key, JsonSerializer.Serialize(value));

    private static string? ReadCacheRaw(string key, TimeSpan ttl)
    {
        var path = Path.Combine(CacheDir, key);
        if (!File.Exists(path)) return null;
        if (ttl != TimeSpan.MaxValue && DateTime.UtcNow - File.GetLastWriteTimeUtc(path) > ttl) return null;
        return File.ReadAllText(path);
    }

    private static void WriteCacheRaw(string key, string text)
    {
        var path = Path.Combine(CacheDir, key);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, text);
    }
}
