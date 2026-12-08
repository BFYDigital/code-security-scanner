using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using SecScan.Core;
using SecScan.Rules;

namespace SecScan.Dast;

/// <summary>
/// Dynamic tests against a running instance. Safe by default: only GET/HEAD/OPTIONS are sent unless
/// --unsafe is given; injection payloads are only sent with --active. Use only on systems you are authorised to test.
/// </summary>
public sealed class DastScanner : IDisposable
{
    private readonly ScanOptions _opt;
    private readonly RuleSet _rules;
    private readonly HttpClient _http;
    private readonly Uri _base;
    private readonly List<Finding> _findings = new();
    private string? _notFoundFingerprint;
    private int _requests;

    public DastScanner(ScanOptions opt, RuleSet rules)
    {
        _opt = opt;
        _rules = rules;
        var handler = new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false };
        if (opt.DastInsecureTls) handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("secscan-dast/1.0");
        _base = new Uri(opt.Target!.EndsWith('/') ? opt.Target : opt.Target + "/");
    }

    public void Dispose() => _http.Dispose();

    public async Task<List<Finding>> RunAsync(List<EndpointInfo> sourceEndpoints)
    {
        var endpoints = new List<EndpointInfo>(sourceEndpoints);
        if (_opt.OpenApi is not null) endpoints.AddRange(await LoadOpenApiAsync(_opt.OpenApi));
        endpoints = endpoints.GroupBy(e => (e.HttpMethod, e.Route.ToLowerInvariant())).Select(g => g.First()).ToList();
        Log.Info($"  Hedef: {_base}  |  {endpoints.Count} endpoint  |  mod: {(_opt.DastUnsafe ? "unsafe" : "safe")}{(_opt.DastActive ? " + active" : "")}");

        await BaselineAsync();
        await SensitivePathsAsync();
        await AuthEnforcementAsync(endpoints);
        if (_opt.Token is not null) await JwtTestsAsync(endpoints);
        if (_opt.DastActive) await InjectionAsync(endpoints);

        Log.Info($"  {_requests} HTTP isteği gönderildi.");
        return _findings;
    }

    private async Task<(HttpResponseMessage? Resp, string Body)> SendAsync(HttpMethod method, string relative, string? token = null,
        Action<HttpRequestMessage>? configure = null, string? body = null)
    {
        if (_opt.DastDelayMs > 0) await Task.Delay(_opt.DastDelayMs);
        _requests++;
        var req = new HttpRequestMessage(method, new Uri(_base, relative.TrimStart('/')));
        if (token is not null) req.Headers.TryAddWithoutValidation("Authorization", "Bearer " + token);
        if (body is not null) req.Content = new StringContent(body, Encoding.UTF8, "application/json");
        configure?.Invoke(req);
        try
        {
            var resp = await _http.SendAsync(req);
            var text = await resp.Content.ReadAsStringAsync();
            return (resp, text.Length > 200_000 ? text[..200_000] : text);
        }
        catch (Exception ex)
        {
            Log.Debug($"{method} {relative}: {ex.GetBaseException().Message}");
            return (null, "");
        }
    }

    private void Add(string id, string title, Severity sev, string url, string msg, string remediation, string? cwe, string owasp,
        string? evidence = null, params string[] refs)
    {
        _findings.Add(new Finding
        {
            RuleId = id, Title = title, Severity = sev, Confidence = Confidence.High, Category = "DAST",
            File = url, Snippet = evidence, Message = msg, Remediation = remediation, Cwe = cwe, Owasp = owasp,
            References = refs.ToList()
        });
    }

    private async Task BaselineAsync()
    {
        var (resp, _) = await SendAsync(HttpMethod.Get, "", configure: r => r.Headers.TryAddWithoutValidation("Origin", "https://evil-secscan.example"));
        if (resp is null)
        {
            Log.Warn($"Hedefe ulaşılamadı: {_base}");
            return;
        }

        var (nf, nfBody) = await SendAsync(HttpMethod.Get, "secscan-" + Guid.NewGuid().ToString("N"));
        _notFoundFingerprint = nf is null ? null : $"{(int)nf.StatusCode}:{nfBody.Length}";

        var h = resp.Headers.Concat(resp.Content.Headers).ToDictionary(x => x.Key, x => string.Join(",", x.Value), StringComparer.OrdinalIgnoreCase);
        var url = _base.ToString();
        void Missing(string header, Severity sev, string why)
        {
            if (!h.ContainsKey(header))
                Add("DAST-HDR-" + header.ToUpperInvariant(), $"Eksik güvenlik başlığı: {header}", sev, url, why,
                    $"Yanıtlara '{header}' başlığını ekleyin (middleware).", "CWE-693", "A05:2021 Security Misconfiguration",
                    null, "https://owasp.org/www-project-secure-headers/");
        }
        if (_base.Scheme == "https") Missing("Strict-Transport-Security", Severity.Low, "HSTS yok; ilk istek SSL-strip saldırısına açıktır.");
        Missing("X-Content-Type-Options", Severity.Low, "MIME sniffing engellenmiyor (nosniff).");
        if (!h.ContainsKey("X-Frame-Options") && !(h.TryGetValue("Content-Security-Policy", out var csp) && csp.Contains("frame-ancestors")))
            Add("DAST-HDR-FRAME", "Clickjacking koruması yok", Severity.Low, url, "X-Frame-Options veya CSP frame-ancestors tanımlı değil.",
                "X-Frame-Options: DENY veya CSP frame-ancestors 'none' ekleyin.", "CWE-1021", "A05:2021 Security Misconfiguration");

        foreach (var leak in new[] { "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version" })
            if (h.TryGetValue(leak, out var v))
                Add("DAST-INFO-" + leak.ToUpperInvariant(), $"Teknoloji/sürüm ifşası: {leak}", Severity.Info, url,
                    $"'{leak}: {v}' başlığı sunucu teknolojisini ifşa ediyor.", "Kestrel: AddServerHeader=false; IIS: removeServerHeader / X-Powered-By kaldırın.",
                    "CWE-200", "A05:2021 Security Misconfiguration", $"{leak}: {v}");

        if (h.TryGetValue("Access-Control-Allow-Origin", out var acao))
        {
            var creds = h.TryGetValue("Access-Control-Allow-Credentials", out var c) && c.Contains("true", StringComparison.OrdinalIgnoreCase);
            if (acao.Contains("evil-secscan.example"))
                Add("DAST-CORS-001", "CORS: keyfi Origin yansıtılıyor", creds ? Severity.High : Severity.Medium, url,
                    $"Sunucu saldırgan origin'ini izinli olarak döndürüyor{(creds ? " ve kimlik bilgili isteklere izin veriyor (oturum çalınabilir)" : "")}.",
                    "CORS politikasında WithOrigins ile sabit bir whitelist kullanın; SetIsOriginAllowed(_ => true) kullanmayın.",
                    "CWE-942", "A05:2021 Security Misconfiguration", $"Access-Control-Allow-Origin: {acao}");
            else if (acao == "*" && creds)
                Add("DAST-CORS-002", "CORS: wildcard + credentials", Severity.Medium, url, "ACAO '*' ile credentials birlikte döndürülüyor.",
                    "Origin whitelist kullanın.", "CWE-942", "A05:2021 Security Misconfiguration");
        }
    }

    private bool LooksLikeNotFound(HttpResponseMessage resp, string body) =>
        _notFoundFingerprint == $"{(int)resp.StatusCode}:{body.Length}";

    private async Task SensitivePathsAsync()
    {
        foreach (var path in _rules.SensitivePaths.Distinct())
        {
            var (resp, body) = await SendAsync(HttpMethod.Get, path);
            if (resp is null || resp.StatusCode != HttpStatusCode.OK || body.Length == 0 || LooksLikeNotFound(resp, body)) continue;
            var sev = Regex.IsMatch(path, @"(\.git|\.env|appsettings|web\.config|\.bak|backup|\.sql|\.zip)", RegexOptions.IgnoreCase) ? Severity.High : Severity.Medium;
            Add("DAST-EXPOSED-PATH", $"Hassas kaynak erişilebilir: /{path.TrimStart('/')}", sev, new Uri(_base, path.TrimStart('/')).ToString(),
                "Kimlik doğrulaması olmadan erişilebilen hassas/iç kaynak.",
                "Kaynağı üretimde kaldırın veya yetkilendirme arkasına alın (Swagger/health UI dahil).", "CWE-538",
                "A05:2021 Security Misconfiguration", Truncate(body, 160));
        }
    }

    private static bool IsSafeVerb(string v) => v is "GET" or "HEAD" or "OPTIONS" or "ANY";

    private static string Materialize(string route) =>
        Regex.Replace(route, @"\{(?<n>[^}:?]+)[^}]*\}", m => m.Groups["n"].Value.Contains("id", StringComparison.OrdinalIgnoreCase) ? "1" : "test");

    private async Task AuthEnforcementAsync(List<EndpointInfo> endpoints)
    {
        foreach (var ep in endpoints)
        {
            if (!IsSafeVerb(ep.HttpMethod) && !_opt.DastUnsafe) continue;
            var verb = ep.HttpMethod == "ANY" ? HttpMethod.Get : new HttpMethod(ep.HttpMethod);
            var route = Materialize(ep.Route);
            var (resp, body) = await SendAsync(verb, route, body: verb == HttpMethod.Get || verb == HttpMethod.Head ? null : "{}");
            if (resp is null) continue;
            var code = (int)resp.StatusCode;
            if (code is >= 200 and < 300 && !LooksLikeNotFound(resp, body) && !WrappedUnauthorized(body))
            {
                if (ep.RequiresAuth)
                    Add("DAST-AUTH-BYPASS", "Kimlik doğrulama atlatıldı", Severity.Critical, new Uri(_base, route).ToString(),
                        $"{ep.HttpMethod} /{ep.Route} kaynakta yetki gerektiriyor ({ep.Auth}) ancak token olmadan {code} döndü.",
                        "Kimlik doğrulama middleware sırasını (UseAuthentication/UseAuthorization) ve politikaları kontrol edin.",
                        "CWE-306", "A01:2021 Broken Access Control", Truncate(body, 160));
                else
                    Add("DAST-ANON-CONFIRMED", "Anonim erişim doğrulandı", IsSafeVerb(ep.HttpMethod) ? Severity.Medium : Severity.Critical,
                        new Uri(_base, route).ToString(),
                        $"{ep.HttpMethod} /{ep.Route} token olmadan {code} döndü (kaynakta yetki özniteliği yok{(ep.AuthCommentedOut ? ", [Authorize] yorum satırında" : "")}).",
                        "Endpoint'e [Authorize] ekleyin veya bilinçli anonimse [AllowAnonymous] ile işaretleyip girdileri sıkı doğrulayın.",
                        "CWE-306", "A01:2021 Broken Access Control", Truncate(body, 160));
            }
        }
    }

    /// <summary>Some APIs (e.g. AutoWrapper) return 200 with an "Unauthorized" payload.</summary>
    private static bool WrappedUnauthorized(string body) =>
        Regex.IsMatch(body, @"""(statusCode|status)""\s*:\s*40[13]|unauthori[sz]ed|yetkisiz", RegexOptions.IgnoreCase);

    private async Task JwtTestsAsync(List<EndpointInfo> endpoints)
    {
        var probe = endpoints.FirstOrDefault(e => e.RequiresAuth && e.HttpMethod is "GET" && !e.Route.Contains('{'));
        if (probe is null) return;
        var route = Materialize(probe.Route);

        var (okResp, _) = await SendAsync(HttpMethod.Get, route, _opt.Token);
        var (anonResp, _) = await SendAsync(HttpMethod.Get, route);
        if (okResp is null || anonResp is null || !okResp.IsSuccessStatusCode || anonResp.IsSuccessStatusCode) return;

        var parts = _opt.Token!.Split('.');
        if (parts.Length < 2) return;

        var noneHeader = B64("{\"alg\":\"none\",\"typ\":\"JWT\"}");
        var tests = new (string Id, string Title, string Token, string Why)[]
        {
            ("DAST-JWT-NONE", "JWT 'alg=none' kabul ediliyor", $"{noneHeader}.{parts[1]}.", "İmzasız token kabul edildi; herkes istediği kullanıcı/rol ile token üretebilir."),
            ("DAST-JWT-NOSIG", "JWT imzası doğrulanmıyor", $"{parts[0]}.{parts[1]}.{B64("invalidsignature")}", "Bozuk imzalı token kabul edildi."),
        };
        foreach (var t in tests)
        {
            var (resp, body) = await SendAsync(HttpMethod.Get, route, t.Token);
            if (resp is not null && resp.IsSuccessStatusCode && !WrappedUnauthorized(body))
                Add(t.Id, t.Title, Severity.Critical, new Uri(_base, route).ToString(), t.Why,
                    "TokenValidationParameters: ValidateIssuerSigningKey=true, RequireSignedTokens=true, ValidAlgorithms=[\"RS256\"/\"HS256\"].",
                    "CWE-347", "A07:2021 Identification and Authentication Failures", null,
                    "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html");
        }
    }

    private static string B64(string s) => Convert.ToBase64String(Encoding.UTF8.GetBytes(s)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private async Task InjectionAsync(List<EndpointInfo> endpoints)
    {
        var targets = endpoints.Where(e => e.HttpMethod is "GET" or "ANY").ToList();
        foreach (var ep in targets)
        {
            var queryParams = ep.Parameters
                .Select(p => p.Split(' '))
                .Where(p => p.Length == 2 && p[0].TrimEnd('?') is "string" && !ep.Route.Contains("{" + p[1]))
                .Select(p => p[1])
                .ToList();
            var pathParams = Regex.Matches(ep.Route, @"\{(?<n>[^}:?]+)(?<c>:[^}]+)?\}")
                .Where(m => !m.Groups["c"].Success || m.Groups["c"].Value.Contains("alpha") || m.Groups["c"].Value.Contains("regex"))
                .Select(m => m.Groups["n"].Value).ToList();
            if (queryParams.Count == 0 && pathParams.Count == 0) continue;

            var baseRoute = Materialize(ep.Route);
            var (baseResp, baseBody) = await SendAsync(HttpMethod.Get, baseRoute, _opt.Token);
            if (baseResp is null) continue;

            foreach (var check in _rules.Dast)
            {
                var hit = false;
                foreach (var payload in check.Payloads)
                {
                    foreach (var (where, name) in queryParams.Select(q => ("query", q)).Concat(pathParams.Select(p => ("path", p))))
                    {
                        if (!check.Inject.Contains(where)) continue;
                        var route = where == "query"
                            ? $"{baseRoute}{(baseRoute.Contains('?') ? "&" : "?")}{Uri.EscapeDataString(name)}={Uri.EscapeDataString(payload)}"
                            : Regex.Replace(ep.Route, @"\{" + Regex.Escape(name) + @"[^}]*\}", Uri.EscapeDataString(payload)) is var r ? Materialize(r) : baseRoute;

                        var sw = Stopwatch.StartNew();
                        var (resp, body) = await SendAsync(HttpMethod.Get, route, _opt.Token);
                        sw.Stop();
                        if (resp is null) continue;

                        var haystack = body + "\n" + resp.Headers.Location;
                        var evidence = check.Detect.Select(d => Regex.Match(haystack, d, RegexOptions.IgnoreCase)).FirstOrDefault(m => m.Success && !Regex.IsMatch(baseBody, Regex.Escape(m.Value)));
                        var reflected = check.Reflection && body.Contains(payload, StringComparison.Ordinal) && !baseBody.Contains(payload, StringComparison.Ordinal)
                                        && (resp.Content.Headers.ContentType?.MediaType?.Contains("html") ?? false);
                        if (evidence is null && !reflected) continue;

                        Add(check.Id, check.Title, check.SeverityValue, new Uri(_base, route).ToString(),
                            $"{check.Message} Parametre: {name} ({where}), payload: {payload}",
                            check.Remediation ?? "", check.Cwe, check.Owasp ?? "A03:2021 Injection",
                            evidence?.Value ?? "payload yansıtıldı", check.References.ToArray());
                        hit = true;
                        break;
                    }
                    if (hit) break;
                }
            }
        }
    }

    private async Task<List<EndpointInfo>> LoadOpenApiAsync(string source)
    {
        var list = new List<EndpointInfo>();
        try
        {
            var text = source.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                ? await _http.GetStringAsync(source)
                : await File.ReadAllTextAsync(source);
            var doc = JsonNode.Parse(text)!;
            var globalSecurity = doc["security"] is JsonArray { Count: > 0 };
            var basePath = doc["basePath"]?.GetValue<string>()?.Trim('/') ?? "";
            foreach (var (path, item) in doc["paths"]?.AsObject() ?? new JsonObject())
            {
                foreach (var (verb, op) in item?.AsObject() ?? new JsonObject())
                {
                    if (verb is "parameters" or "summary" or "description" or "servers") continue;
                    var secured = op?["security"] is JsonArray sec ? sec.Count > 0 : globalSecurity;
                    var ps = (op?["parameters"]?.AsArray() ?? new JsonArray())
                        .Where(p => p?["in"]?.GetValue<string>() == "query")
                        .Select(p => $"{(p?["schema"]?["type"] ?? p?["type"])?.GetValue<string>() ?? "string"} {p?["name"]?.GetValue<string>()}")
                        .ToList();
                    list.Add(new EndpointInfo
                    {
                        Controller = "openapi",
                        Action = op?["operationId"]?.GetValue<string>() ?? path,
                        HttpMethod = verb.ToUpperInvariant(),
                        Route = string.Join('/', new[] { basePath, path.Trim('/') }.Where(s => s.Length > 0)),
                        Auth = secured ? "authenticated" : "anonymous",
                        File = source,
                        Parameters = ps
                    });
                }
            }
            Log.Info($"  OpenAPI: {list.Count} operasyon yüklendi.");
        }
        catch (Exception ex)
        {
            Log.Warn($"OpenAPI okunamadı ({source}): {ex.GetBaseException().Message}");
        }
        return list;
    }

    private static string Truncate(string s, int n)
    {
        s = Regex.Replace(s, @"\s+", " ").Trim();
        return s.Length > n ? s[..n] + "…" : s;
    }
}
