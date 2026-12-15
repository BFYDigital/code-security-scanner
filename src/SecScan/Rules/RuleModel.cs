using SecScan.Core;
using YamlDotNet.Serialization;
using YamlDotNet.Serialization.NamingConventions;

namespace SecScan.Rules;

/// <summary>
/// One YAML file may contain any combination of the sections below. All files found in the rule
/// directories are merged; an entry with the same id in a later directory overrides an earlier one.
/// </summary>
public sealed class RulePack
{
    public List<PatternRule> Rules { get; set; } = new();
    public List<TaintSink> Sinks { get; set; } = new();
    /// <summary>Roslyn ile sözdizimi düzeyinde değerlendirilen metot/endpoint kuralları.</summary>
    public List<MethodRule> MethodRules { get; set; } = new();
    public Dictionary<string, List<string>> Sanitizers { get; set; } = new();
    public Dictionary<string, List<string>> Validators { get; set; } = new();
    public List<string> Sources { get; set; } = new();
    public List<EolPackage> Packages { get; set; } = new();
    public List<EolFramework> Frameworks { get; set; } = new();
    public List<EolImage> Images { get; set; } = new();
    public List<DastCheck> Dast { get; set; } = new();
    /// <summary>Yerleşik analizör kurallarının metinleri (başlık, açıklama, düzeltme…); aynı kimlik alan alan ezilir.</summary>
    public List<BuiltinRule> Builtin { get; set; } = new();
    /// <summary>Kural aileleri: aile kimliği → üye kimlikler.</summary>
    public Dictionary<string, List<string>> Aliases { get; set; } = new();
    public List<string> SensitivePaths { get; set; } = new();
    /// <summary>Remote YAML rule packs downloaded by "secscan update".</summary>
    public List<string> RemoteRulePacks { get; set; } = new();
}

public abstract class RuleBase
{
    public string Id { get; set; } = "";
    public string Title { get; set; } = "";
    public string Severity { get; set; } = "medium";
    public string Confidence { get; set; } = "medium";
    public string? Cwe { get; set; }
    public string? Owasp { get; set; }
    public string Message { get; set; } = "";
    public string? Remediation { get; set; }
    /// <summary>Sade dille ne olduğu; boşsa <see cref="Message"/> kullanılır.</summary>
    public string? Description { get; set; }
    /// <summary>Düzeltilmezse ne olabileceği.</summary>
    public string? Impact { get; set; }
    /// <summary>Düzeltirken dikkat edilecek yan etki.</summary>
    public string? Caution { get; set; }
    public List<string> References { get; set; } = new();
    public bool Disabled
    {
        get => _disabled;
        set { _disabled = value; DisabledSet = true; }
    }
    private bool _disabled;

    /// <summary>YAML'da <c>disabled</c> alanı yazıldı mı; yalnız başlığı ezen tanım önceki kapatmayı geri açmasın diye.</summary>
    [YamlIgnore] public bool DisabledSet { get; private set; }

    [YamlIgnore] public string DescriptionText => !string.IsNullOrWhiteSpace(Description) ? Description! : Message;

    /// <summary>Kuralın yüklendiği YAML dosyası (rules test kapsam raporu için).</summary>
    [YamlIgnore] public string? SourceFile { get; set; }

    [YamlIgnore] public Severity SeverityValue => SeverityParser.Parse(Severity);
    [YamlIgnore] public Confidence ConfidenceValue => SeverityParser.ParseConfidence(Confidence);
}

/// <summary>Yerleşik Roslyn analizörünün sabit metinleri. YAML'daki <c>severity</c> yok sayılır (önemi analizör belirler).</summary>
public sealed class BuiltinRule : RuleBase
{
}

/// <summary>Regex rule evaluated line by line (or on whole file when multiline=true).</summary>
public sealed class PatternRule : RuleBase
{
    /// <summary>SAST or CONFIG.</summary>
    public string Category { get; set; } = "SAST";
    public List<string> Files { get; set; } = new() { "**/*.cs" };
    public List<string> ExcludeFiles { get; set; } = new();
    /// <summary>Any of these regexes produces a finding.</summary>
    public List<string> Patterns { get; set; } = new();
    /// <summary>If the matched line also matches any of these, it is skipped.</summary>
    public List<string> NotPatterns { get; set; } = new();
    /// <summary>All of these must appear somewhere in the file for the rule to apply.</summary>
    public List<string> FileMustContain { get; set; } = new();
    /// <summary>If any of these appears in the file the rule is skipped (e.g. a global mitigation).</summary>
    public List<string> FileMustNotContain { get; set; } = new();
    public bool Multiline { get; set; }
    public bool CaseSensitive { get; set; }
    /// <summary>Snippets are always masked; kept for backwards compatibility of rule files.</summary>
    public bool Mask { get; set; }
    /// <summary>Sır kuralı: önem bağlama göre verilir, yer tutucular raporlanmaz (SecretContext).</summary>
    public bool Secret { get; set; }
    /// <summary>Git'te izlenen derleme çıktısı kopyalarında da (bin/obj/publish) çalışır (YAML: scan-build-output).</summary>
    public bool ScanBuildOutput { get; set; }
}

/// <summary>Method/constructor that must not receive untrusted (tainted) data.</summary>
public sealed class TaintSink : RuleBase
{
    /// <summary>sql, ssrf, path, command, redirect, deserialization, xss, ldap, xpath, log ...</summary>
    public string Kind { get; set; } = "";
    public List<string> Methods { get; set; } = new();
    public List<string> ObjectCreations { get; set; } = new();
    /// <summary>Optional regex matched against the receiver text (e.g. "File|Directory").</summary>
    public string? Receiver { get; set; }
    /// <summary>Argument indexes to inspect. Empty = all arguments.</summary>
    public List<int> Args { get; set; } = new();
}

/// <summary>
/// C# metotlarına Roslyn sözdizimi ağacı üzerinden uygulanan kural. Regex kuralından farkı: satır bölünmesi,
/// araya giren yorum/öznitelik, biçim farkı sonucu etkilemez; öznitelik, parametre ve HTTP fiili ayrı ayrı görülür.
/// Tüm koşullar (VE) sağlanırsa metodun imza satırında bulgu üretilir.
/// </summary>
public sealed class MethodRule : RuleBase
{
    public List<string> Files { get; set; } = new() { "**/*.cs" };
    public List<string> ExcludeFiles { get; set; } = new();
    /// <summary>action (varsayılan: controller'da public, static olmayan, [NonAction] olmayan) | controller | any</summary>
    public string Scope { get; set; } = "action";
    /// <summary>Metot adına uygulanan regex (kısmi eşleşme, büyük/küçük harf duyarsız).</summary>
    public string? Name { get; set; }
    /// <summary>Her girdi bir öznitelik adıyla tam eşleşmeli ("Attribute" eki ve namespace atılır). Liste VE, regex içi | VEYA.</summary>
    public List<string> HasAttribute { get; set; } = new();
    /// <summary>Bu regex'lerden birine uyan öznitelik varsa kural uygulanmaz.</summary>
    public List<string> MissingAttribute { get; set; } = new();
    /// <summary>Özniteliklerin aranacağı yer: method | class | both (varsayılan).</summary>
    public string AttributeScope { get; set; } = "both";
    /// <summary>Metodun kabul ettiği HTTP fiillerinden biri bu listede olmalı (GET, POST...). Fiil özniteliği yoksa her fiil kabul edilir;
    /// Web API 2 (ApiController) metotlarında Get*/Post*... ad öneki, önek yoksa POST.</summary>
    public List<string> HttpMethods { get; set; } = new();
    /// <summary>Verilirse metodun en az bir parametresi tüm alt koşullara uymalı.</summary>
    public ParameterMatch? Parameter { get; set; }
    /// <summary>Metot gövdesinde (yorumlar hariç) hepsi bulunmalı.</summary>
    public List<string> BodyContains { get; set; } = new();
    /// <summary>Metot gövdesinde biri bulunursa kural uygulanmaz.</summary>
    public List<string> BodyNotContains { get; set; } = new();

    [YamlIgnore] public IEnumerable<string> AllRegexes =>
        new[] { Name, Parameter?.Name, Parameter?.Type }.Where(x => x is not null).Select(x => x!)
            .Concat(HasAttribute).Concat(MissingAttribute).Concat(BodyContains).Concat(BodyNotContains)
            .Concat(Parameter?.HasAttribute ?? new()).Concat(Parameter?.MissingAttribute ?? new());
}

public sealed class ParameterMatch
{
    /// <summary>Parametre adına regex (kısmi; tam eşleşme için ^...$).</summary>
    public string? Name { get; set; }
    /// <summary>Parametre tipinin yazılışına regex (ör. ^string$).</summary>
    public string? Type { get; set; }
    public List<string> HasAttribute { get; set; } = new();
    public List<string> MissingAttribute { get; set; } = new();
}

public sealed class EolPackage
{
    public string Id { get; set; } = "";
    /// <summary>Exact NuGet/npm package name or regex when wrapped with slashes: /^Foo\..*/</summary>
    public string Name { get; set; } = "";
    public string Ecosystem { get; set; } = "NuGet";
    /// <summary>Optional: only versions lower than this are reported.</summary>
    public string? Below { get; set; }
    public string Severity { get; set; } = "medium";
    public string Message { get; set; } = "";
    public string? Replacement { get; set; }
    public List<string> References { get; set; } = new();
}

public sealed class EolFramework
{
    /// <summary>Regex matched against TargetFramework(s) values.</summary>
    public string Pattern { get; set; } = "";
    public string Severity { get; set; } = "high";
    public string Message { get; set; } = "";
}

/// <summary>Desteği bitmiş container imajı; pattern Dockerfile FROM satırındaki imaj referansına uygulanır.</summary>
public sealed class EolImage
{
    public string Id { get; set; } = "";
    public string Pattern { get; set; } = "";
    public string Severity { get; set; } = "medium";
    public string Message { get; set; } = "";
    public string? Replacement { get; set; }
    public List<string> References { get; set; } = new();
}

public sealed class DastCheck : RuleBase
{
    /// <summary>query, path, header, body</summary>
    public List<string> Inject { get; set; } = new() { "query" };
    public List<string> Payloads { get; set; } = new();
    /// <summary>Response body regexes that confirm the vulnerability.</summary>
    public List<string> Detect { get; set; } = new();
    /// <summary>When true, the finding is reported if the raw payload is reflected unencoded.</summary>
    public bool Reflection { get; set; }
    /// <summary>Only run with --active.</summary>
    public bool Active { get; set; } = true;
}

public sealed class RuleSet
{
    public List<PatternRule> Rules { get; } = new();
    /// <summary>Kural dosyalarında <c>disabled: true</c> ile kapatılan kimlikler; yerleşik analizör bulgularına da uygulanır.</summary>
    public HashSet<string> DisabledIds { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<TaintSink> Sinks { get; } = new();
    public List<MethodRule> MethodRules { get; } = new();
    public Dictionary<string, HashSet<string>> Sanitizers { get; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, HashSet<string>> Validators { get; } = new(StringComparer.OrdinalIgnoreCase);
    public HashSet<string> Sources { get; } = new(StringComparer.Ordinal);
    public List<EolPackage> Packages { get; } = new();
    public List<EolFramework> Frameworks { get; } = new();
    public List<EolImage> Images { get; } = new();
    public List<DastCheck> Dast { get; } = new();
    public List<string> SensitivePaths { get; } = new();
    public List<string> RemoteRulePacks { get; } = new();
    public List<string> LoadedFiles { get; } = new();
    public List<BuiltinRule> Builtin { get; } = new();
    /// <summary>Aile kimliği → üye kimlikler.</summary>
    public Dictionary<string, List<string>> Aliases { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Yüklenen kural dosyalarının (dosya adı + içerik, ada göre sıralı) SHA-256 özeti.</summary>
    public string Digest { get; set; } = "";

    /// <summary>Okunan kural dosyaları: klasör, dosya adı, içerik (klasör bazında özet için).</summary>
    internal List<(string Dir, string Name, string Content)> DigestParts { get; } = new();

    /// <summary>Yalnız <paramref name="includeDir"/> koşulunu sağlayan klasörlerdeki dosyaların özeti (<see cref="Digest"/> ile aynı yöntem).</summary>
    public string DigestOf(Func<string, bool> includeDir) =>
        RuleLoader.ComputeDigest(DigestParts.Where(p => includeDir(p.Dir)).Select(p => (p.Name, p.Content)).ToList());

    /// <summary>Kimliğin ait olduğu ailenin kimliği; alias yoksa kimliğin kendisi.</summary>
    public string FamilyOf(string ruleId)
    {
        foreach (var (family, members) in Aliases)
            if (members.Contains(ruleId, StringComparer.OrdinalIgnoreCase)) return family;
        return ruleId;
    }

    /// <summary>Yerleşik, desen, metot, taint ve DAST kurallarının ortak metin görünümü; yoksa null.</summary>
    public RuleText? TextOf(string ruleId)
    {
        RuleBase? r = Builtin.FirstOrDefault(b => b.Id.Equals(ruleId, StringComparison.OrdinalIgnoreCase));
        r ??= Rules.FirstOrDefault(b => b.Id.Equals(ruleId, StringComparison.OrdinalIgnoreCase));
        r ??= MethodRules.FirstOrDefault(b => b.Id.Equals(ruleId, StringComparison.OrdinalIgnoreCase));
        r ??= Sinks.FirstOrDefault(b => b.Id.Equals(ruleId, StringComparison.OrdinalIgnoreCase));
        r ??= Dast.FirstOrDefault(b => b.Id.Equals(ruleId, StringComparison.OrdinalIgnoreCase));
        if (r is null) return null;
        static string? N(string? s) => string.IsNullOrWhiteSpace(s) ? null : s;
        return new RuleText(r.Id, r.Title, N(r.DescriptionText), N(r.Impact), N(r.Remediation), N(r.Caution), N(r.Cwe), N(r.Owasp),
            r.References.ToList(), FamilyOf(r.Id));
    }

    public bool IsSanitizer(string kind, string methodName) =>
        (Sanitizers.TryGetValue(kind, out var s) && s.Contains(methodName)) ||
        (Sanitizers.TryGetValue("any", out var a) && a.Contains(methodName));

    public bool IsValidator(string kind, string methodName) =>
        (Validators.TryGetValue(kind, out var s) && s.Contains(methodName)) ||
        (Validators.TryGetValue("any", out var a) && a.Contains(methodName));
}

public static class RuleLoader
{
    public static string BuiltInDir => Path.Combine(AppContext.BaseDirectory, "rules");

    public static string UserDir => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "SecScan", "rules");

    public static IEnumerable<string> DefaultDirs(IEnumerable<string> extra)
    {
        yield return BuiltInDir;
        yield return UserDir;
        foreach (var e in extra) yield return e;
    }

    private static IDeserializer CreateDeserializer() => new DeserializerBuilder()
        .WithNamingConvention(HyphenatedNamingConvention.Instance)
        .IgnoreUnmatchedProperties()
        .Build();

    /// <summary>Parses and validates a rule pack (YAML syntax + regex compilation). Returns an error message or null.</summary>
    public static string? Validate(string yaml, out RulePack? pack)
    {
        pack = null;
        try
        {
            pack = CreateDeserializer().Deserialize<RulePack>(yaml);
        }
        catch (Exception ex)
        {
            return "YAML okunamadı: " + ex.GetBaseException().Message;
        }
        if (pack is null) return "Dosya boş.";

        var all = pack.Rules.Count + pack.Sinks.Count + pack.MethodRules.Count + pack.Dast.Count + pack.Packages.Count + pack.Frameworks.Count + pack.Images.Count
                  + pack.Builtin.Count + pack.Aliases.Count + pack.Sanitizers.Count + pack.Validators.Count + pack.Sources.Count + pack.SensitivePaths.Count + pack.RemoteRulePacks.Count;
        if (all == 0) return "Dosyada tanınan bir bölüm yok (rules, method-rules, sinks, builtin, aliases, sanitizers, validators, sources, packages, frameworks, images, dast, sensitive-paths).";

        foreach (var r in pack.Rules)
        {
            if (string.IsNullOrWhiteSpace(r.Id)) return "Her kuralın bir 'id' alanı olmalı.";
            if (r.Patterns.Count == 0) return $"{r.Id}: en az bir 'patterns' girdisi olmalı.";
            foreach (var p in r.Patterns.Concat(r.NotPatterns).Concat(r.FileMustContain).Concat(r.FileMustNotContain))
            {
                try { _ = new System.Text.RegularExpressions.Regex(p); }
                catch (ArgumentException ex) { return $"{r.Id}: geçersiz regex '{p}': {ex.Message}"; }
            }
        }
        foreach (var m in pack.MethodRules)
        {
            if (string.IsNullOrWhiteSpace(m.Id)) return "Her method-rules girdisi için 'id' gerekli.";
            if (m.Scope is not ("action" or "controller" or "any")) return $"{m.Id}: scope action|controller|any olmalı.";
            if (m.AttributeScope is not ("method" or "class" or "both")) return $"{m.Id}: attribute-scope method|class|both olmalı.";
            if (m.Name is null && m.HasAttribute.Count == 0 && m.Parameter is null && m.BodyContains.Count == 0 && m.HttpMethods.Count == 0)
                return $"{m.Id}: en az bir koşul (name, has-attribute, http-methods, parameter, body-contains) gerekli.";
            foreach (var p in m.AllRegexes)
            {
                try { _ = new System.Text.RegularExpressions.Regex(p); }
                catch (ArgumentException ex) { return $"{m.Id}: geçersiz regex '{p}': {ex.Message}"; }
            }
        }
        foreach (var s in pack.Sinks)
        {
            if (string.IsNullOrWhiteSpace(s.Id) || string.IsNullOrWhiteSpace(s.Kind)) return "Her sink için 'id' ve 'kind' gerekli.";
            if (s.Methods.Count == 0 && s.ObjectCreations.Count == 0) return $"{s.Id}: 'methods' veya 'object-creations' gerekli.";
        }
        foreach (var p in pack.Frameworks.Select(f => f.Pattern).Concat(pack.Images.Select(i => i.Pattern))
                     .Concat(pack.Packages.Where(e => e.Name.Length > 2 && e.Name.StartsWith('/') && e.Name.EndsWith('/')).Select(e => e.Name[1..^1])))
        {
            try { _ = new System.Text.RegularExpressions.Regex(p); }
            catch (ArgumentException ex) { return $"geçersiz regex '{p}': {ex.Message}"; }
        }
        foreach (var d in pack.Dast)
        {
            if (string.IsNullOrWhiteSpace(d.Id) || d.Payloads.Count == 0) return "Her DAST kontrolü için 'id' ve 'payloads' gerekli.";
            foreach (var p in d.Detect)
            {
                try { _ = new System.Text.RegularExpressions.Regex(p); }
                catch (ArgumentException ex) { return $"{d.Id}: geçersiz detect regex '{p}': {ex.Message}"; }
            }
        }
        return null;
    }

    public static RuleSet Load(IEnumerable<string> dirs)
    {
        var deserializer = CreateDeserializer();

        var set = new RuleSet();
        var rules = new Dictionary<string, PatternRule>(StringComparer.OrdinalIgnoreCase);
        var sinks = new Dictionary<string, TaintSink>(StringComparer.OrdinalIgnoreCase);
        var methodRules = new Dictionary<string, MethodRule>(StringComparer.OrdinalIgnoreCase);
        // Aynı id farklı bölümlerde (ör. önce rules, sonra method-rules) tanımlanırsa yalnız en son yüklenen kalır.
        var lastKind = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var dast = new Dictionary<string, DastCheck>(StringComparer.OrdinalIgnoreCase);
        var packages = new Dictionary<string, EolPackage>(StringComparer.OrdinalIgnoreCase);
        var images = new Dictionary<string, EolImage>(StringComparer.OrdinalIgnoreCase);
        var builtin = new Dictionary<string, BuiltinRule>(StringComparer.OrdinalIgnoreCase);
        var digestParts = new List<(string Name, string Content)>();

        foreach (var dir in dirs.Where(Directory.Exists))
        {
            var files = Directory.GetFiles(dir, "*.yaml", SearchOption.AllDirectories)
                .Concat(Directory.GetFiles(dir, "*.yml", SearchOption.AllDirectories))
                .Where(f => !IsInTestsFolder(dir, f))
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase);

            foreach (var file in files)
            {
                RulePack? pack;
                try
                {
                    var text = File.ReadAllText(file);
                    digestParts.Add((Path.GetFileName(file), text));
                    set.DigestParts.Add((dir, Path.GetFileName(file), text));
                    pack = deserializer.Deserialize<RulePack>(text);
                }
                catch (Exception ex)
                {
                    Log.Warn($"Kural dosyası okunamadı: {file} -> {ex.GetBaseException().Message}");
                    continue;
                }
                if (pack is null) continue;
                set.LoadedFiles.Add(file);

                foreach (var r in pack.Rules) { r.SourceFile = file; rules[r.Id] = r; lastKind[r.Id] = "rule"; }
                foreach (var s in pack.Sinks) { s.SourceFile = file; sinks[s.Id] = s; lastKind[s.Id] = "sink"; }
                foreach (var m in pack.MethodRules) { m.SourceFile = file; methodRules[m.Id] = m; lastKind[m.Id] = "method"; }
                foreach (var b in pack.Builtin)
                    builtin[b.Id] = builtin.TryGetValue(b.Id, out var prev) ? OverlayBuiltin(prev, b) : b;
                foreach (var (family, members) in pack.Aliases)
                {
                    if (!set.Aliases.TryGetValue(family, out var list)) set.Aliases[family] = list = new List<string>();
                    foreach (var m in members) if (!list.Contains(m, StringComparer.OrdinalIgnoreCase)) list.Add(m);
                }
                foreach (var d in pack.Dast) dast[d.Id] = d;
                foreach (var p in pack.Packages) packages[string.IsNullOrEmpty(p.Id) ? p.Name : p.Id] = p;
                foreach (var (k, v) in pack.Sanitizers) Merge(set.Sanitizers, k, v);
                foreach (var (k, v) in pack.Validators) Merge(set.Validators, k, v);
                foreach (var s in pack.Sources) set.Sources.Add(s);
                foreach (var i in pack.Images) images[string.IsNullOrEmpty(i.Id) ? i.Pattern : i.Id] = i;
                set.Frameworks.AddRange(pack.Frameworks);
                set.SensitivePaths.AddRange(pack.SensitivePaths);
                set.RemoteRulePacks.AddRange(pack.RemoteRulePacks);
            }
        }

        set.Rules.AddRange(rules.Values.Where(r => !r.Disabled && lastKind[r.Id] == "rule"));
        set.Builtin.AddRange(builtin.Values.Where(b => !b.Disabled));
        // Yalnız geçerli (en son yüklenen) tanım kapatır: kimliği başka bölümde yeniden tanımlanan kural kapalı sayılmaz.
        foreach (var id in rules.Values.Where(r => r.Disabled && lastKind[r.Id] == "rule").Select(r => r.Id)
                     .Concat(builtin.Values.Where(b => b.Disabled).Select(b => b.Id))
                     .Concat(sinks.Values.Where(s => s.Disabled && lastKind[s.Id] == "sink").Select(s => s.Id))
                     .Concat(methodRules.Values.Where(r => r.Disabled && lastKind[r.Id] == "method").Select(r => r.Id))) set.DisabledIds.Add(id);
        set.Sinks.AddRange(sinks.Values.Where(r => !r.Disabled && lastKind[r.Id] == "sink"));
        set.MethodRules.AddRange(methodRules.Values.Where(r => !r.Disabled && lastKind[r.Id] == "method"));
        set.Dast.AddRange(dast.Values.Where(r => !r.Disabled));
        set.Packages.AddRange(packages.Values);
        set.Images.AddRange(images.Values);
        set.Digest = ComputeDigest(digestParts);
        return set;
    }

    /// <summary>Sonraki tanım yalnız doldurduğu alanları öncekinin üstüne yazar (ekip yalnız başlığı değiştirebilsin).</summary>
    private static BuiltinRule OverlayBuiltin(BuiltinRule baseRule, BuiltinRule over)
    {
        static string? P(string? o, string? b) => string.IsNullOrWhiteSpace(o) ? b : o;
        baseRule.Title = string.IsNullOrWhiteSpace(over.Title) ? baseRule.Title : over.Title;
        baseRule.Message = string.IsNullOrWhiteSpace(over.Message) ? baseRule.Message : over.Message;
        baseRule.Description = P(over.Description, baseRule.Description);
        baseRule.Impact = P(over.Impact, baseRule.Impact);
        baseRule.Remediation = P(over.Remediation, baseRule.Remediation);
        baseRule.Caution = P(over.Caution, baseRule.Caution);
        baseRule.Cwe = P(over.Cwe, baseRule.Cwe);
        baseRule.Owasp = P(over.Owasp, baseRule.Owasp);
        if (over.References.Count > 0) baseRule.References = over.References;
        if (over.DisabledSet) baseRule.Disabled = over.Disabled;
        return baseRule;
    }

    internal static string ComputeDigest(List<(string Name, string Content)> parts)
    {
        using var sha = System.Security.Cryptography.SHA256.Create();
        foreach (var (name, content) in parts.OrderBy(p => p.Name, StringComparer.Ordinal).ThenBy(p => p.Content, StringComparer.Ordinal))
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes(name + "\n" + content.Replace("\r\n", "\n") + "\0");
            sha.TransformBlock(bytes, 0, bytes.Length, null, 0);
        }
        sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        return Convert.ToHexString(sha.Hash!).ToLowerInvariant();
    }

    /// <summary>Kural klasöründeki "tests" alt klasörleri kural testi örnekleridir (secscan rules test); kural olarak yüklenmez.</summary>
    public static bool IsInTestsFolder(string ruleDir, string file) =>
        Path.GetRelativePath(ruleDir, Path.GetDirectoryName(file)!)
            .Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            .Any(s => s.Equals("tests", StringComparison.OrdinalIgnoreCase));

    private static void Merge(Dictionary<string, HashSet<string>> target, string key, IEnumerable<string> values)
    {
        if (!target.TryGetValue(key, out var set))
            target[key] = set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var v in values) set.Add(v);
    }
}
