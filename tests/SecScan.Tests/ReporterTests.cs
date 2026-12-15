using System.Text;
using System.Text.Json;
using SecScan.Core;
using SecScan.Reporting;
using SecScan.Rules;
using SecScan.Triage;

namespace SecScan.Tests;

public sealed class ReporterTests
{
    private static ProjectInfo P(string id, ProjectRole role, string? name = null, string? dir = null, params string[] users) => new()
    {
        Id = id, Name = name ?? id, Dir = dir ?? id, Kind = ProjectKind.Csproj, Role = role, UsingApplications = users.ToList()
    };

    private static Finding F(string project, string rule = "R1", Severity sev = Severity.High, int line = 1, string? file = null,
        string cat = "SAST", bool notIn = false, string snippet = "var x = 1;", string? message = null) => new()
    {
        RuleId = rule, Title = "", Severity = sev, Confidence = Confidence.High, Category = cat, File = file ?? project + "/x.cs",
        Line = line, Snippet = snippet, Message = message ?? $"{rule} mesajı {line}", Project = project, NotInProject = notIn
    };

    private static Finding Sca(string project, string name = "Pkg", string version = "1.0", string advisory = "GHSA-1",
        Severity sev = Severity.High, bool direct = true, string scope = "unknown") => new()
    {
        RuleId = "SCA-VULN", Title = $"Zafiyetli bağımlılık: {name} {version}", Severity = sev, Confidence = Confidence.High, Category = "SCA",
        File = project + "/" + project + ".csproj", Project = project, Message = $"{name} {version}: {advisory}",
        Package = new PackageInfo("NuGet", name, version, direct, advisory, scope, false, "2.0")
    };

    private static RuleText Text(string id, string? caution = null) => new(id, $"{id} başlığı", $"{id} açıklaması", $"{id} etkisi",
        $"{id} düzeltmesi", caution, "CWE-89", "A03:2021 Injection", new List<string> { "https://example.org/ref" }, id);

    private static ReportModel Build(IEnumerable<ProjectInfo> projects, IEnumerable<Finding> findings, IEnumerable<RuleText>? texts = null,
        Severity min = Severity.Info, IEnumerable<EndpointInfo>? endpoints = null)
    {
        var raw = new RawResult { Source = "ornek" };
        raw.Projects.AddRange(projects);
        raw.Findings.AddRange(findings);
        foreach (var t in texts ?? Array.Empty<RuleText>()) raw.Rules[t.Id] = t;
        if (endpoints is not null) raw.Endpoints.AddRange(endpoints);
        return Triage.Triage.Build(raw, new TriageOptions { MinSeverity = min });
    }

    private static readonly ProjectInfo[] FullProjects =
    {
        P("api", ProjectRole.Application, "Api", "Api", "api"),
        P("legacy", ProjectRole.Application, "Legacy", "Legacy", "legacy"),
        P("core", ProjectRole.Library, "Core", "Core", "api", "legacy"),
        P("own", ProjectRole.Library, "Own", "Own", "api"),
        P("tests", ProjectRole.Test, "Tests", "Tests")
    };

    private static ReportModel FullModel() => Build(FullProjects, new[]
    {
        F("api", "R1"), F("legacy", "R2", Severity.Medium), F("core", "R3", Severity.Critical), F("own", "R4", Severity.Low),
        F("tests", "R5"), Sca("api")
    }, new[] { Text("R1"), Text("R2"), Text("R3"), Text("R4"), Text("R5") }, endpoints: new[]
    {
        new EndpointInfo { Controller = "Home", Action = "Index", HttpMethod = "GET", Route = "home/index", Auth = "anonymous", File = "legacy/HomeController.cs", Line = 7, Project = "legacy", NotInProject = true }
    });

    /// <summary>Kartın &lt;details&gt; bloğu (iç içe details dahil, dengeli).</summary>
    private static string Card(string html, string groupId)
    {
        var at = html.IndexOf($"id=\"{groupId}\"", StringComparison.Ordinal);
        Assert.True(at >= 0, $"Kart yok: {groupId}");
        var start = html.LastIndexOf("<details", at, StringComparison.Ordinal);
        var depth = 0;
        var i = start;
        while (true)
        {
            var open = html.IndexOf("<details", i, StringComparison.Ordinal);
            var close = html.IndexOf("</details>", i, StringComparison.Ordinal);
            if (open >= 0 && open < close) { depth++; i = open + 8; continue; }
            depth--;
            i = close + "</details>".Length;
            if (depth == 0) return html[start..i];
        }
    }

    private static string Summary(string card) =>
        card[(card.IndexOf("<summary>", StringComparison.Ordinal))..(card.IndexOf("</summary>", StringComparison.Ordinal))];

    [Fact]
    public void Html_HasSectionsInOrder()
    {
        var m = FullModel();
        var html = Reporter.Html(m);
        var markers = new[]
        {
            "id=\"summary\"", "id=\"top10\"", "class=\"app\" data-project=\"api\"", "kütüphane: Own", "class=\"app\" data-project=\"legacy\"",
            "id=\"shared-libs\"", "id=\"test-projects\"", "id=\"packages\"", "id=\"endpoints\""
        };
        var positions = markers.Select(x => html.IndexOf(x, StringComparison.Ordinal)).ToList();
        for (var i = 0; i < markers.Length; i++) Assert.True(positions[i] >= 0, $"Eksik: {markers[i]}");
        Assert.Equal(positions.OrderBy(p => p), positions);

        // Kartlar doğru bölümde.
        var core = m.SharedLibraries.Single().Groups.Single().GroupId;
        Assert.True(html.IndexOf($"id=\"{core}\"", StringComparison.Ordinal) > positions[5]);
        var sca = m.Packages.Main.Single().Group.GroupId;
        Assert.True(html.IndexOf($"id=\"{sca}\"", StringComparison.Ordinal) > positions[7]);
        // Test projeleri ve envanter kapalı.
        Assert.Matches("<section id=\"test-projects\"><details>", html);
        Assert.Matches("<section id=\"endpoints\"><details>", html);
    }

    [Fact]
    public void Html_CardShowsCountsAndDistribution()
    {
        var m = Build(new[] { P("api", ProjectRole.Application, "Api", "Api", "api") }, new[]
        {
            F("api", "R1", Severity.High, 10, "api/a.cs"), F("api", "R1", Severity.High, 20, "api/a.cs"), F("api", "R1", Severity.Medium, 5, "api/b.cs")
        }, new[] { Text("R1") });
        var g = Assert.Single(m.Groups);
        var card = Card(Reporter.Html(m), g.GroupId);
        Assert.StartsWith($"<details class=\"g High\" id=\"{g.GroupId}\" data-sev=\"High\" data-project=\"api\" data-cat=\"SAST\">", card);
        var summary = Summary(card);
        Assert.Contains("R1 başlığı", summary);
        Assert.Contains(">R1<", summary);
        Assert.Contains("3 yer · 2 dosya", summary);
        Assert.Contains("2 YÜKSEK · 1 ORTA", summary);
        Assert.Contains("<p class=\"fix\"><b>Çözüm:</b> R1 düzeltmesi</p>", card);
        Assert.Contains("R1 açıklaması", card);
        Assert.Contains("R1 etkisi", card);
        // Dosya → kalem; farklı önemli kaleme rozet.
        Assert.Contains("api/a.cs", card);
        Assert.Contains("api/b.cs", card);
        Assert.Equal(1, Count(card[card.IndexOf("</summary>", StringComparison.Ordinal)..], "class=\"badge b-Medium\""));
    }

    [Fact]
    public void Html_CautionOnlyWhenPresent()
    {
        var m = Build(new[] { P("api", ProjectRole.Application, "Api", "Api", "api") }, new[] { F("api", "R1"), F("api", "R2") },
            new[] { Text("R1", "Parametre sınırına dikkat."), Text("R2") });
        var html = Reporter.Html(m);
        var r1 = Card(html, m.Groups.Single(g => g.RuleId == "R1").GroupId);
        var r2 = Card(html, m.Groups.Single(g => g.RuleId == "R2").GroupId);
        Assert.Contains("Düzeltirken dikkat", r1);
        Assert.Contains("Parametre sınırına dikkat.", r1);
        Assert.DoesNotContain("Düzeltirken dikkat", r2);
    }

    [Fact]
    public void Html_ItemsBeyond20Collapsed()
    {
        var m = Build(new[] { P("api", ProjectRole.Application, "Api", "Api", "api") },
            Enumerable.Range(101, 25).Select(l => F("api", "R1", Severity.High, l)), new[] { Text("R1") });
        var card = Card(Reporter.Html(m), Assert.Single(m.Groups).GroupId);
        var more = card.IndexOf("<details class=\"more\"><summary>… +5 yer daha</summary>", StringComparison.Ordinal);
        Assert.True(more > 0);
        Assert.True(card.IndexOf(">satır 120<", StringComparison.Ordinal) is var a && a > 0 && a < more);
        Assert.True(card.IndexOf(">satır 121<", StringComparison.Ordinal) > more);
        Assert.True(card.IndexOf(">satır 125<", StringComparison.Ordinal) > more);
    }

    [Fact]
    public void Html_NotInProjectLabelAndSummaryLine()
    {
        var m = Build(new[] { P("legacy", ProjectRole.Application, "Legacy", "Legacy", "legacy") },
            new[] { F("legacy", "R1", Severity.High, 7, "legacy/Old/Unused.cs", notIn: true), F("legacy", "R1", Severity.High, 9) }, new[] { Text("R1") });
        var html = Reporter.Html(m);
        Assert.Contains("projede olmayan dosyalardan 1 bulgu (önemi düşürüldü)", html);
        var card = Card(html, Assert.Single(m.Groups).GroupId);
        Assert.Equal(1, Count(card, "class=\"nip\">projede yok<"));
    }

    [Fact]
    public void Html_EscapesFindingDerivedText()
    {
        var m = Build(new[] { P("api", ProjectRole.Application, "Api", "Api", "api") },
            new[] { F("api", "R1", snippet: "<script>alert(1)</script>", message: "a<b>c", file: "api/<x>.cs") },
            new[] { Text("R1") with { Description = "<img src=x>" } });
        var html = Reporter.Html(m);
        Assert.DoesNotContain("<script>alert", html);
        Assert.DoesNotContain("<img src=x>", html);
        Assert.DoesNotContain("a<b>c", html);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html);
        Assert.Contains("api/&lt;x&gt;.cs", html);
    }

    [Fact]
    public void Html_DuplicateAppNamesAndRootLabelled()
    {
        var m = Build(new[]
        {
            P("a/api.csproj", ProjectRole.Application, "Api", "a", "a/api.csproj"), P("b/api.csproj", ProjectRole.Application, "Api", "b", "b/api.csproj")
        }, new[] { F("a/api.csproj"), F("b/api.csproj"), F(".", file: "tool.cs") }, new[] { Text("R1") });
        var html = Reporter.Html(m);
        Assert.Contains("Api (a)", html);
        Assert.Contains("Api (b)", html);
        Assert.Contains("(kök klasör)", html);
        Assert.Contains("class=\"app\" data-project=\"a/api.csproj\"", html);
        Assert.Contains("class=\"app\" data-project=\".\"", html);
    }

    [Fact]
    public void Html_PackageSecondaryNoteAndFilters()
    {
        var m = Build(new[] { P("web", ProjectRole.Application, "Web", "web", "web") },
            new[] { Sca("web", "a"), Sca("web", "b", direct: false) });
        var html = Reporter.Html(m);
        Assert.Contains("Dolaylı ve geliştirme bağımlılıkları", html);
        Assert.Contains("package.json'daki ayrıma dayanır; paketlenen ön yüzde yanılabilir", html);
        Assert.Contains("id=\"q\"", html);
        Assert.Contains("id=\"proj\"", html);
        Assert.Contains("id=\"cat\"", html);
        Assert.Contains("önerilen: 2.0", html);
    }

    [Fact]
    public void Markdown_FirstFivePlacesThenCount()
    {
        var m = Build(new[] { P("api", ProjectRole.Application, "Api", "Api", "api") },
            Enumerable.Range(101, 8).Select(l => F("api", "R1", Severity.High, l)), new[] { Text("R1") });
        var md = Reporter.Markdown(m);
        for (var l = 101; l <= 105; l++) Assert.Contains($"api/x.cs:{l}`", md);
        Assert.DoesNotContain("api/x.cs:106`", md);
        Assert.Contains("… +3 yer daha", md);
        Assert.Contains("8 yer · 1 dosya", md);
        Assert.Contains("## Uygulama: Api", md);
    }

    [Fact]
    public void Markdown_SizeBounded()
    {
        // 30 kural × 10 uygulama = 300 grup; toplam 5.000 bulgu. Metin uzunlukları gerçek kurallara yakın.
        var projects = Enumerable.Range(0, 10).Select(i => P($"src/proje{i:00}/proje{i:00}.csproj", ProjectRole.Application,
            $"Proje{i:00}", $"src/proje{i:00}", $"src/proje{i:00}/proje{i:00}.csproj")).ToList();
        var texts = Enumerable.Range(0, 30).Select(r => new RuleText($"CS-KURAL-{r:000}", $"Kural {r} başlığı: örnek güvenlik açığı",
            new string('a', 120) + " açıklama", new string('e', 100) + " etki", new string('d', 220) + " düzeltme",
            r % 3 == 0 ? new string('c', 140) + " dikkat" : null, "CWE-89", "A03:2021 Injection",
            new List<string> { "https://example.org/a", "https://example.org/b" }, $"CS-KURAL-{r:000}")).ToList();
        var findings = new List<Finding>();
        for (var n = 0; n < 5000; n++)
        {
            var g = n % 300;
            var p = projects[g % 10];
            findings.Add(F(p.Id, $"CS-KURAL-{g / 10:000}", (Severity)(n % 5), 10 + n,
                $"{p.Dir}/Controllers/Siparis{n % 40:00}Controller.cs",
                snippet: "var sql = \"SELECT * FROM Siparis WHERE Id = \" + id + \" AND Durum = 1\";",
                message: $"Siparis{n % 40:00}Controller.Getir: kullanıcı girdisi SQL metnine ekleniyor (satır {10 + n})."));
        }
        var m = Build(projects, findings, texts);
        Assert.Equal(300, m.Groups.Count);
        var md = Reporter.Markdown(m);
        var bytes = Encoding.UTF8.GetByteCount(md);
        Assert.True(bytes <= 400 * 1024, $"Markdown {bytes} bayt");
        Assert.Equal(300, Count(md, "\n#### "));
    }

    [Fact]
    public void Json_KeepsLegacyFields()
    {
        var longMessage = string.Join(" ", Enumerable.Repeat("Uzun mesaj parçası;", 60));
        var m = Build(FullProjects, new[] { F("api", "R1", message: longMessage), F("api", "R1", line: 2), F("legacy", "R2") },
            new[] { Text("R1"), Text("R2") }, endpoints: FullModel().Result.Endpoints);
        using var doc = JsonDocument.Parse(Reporter.Json(m));
        var root = doc.RootElement;
        foreach (var name in new[] { "Source", "Target", "StartedAt", "DurationSeconds", "Summary", "Findings", "Endpoints" })
            Assert.True(root.TryGetProperty(name, out _), name);
        Assert.Equal(new[] { "Info", "Low", "Medium", "High", "Critical" }, root.GetProperty("Summary").EnumerateObject().Select(p => p.Name));
        Assert.Equal(3, root.GetProperty("Findings").GetArrayLength());
        var legacy = new[] { "RuleId", "Title", "Severity", "Confidence", "Category", "File", "Line", "Snippet", "Message", "Remediation", "Cwe",
            "Owasp", "References", "Tags", "Location", "Fingerprint" };
        foreach (var f in root.GetProperty("Findings").EnumerateArray())
            foreach (var name in legacy) Assert.True(f.TryGetProperty(name, out _), name);
        Assert.Contains(root.GetProperty("Findings").EnumerateArray(), f => f.GetProperty("Message").GetString() == longMessage);
        var e = root.GetProperty("Endpoints")[0];
        foreach (var name in new[] { "Controller", "Action", "HttpMethod", "Route", "Auth", "AuthCommentedOut", "File", "Line", "Parameters", "RequiresAuth" })
            Assert.True(e.TryGetProperty(name, out _), name);
    }

    [Fact]
    public void Json_HasNewFields()
    {
        var m = Build(FullProjects, new[] { F("api", "R1", Severity.High, 1), F("api", "R1", Severity.Medium, 2, notIn: true), F("core", "R3", Severity.Low), F("core", "R3", Severity.Info, 5) },
            new[] { Text("R1", "dikkat"), Text("R3") }, min: Severity.Low);
        using var doc = JsonDocument.Parse(Reporter.Json(m));
        var root = doc.RootElement;

        var f = root.GetProperty("Findings").EnumerateArray().First(x => x.GetProperty("RuleId").GetString() == "R1");
        Assert.StartsWith("G-", f.GetProperty("GroupId").GetString());
        Assert.StartsWith("I-", f.GetProperty("ItemId").GetString());
        Assert.Equal("api", f.GetProperty("Project").GetString());
        Assert.False(f.GetProperty("Suppressed").GetBoolean());
        Assert.Equal(JsonValueKind.Null, f.GetProperty("SuppressedReason").ValueKind);
        Assert.Equal("R1 mesajı 1", f.GetProperty("Detail").GetString());
        Assert.False(f.GetProperty("NotInProject").GetBoolean());
        Assert.Equal("R1", f.GetProperty("RuleFamily").GetString());
        Assert.Contains(root.GetProperty("Findings").EnumerateArray(), x => x.GetProperty("NotInProject").GetBoolean());

        var groups = root.GetProperty("Groups").EnumerateArray().ToList();
        Assert.Equal(2, groups.Count);
        var g = groups.Single(x => x.GetProperty("RuleId").GetString() == "R1");
        Assert.Equal(m.Groups.Single(x => x.RuleId == "R1").GroupId, g.GetProperty("GroupId").GetString());
        Assert.Equal("api", g.GetProperty("Project").GetString());
        Assert.Equal("R1 başlığı", g.GetProperty("Title").GetString());
        Assert.Equal("R1 açıklaması", g.GetProperty("Description").GetString());
        Assert.Equal("R1 etkisi", g.GetProperty("Impact").GetString());
        Assert.Equal("R1 düzeltmesi", g.GetProperty("Remediation").GetString());
        Assert.Equal("dikkat", g.GetProperty("Caution").GetString());
        Assert.Equal("High", g.GetProperty("Severity").GetString());
        Assert.Equal(1, g.GetProperty("Distribution").GetProperty("High").GetInt32());
        Assert.Equal(1, g.GetProperty("Distribution").GetProperty("Low").GetInt32()); // projede yok: Medium → Low
        Assert.Equal(2, g.GetProperty("ItemIds").GetArrayLength());

        var projects = root.GetProperty("Projects").EnumerateArray().ToDictionary(x => x.GetProperty("Id").GetString()!);
        Assert.Equal("application", projects["api"].GetProperty("Role").GetString());
        Assert.Equal("library", projects["core"].GetProperty("Role").GetString());
        Assert.Equal("test", projects["tests"].GetProperty("Role").GetString());
        Assert.Equal("Core", projects["core"].GetProperty("Name").GetString());
        Assert.Equal(new[] { "api", "legacy" }, projects["core"].GetProperty("UsingApplications").EnumerateArray().Select(x => x.GetString()));

        Assert.Equal(1, root.GetProperty("SuppressedSummary").GetProperty("MinSeverity").GetInt32());
    }

    [Fact]
    public void FailOn_UnchangedByGrouping()
    {
        var m = Build(FullProjects, new[]
        {
            F("api", "R1", Severity.Critical, 1), F("api", "R1", Severity.Critical, 1, message: "aynı kalem"), F("legacy", "R2", Severity.Medium),
            F("core", "R3", Severity.Low, notIn: true), Sca("api", sev: Severity.High), Sca("api", "dolayli", direct: false, sev: Severity.Medium)
        }, min: Severity.Medium);
        var grouped = new ScanResult();
        grouped.Findings.AddRange(m.Groups.SelectMany(g => g.Items).SelectMany(i => i.Findings));
        grouped.HiddenByMinSeverity.AddRange(m.Result.HiddenByMinSeverity);
        Assert.Equal(m.Result.Findings.Count, grouped.Findings.Count);
        foreach (var t in Enum.GetValues<Severity>())
            Assert.Equal(Triage.Triage.FailsOn(m.Result, t), Triage.Triage.FailsOn(grouped, t));
    }

    private static readonly string[] UnsafeRefs =
    {
        "javascript:alert(1)", "JAVASCRIPT:alert(2)", "data:text/html,<script>alert(3)</script>", "vbscript:msgbox(4)", "/goreli/yol", "goreli.html"
    };

    [Fact]
    public void References_OnlyHttpAndHttpsAreLinks()
    {
        var refs = UnsafeRefs.Append("https://example.org/ok").Append("HTTP://example.org/buyuk").ToList();
        var m = Build(new[] { P("api", ProjectRole.Application, "Api", "Api", "api") }, new[] { F("api", "R1") },
            new[] { Text("R1") with { References = refs } });

        var html = Reporter.Html(m);
        Assert.Contains("<a href=\"https://example.org/ok\"", html);
        Assert.Contains("<a href=\"HTTP://example.org/buyuk\"", html);
        foreach (var r in UnsafeRefs)
            Assert.DoesNotContain("href=\"" + r.Replace("<", "&lt;").Replace(">", "&gt;"), html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("href=\"javascript:", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("href=\"data:", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("href=\"vbscript:", html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("<script>alert(3)", html);
        Assert.Contains("javascript:alert(1)", html); // düz metin olarak görünür
        Assert.Contains("data:text/html,&lt;script&gt;alert(3)&lt;/script&gt;", html);

        var md = Reporter.Markdown(m);
        Assert.Contains("<https://example.org/ok>", md);
        foreach (var r in UnsafeRefs)
        {
            Assert.DoesNotContain("<" + r + ">", md);
            Assert.Contains("`" + r + "`", md);
        }
    }

    private static int Count(string s, string sub)
    {
        var n = 0;
        for (var i = s.IndexOf(sub, StringComparison.Ordinal); i >= 0; i = s.IndexOf(sub, i + sub.Length, StringComparison.Ordinal)) n++;
        return n;
    }

    private static Finding Dead(Finding f)
    {
        f.Unused = true;
        f.UnusedMember = "Helper.Old";
        return f;
    }

    [Fact]
    public void Unused_CardAndItemsLabelled_LiveFirst_SeverityUnchanged()
    {
        var m = Build(FullProjects, new[]
        {
            Dead(F("api", "R1", Severity.Critical)), F("api", "R2", Severity.Medium, 1, snippet: "canli();"), Dead(F("api", "R2", Severity.High, 2, snippet: "olu();"))
        }, new[] { Text("R1"), Text("R2") });

        Assert.Equal(new[] { "R2", "R1" }, m.Groups.Select(g => g.RuleId)); // tümü kullanılmayan kodda olan kart sonda
        Assert.Equal(new[] { "R2", "R1" }, m.Top10.Select(g => g.RuleId));
        var dead = m.Groups.Single(g => g.RuleId == "R1");
        var mixed = m.Groups.Single(g => g.RuleId == "R2");
        Assert.True(dead.Unused);
        Assert.Equal(Severity.Critical, dead.Severity);
        Assert.False(mixed.Unused);
        Assert.Equal(1, mixed.UnusedCount);
        Assert.Equal(new[] { false, true }, mixed.Items.Select(i => i.Unused));
        Assert.Equal("Helper.Old", mixed.Items[1].UnusedMember);

        var html = Reporter.Html(m);
        Assert.Contains("id=\"hideUnused\"", html);
        Assert.Contains("KULLANILMIYOR", Summary(Card(html, dead.GroupId)));
        Assert.Contains("1 yer kullanılmayan kodda", Summary(Card(html, mixed.GroupId)));
        Assert.Contains("Helper.Old", Card(html, mixed.GroupId));
        Assert.Contains("<small>1 kullanılmayan kodda</small>", html);

        var md = Reporter.Markdown(m);
        Assert.Contains("KULLANILMIYOR: `Helper.Old`", md);
        Assert.Contains("| 🔴 KRİTİK | 1 | 1 | 1 |", md);
    }

    [Fact]
    public void Unused_NothingShownWhenNoDeadCode()
    {
        var m = FullModel();
        Assert.DoesNotContain("id=\"hideUnused\"", Reporter.Html(m));
        Assert.DoesNotContain("ullanılmayan", Reporter.Markdown(m));
    }

    [Fact]
    public void Json_HasUnusedFields()
    {
        var m = Build(FullProjects, new[] { Dead(F("api", "R1")), F("api", "R2") }, new[] { Text("R1"), Text("R2") });
        using var doc = JsonDocument.Parse(Reporter.Json(m));
        var root = doc.RootElement;
        Assert.Equal(1, root.GetProperty("UnusedSummary").GetProperty("High").GetInt32());
        var f = root.GetProperty("Findings").EnumerateArray().Single(x => x.GetProperty("RuleId").GetString() == "R1");
        Assert.True(f.GetProperty("Unused").GetBoolean());
        Assert.Equal("Helper.Old", f.GetProperty("UnusedMember").GetString());
        var g = root.GetProperty("Groups").EnumerateArray().Single(x => x.GetProperty("RuleId").GetString() == "R1");
        Assert.Equal(1, g.GetProperty("UnusedCount").GetInt32());
    }

    [Fact]
    public void Html_HeaderMetaKeepsHeaderColour()
    {
        var html = Reporter.Html(FullModel());
        // The cards' grey .meta colour must not reach the header, whose background is dark.
        Assert.Matches(@"header \.meta\{[^}]*color:inherit", html);
    }
}
