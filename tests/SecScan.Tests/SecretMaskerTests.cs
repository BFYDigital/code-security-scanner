using SecScan.Analyzers;
using SecScan.Core;

namespace SecScan.Tests;

/// <summary>Maskelenen satırda sırrın hiçbir parçası kalmamalı; sır olmayan metin okunur kalmalı.</summary>
public sealed class SecretMaskerTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "secscan-mask-" + Guid.NewGuid().ToString("N"));

    public SecretMaskerTests() => Directory.CreateDirectory(_dir);

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    [Theory]
    // Virgül, boşluk, tek tırnak ve XML varlığı değeri bitirmez.
    [InlineData("appsettings.json", """ "Db": "Server=db;Password=a1b2,c3 d4'e5;Database=x" """, """ "Db": "Server=db;Password=****;Database=x" """)]
    [InlineData("appsettings.json", """ "Password": "a1 b2,c3;d4", "Port": 25 """, """ "Password": "****", "Port": 25 """)]
    [InlineData("appsettings.json", """ "Password": "a1\"b2" """, """ "Password": "****" """)]
    [InlineData("Web.config", """<add connectionString="Server=a;Password=a1&amp;b2;Database=x" />""", """<add connectionString="Server=a;Password=****;Database=x" />""")]
    [InlineData("Web.config", """<add connectionString="Server=a;Password='a1;b2';Database=x" />""", """<add connectionString="Server=a;Password='****';Database=x" />""")]
    [InlineData(".env", "DB_PASSWORD=a1 b2,c3;d4", "DB_PASSWORD=****")]
    [InlineData("docker-compose.yml", "  DB: Server=db;Password=a1 b2;Database=x", "  DB: Server=db;Password=****;Database=x")]
    // Anahtar sözcüğü adın içinde geçebilir.
    [InlineData("appsettings.json", """ "SentryDsn": "https://a1b2@host/1" """, """ "SentryDsn": "****" """)]
    [InlineData("appsettings.json", """ "JwtSecretValue": "a1b2" """, """ "JwtSecretValue": "****" """)]
    [InlineData("Web.config", """<add key="SmtpPassword" value="a1 b2" />""", """<add key="SmtpPassword" value="****" />""")]
    [InlineData("Web.config", "<Password>a1 b2</Password>", "<Password>****</Password>")]
    // Kaynak kod.
    [InlineData("A.cs", """var password = "a1,b2 c3";""", """var password = "****";""")]
    [InlineData("A.cs", """var password = "a1\"b2";""", """var password = "****";""")]
    [InlineData("A.cs", "var password = @\"a1\"\"b2\";", "var password = @\"****\";")]
    [InlineData("A.cs", """var passwd = "a1b2";""", """var passwd = "****";""")]
    [InlineData("A.cs", """if (token == "a1 b2") return;""", """if (token == "****") return;""")]
    [InlineData("A.cs", "  Server=db;Password=a1 b2;Database=x", "  Server=db;Password=****;Database=x")]
    [InlineData("A.cs", """var j = "{\"password\":\"a1 b2\",\"n\":1}";""", """var j = "{\"password\":\"****\",\"n\":1}";""")]
    [InlineData("A.cs", """new SymmetricSecurityKey(Encoding.UTF8.GetBytes("a1 b2"))""", """new SymmetricSecurityKey(Encoding.UTF8.GetBytes("****"))""")]
    [InlineData("a.js", """const k = "AKIAABCDEFGHIJKLMNOP";""", """const k = "****";""")]
    public void Mask_HidesWholeValue(string path, string line, string expected)
    {
        var masked = SecretMasker.Mask(line, path);
        Assert.Equal(expected, masked);
        Assert.Equal(masked, SecretMasker.Mask(masked, path)); // ikinci kez uygulanınca değişmez
    }

    [Theory]
    [InlineData("A.cs", """var password = user.Password, name = "abc def";""")]
    [InlineData("A.cs", """_log.Info("password: " + model.Password);""")]
    [InlineData("A.cs", """var u = $"{host}?token={token}&page=1";""")]
    [InlineData("A.cs", """var password = "";""")]
    [InlineData("A.cs", """var cmd = new SqlCommand("SELECT * FROM T WHERE Id = " + id);""")]
    [InlineData("appsettings.json", """ "AllowedHosts": "*", "Password": "" """)]
    [InlineData("Web.config", """<add key="Theme" value="dark" />""")]
    [InlineData("Web.config", """<compilation debug="true" />""")]
    public void Mask_KeepsEverythingElse(string path, string line) =>
        Assert.Equal(line, SecretMasker.Mask(line, path));

    [Fact]
    public async Task RawFile_ContainsNoPartOfTheSecrets()
    {
        File.WriteAllText(Path.Combine(_dir, "appsettings.json"), """
            {
              "ConnectionStrings": { "Default": "Server=db01.corp;User Id=app;Password=FAKEaa1,FAKEbb2 FAKEcc3;" },
              "SentryDsn": "https://FAKEdd4@sentry.corp/1",
              "JwtSecretValue": "FAKEee5 FAKEff6"
            }
            """);
        var raw = await ScanRunner.ScanAsync(new ScanOptions { SourcePath = _dir, Sca = false, IgnoreUserRules = true });
        var text = File.ReadAllText(RawStore.Write(raw, Path.Combine(_dir, "out")));
        Assert.Contains("CFG-SECRET-002", text);
        Assert.DoesNotContain("FAKE", text);
    }
}
