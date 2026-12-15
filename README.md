# SecScan

.NET ile yazılmış, kural tabanlı ve genişletilebilir güvenlik tarayıcı. Tek komutla:

| Modül | Ne yapar | Kaynak |
|---|---|---|
| **SAST** | C# kodunu Roslyn ile sözdizimsel olarak analiz eder: endpoint/yetki envanteri, prosedürler arası taint (veri akışı) analizi, SQL string birleştirme, SSRF, path traversal, upload doğrulaması + regex kuralları (JWT, CORS, kripto, deserialization, JS/TS XSS…) | `rules/csharp/*.yaml` + yerleşik analizörler |
| **SCA** | NuGet (`csproj`/`Directory.Packages.props`; **geçişli** bağımlılıklar `packages.lock.json` veya `obj/project.assets.json`'dan; eski projelerde `packages.config`), npm (`package-lock.json` v1–v3, `yarn.lock` v1/berry, `pnpm-lock.yaml`; lock yoksa `package.json` aralığının alt sınırı, "yaklaşık" işaretli), istemci tarafı kütüphaneler (`libman.json` ve `wwwroot`/`Scripts` altındaki jQuery, Bootstrap, CKEditor, TinyMCE… dosya başlıkları) ve Dockerfile `FROM` imajlarını **güncel** zafiyet veritabanlarına karşı kontrol eder | [OSV.dev](https://osv.dev) (GitHub Advisory, NVD, NuGet, npm…; CVSS v3 ve v4), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (sahada istismar edilenler), [FIRST EPSS](https://www.first.org/epss/) (istismar olasılığı), `rules/sca/eol.yaml` (EOL paket/framework/container imajı) |
| **CONFIG** | `appsettings*.json`, `web.config`, `nuget.config`, `Dockerfile`, `.env` … içinde düz metin parola, TLS kapatma, ayrıntılı hata, root container vb. | `rules/config/*.yaml` |
| **DAST** | Çalışan uygulamaya istek atar: yetki atlatma (kaynakta `[Authorize]` olup token'sız 2xx dönenler), JWT `alg=none`/imzasız token, CORS origin yansıtma, güvenlik başlıkları, açık Swagger/.git/appsettings, `--active` ile SQLi/LFI/XSS/SSTI/SSRF/Command injection payload'ları | `rules/dast/*.yaml` |

Rapor: **HTML** (filtrelenebilir), **Markdown**, **JSON**. Raporlarda bulunan gizli değerler maskelenir.

## Arayüz (önerilen kullanım)

Üç yoldan biriyle açın; tarayıcıda **http://127.0.0.1:5199** açılır (yalnızca bu bilgisayardan erişilebilir):

1. **Çift tıkla:** `SecScan-UI.cmd`
2. **Visual Studio:** `SecScan.slnx`'i açın → Solution Explorer'da **SecScan.Web**'e sağ tık → *Set as Startup Project* → **F5**
3. **Komut satırı:** `dotnet run --project src\SecScan.Web`

Sekmeler:

| Sekme | Ne yapar |
|---|---|
| **Yeni Tarama** | **Yerel klasör** (yazın veya **📁 Gözat**) ya da **Git repository** (bağlantı → repository → branch) seçin, tarama türlerini işaretleyin, **Taramayı Başlat**. İlerleme canlı akar; bitince özet ve rapor sayfada açılır (HTML/MD/JSON indirilebilir). DAST için hedef adres, OpenAPI ve token alanları açılır. |
| **Raporlar** | Önceki taramalar (`reports/` klasörü), önem dağılımıyla; görüntüle / sil. |
| **Bağlantılar** | GitHub (Enterprise dahil), GitLab (self-hosted dahil) ve Bitbucket Cloud hesaplarını erişim token'ı ile bağla; test et / düzenle / sil. |
| **Kurallar** | Şablondan yeni kural oluştur (regex, config, taint sink, sanitizer, yasaklı paket, DAST atağı), **Doğrula** ve **Kaydet**. Eklenen kurallar listelenir, düzenlenir/silinir; yüklü tüm kurallar aranabilir. |
| **Zafiyet Verisi** | CISA KEV kataloğunu ve OSV önbelleğini yeniler, uzak kural paketlerini indirir. |

### Git repository tarama

| Sağlayıcı | Token | Gerekli izinler |
|---|---|---|
| **GitHub** / GitHub Enterprise | Personal access token (fine-grained önerilir) | *Contents: Read-only* (classic: `repo`) |
| **GitLab** / self-hosted | Personal, grup veya proje access token'ı | `read_api`, `read_repository` |
| **Bitbucket Cloud** | Atlassian API token (+ hesap e-postası) veya workspace/repository access token (+ workspace adı) | `read:repository:bitbucket`, `read:user:bitbucket` |

- Seçilen branch geçici klasöre `git clone --depth 1` ile klonlanır, taranır ve tarama bitince silinir. **git** kurulu olmalıdır (2.31+).
- Token'lar `%APPDATA%\SecScan\connections.json` içinde ASP.NET Data Protection (Windows'ta DPAPI, kullanıcıya bağlı) ile şifreli saklanır; arayüze geri gönderilmez. Git'e komut satırı yerine ortam değişkeniyle `Authorization` başlığı olarak iletilir, `.git/config`'e veya credential helper'a yazılmaz.
- Klon adresi API'den sunucu tarafında alınır ve bağlantının sunucusuyla eşleşmesi zorunludur; token başka bir adrese gönderilmez.
- Rapordaki "Kaynak" alanında repository adresi ve branch görünür. Not: SCA geçişli NuGet bağımlılıkları için `packages.lock.json` (repository'ye commit'lenebilir; `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>` ile üretilir) veya `obj/project.assets.json` gerekir. İkisi de yoksa yalnızca doğrudan bağımlılıklar kontrol edilir; floating (`8.*`) veya aralık sürümleri "yaklaşık" olarak raporlanır.

## Komut satırı (CI/CD için)

```powershell
cd E:\BFY\GIT\security-scanner
dotnet build -c Release
# doğrudan:
dotnet run --project src\SecScan -- scan <kaynak-klasör>
# veya global tool olarak:
dotnet pack src\SecScan -c Release -o .\nupkg
dotnet tool install -g secscan --add-source .\nupkg
secscan scan <kaynak-klasör>
```

## Kullanım

```powershell
# Kaynak kod + bağımlılık + konfigürasyon
secscan scan E:\repo\Backend\CMSAPI\Dashboard --out .\report

# + çalışan API'ye dinamik test (yalnızca yetkili olduğunuz ortamlarda!)
secscan scan E:\repo\Backend\CMSAPI\Dashboard --target https://test-cms.local/api/ --token <jwt> --active

# Sadece DAST, Swagger'dan endpoint keşfi
secscan dast --target https://test-cms.local/ --openapi https://test-cms.local/swagger/v1/swagger.json

# CI: yüksek ve üstü bulgu varsa pipeline'ı kır
secscan scan . --format md,json --fail-on high --min-severity low

# Ham sonuçtan (kaynak klasörü olmadan) yeniden rapor
secscan report --raw ./report/secscan-raw.json --out ./report2 --min-severity medium

# Zafiyet istihbaratını ve uzak kural paketlerini güncelle
secscan update

# Kuralları listele
secscan rules list

# Kuralları tests/ örnekleriyle doğrula (CI'da da kullanılabilir; hata varsa çıkış kodu 1)
secscan rules test .\rules\custom
```

| Seçenek | Açıklama |
|---|---|
| `--only sast,sca,config,dast` | Çalışacak modüller |
| `--out`, `--format html,md,json` | Rapor klasörü / formatları |
| `--rules <klasör>` | Ek kural klasörü (birden çok kez) |
| `--exclude <glob>` | Hariç tutulacak yollar (`**/Tests/**`) |
| `--min-severity`, `--fail-on` | Raporlama eşiği / CI çıkış kodu eşiği |
| `--offline` | İnternete çıkmaz; önbellek + yerel kurallar |
| `--target`, `--openapi`, `--token` | DAST hedefi, OpenAPI kaynağı, Bearer token |
| `--unsafe` | DAST'ta GET dışı metotları da dener (veri değiştirebilir!) |
| `--active` | Enjeksiyon payload'ları gönderir |
| `--delay <ms>`, `--insecure` | İstek aralığı, TLS doğrulamasını kapatma (test ortamı) |

## Güncel zafiyet verisi nasıl geliyor?

- **Paket CVE'leri** her taramada OSV.dev'den canlı sorgulanır (yalnızca paket adı + sürüm gönderilir, kod gönderilmez). OSV; GitHub Security Advisories, NVD, NuGet ve npm advisory'lerini birleştirir. Yeni bir CVE yayınlandığında **kural yazmanıza gerek kalmadan** bir sonraki taramada görünür.
- **CISA KEV**: Eşleşen CVE sahada aktif istismar ediliyorsa bulgu otomatik **KRİTİK** yapılır ve etiketlenir.
- **EPSS**: Her CVE için önümüzdeki 30 günde istismar olasılığı rapora eklenir.
- Önbellek: `%LOCALAPPDATA%\SecScan\cache` (KEV 24 saat, OSV detay 3 gün). `secscan update` hepsini tazeler.

## Kural ekleme (kod yazmadan)

Kurallar YAML'dır ve şu sırayla yüklenir; aynı `id` sonra gelen tarafından **ezilir** (`disabled: true` ile kapatılabilir):

1. `<secscan>/rules/**` — yerleşik kurallar
2. `%APPDATA%\SecScan\rules/**` — kullanıcı kuralları (`secscan rules add <dosya|url>`)
3. `<taranan-proje>/.secscan/rules/**` — projeye özel kurallar (repo ile birlikte versiyonlanır)
4. `--rules <klasör>`

Bir YAML dosyası aşağıdaki bölümlerin herhangi birini içerebilir:

### 1. Regex kuralı (`rules`)

```yaml
rules:
  - id: ORG-CS-001
    title: Eski şifreleme yardımcı sınıfı kullanılıyor
    category: SAST            # veya CONFIG
    severity: high            # critical|high|medium|low|info
    confidence: medium
    cwe: CWE-327
    owasp: A02:2021 Cryptographic Failures
    files: ['**/*.cs']
    exclude-files: ['**/Tests/**']
    patterns: ['LegacyCrypto\.Encrypt\(']
    not-patterns: ['^\s*//']
    file-must-contain: []     # hepsi dosyada olmalı
    file-must-not-contain: [] # biri varsa kural uygulanmaz
    multiline: false          # true: tüm dosyada çok satırlı arama
    secret: false             # true: sır kuralı; önem bağlama göre verilir, yer tutucular raporlanmaz
    scan-build-output: false  # true: git'te izlenen bin/obj/publish kopyalarında da çalışır (yalnız CONFIG)
    message: LegacyCrypto DES kullanıyor.
    remediation: AesGcm'e geçin.
    references: [https://example.com/wiki/crypto]
```

Her kural (regex, taint, yerleşik) isteğe bağlı olarak `description` (sade açıklama; boşsa `message` kullanılır), `impact` (düzeltilmezse ne olur) ve `caution` (düzeltirken dikkat edilecek yan etki) alanlarını da taşıyabilir.

**Yerleşik analizör metinleri (`builtin`) ve kural aileleri (`aliases`).** Roslyn analizörlerinin (CS-AUTH-*, CS-SQLI-001/004, CS-UPLOAD-*, CS-ERR-002, CS-SWAGGER-001, CS-STATIC-001, CFG-BUILD-001, SCA-*) sabit metinleri `rules/csharp/builtin.yaml` içindedir. Ekip kendi `.secscan/rules/*.yaml` dosyasında aynı `id` ile yalnız değiştirmek istediği alanları yazabilir (önem derecesi analizörde kalır, `severity` yok sayılır); `disabled: true` kuralı kapatır. `aliases` bir kural ailesini üye kimliklerle tanımlar:

```yaml
builtin:
  - id: CS-SWAGGER-001
    title: Swagger üretimde açık
    caution: Swagger'ı kapatmadan önce onu kullanan istemci üretici işlerini kontrol edin.
aliases:
  CS-AUTH-001: [CS-AUTH-004]   # aile kimliği: üye kimlikler
```

Yerleşik analizör kuralları da (`CS-AUTH-*`, `CS-ERR-002`, `CS-SWAGGER-001` …) bir kural dosyasında `- id: <KİMLİK>` ve `disabled: true` ile kapatılabilir.

`secret: true` olan kurallarda (`CFG-SECRET-001/002`) önem bağlama göre belirlenir: üretim yapılandırmasında (`appsettings.json`, `appsettings.Production.json`, `Web.config`, `App.config` ve bunların derleme çıktısı kopyaları) gerçek görünen değer **kritik**, yerel sunucu (`localhost`, `(localdb)`, `Integrated Security`) veya geliştirme dosyası kuralın kendi önemiyle raporlanır. `changeme`, `${...}`, `#{...}#`, `__X__`, `YOUR_...` gibi yer tutucular raporlanmaz. Kaynak kodda snippet'te yalnız literal değerler maskelenir (`x.Password = degisken` görünür kalır); yapılandırma dosyalarında (.env, YAML, XML, JSON) anahtardan sonraki her değer maskelenir. Bağlantı cümlesinde sunucu adı görünür kalır.

### 2. Taint sink / kaynak / sanitizer (`sinks`, `sources`, `sanitizers`, `validators`)

Controller action parametreleri otomatik olarak güvenilmeyen veri kabul edilir ve çağrı zinciri boyunca (yardımcı sınıflar, servisler) takip edilir.

```yaml
sources:
  - '\bMyCustomContext\.RawInput\b'     # ek güvenilmeyen veri kaynağı (regex)

sinks:
  - id: ORG-SQLI-001
    title: SQL Injection - PublishService.Command
    kind: sql                           # sql|ssrf|path|command|redirect|...
    severity: critical
    methods: [Command, CommandAsync]    # çağrılan metot adı
    receiver: '_publishService'         # (opsiyonel) alıcı ifadesine regex
    object-creations: []                # new X(...) için tip adları
    args: [0]                           # kontrol edilecek argümanlar (boş = hepsi)
    message: Yayın SQL'i kullanıcı verisi içeriyor.

sanitizers:
  sql: [SqlValue, EscapeSql]            # çıktısı güvenli kabul edilen metotlar
validators:
  ssrf: [IsAllowedHost]                 # değişkeni doğrulayan çağrı aynı metotta varsa bulgu düşer
```

### 2b. Roslyn metot / endpoint kuralı (`method-rules`)

Kodu metin olarak değil sözdizimi ağacı olarak değerlendirir: öznitelik ile metot arasındaki yorumlar, satır bölünmesi, tam ad yazımı (`[System.Web.Http.AllowAnonymous]`), sınıf düzeyindeki öznitelikler sonucu değiştirmez; yorum satırına alınmış öznitelik sayılmaz. Tüm koşullar VE ile birleşir; bulgu metodun imza satırında raporlanır.

```yaml
method-rules:
  - id: ORG-EP-001
    title: Anonim senkron ucu
    severity: high
    scope: action                  # action (varsayılan: controller'da public, static/[NonAction] değil) | controller | any
    name: 'Sync|Publish'           # metot adı (regex, kısmi, harf duyarsız)
    has-attribute: [AllowAnonymous] # her girdi bir öznitelikle tam eşleşmeli ("Attribute" eki/namespace atılır)
    missing-attribute: []          # biri varsa kural uygulanmaz
    attribute-scope: both          # method | class | both
    http-methods: [GET]            # fiil özniteliği yoksa her fiil; Web API 2'de Get*/Post* öneki, önek yoksa POST
    parameter:                     # en az bir parametre hepsine uymalı
      name: '^token$'
      type: '^string$'
      missing-attribute: [FromHeader]
    body-contains: ['SaveChanges'] # metot gövdesinde (yorumlar hariç) regex
    body-not-contains: []
    message: ...
```

Aynı `id` farklı bölümlerde tanımlanırsa (ör. önce `rules`, sonra `method-rules`) yalnızca en son yüklenen kullanılır.

### Kural testleri (`secscan rules test`)

Kural klasöründeki `tests/` alt klasörü kural olarak yüklenmez; içindeki örnek dosyalar taranıp açıklama satırlarıyla karşılaştırılır:

```csharp
// ruleid: ORG-EP-001     <- sonraki kod satırında bu kural bulgu ÜRETMELİ
public IActionResult SyncAll() => Ok();
// ok: ORG-EP-001         <- sonraki kod satırında bulgu ÜRETMEMELİ
public IActionResult GetPage() => Ok();
```

Yorum işareti `//`, `#`, `<!--`, `/*` veya `@*` olabilir; birden çok id virgülle ayrılır, açıklama kod satırının sonuna da yazılabilir. Dosyada adı geçen bir kural işaretlenmemiş bir satırda bulgu üretirse o da hata sayılır. Komut, testi olmayan kuralları da listeler. `secscan rules test <klasör>` kuralları o klasörden yükler (kurulu kopyayı ezer); klasör verilmezse yüklü kural klasörlerindeki tüm `tests/` klasörleri çalıştırılır.

### 3. EOL / terk edilmiş paket (`packages`, `frameworks`, `images`)

```yaml
packages:
  - id: ORG-EOL-001
    name: '/^Contoso\.Legacy\..*/'   # tam ad veya /regex/
    ecosystem: NuGet                 # veya npm
    below: '3.0.0'                   # opsiyonel
    severity: medium
    message: Eski iç kütüphane.
    replacement: Contoso.Core 3.x
frameworks:
  - pattern: '^net[5-9]\.0(-.+)?$'  # TargetFramework değerine uygulanır
    severity: high
    message: Desteği bitmiş .NET sürümü.
images:
  - id: ORG-IMG-001
    pattern: '^registry\.contoso\.com/base:1\.'   # Dockerfile FROM imaj referansı
    severity: medium
    message: Eski iç taban imajı.
    replacement: registry.contoso.com/base:2
```

> `rules/sca/eol.yaml` içindeki .NET / Node.js / Python EOL tarihleri sabit tutulur; yeni bir sürüm desteği bittiğinde bu dosya güncellenmelidir (dosyada son gözden geçirme tarihi yazar).

### 4. DAST atağı (`dast`, `sensitive-paths`)

```yaml
dast:
  - id: ORG-DAST-001
    title: NoSQL injection
    severity: high
    inject: [query]                  # query|path
    payloads: ['{"$ne":null}', "';return true;//"]
    detect: ['MongoError', 'BSON']   # yanıtta aranacak regex
    reflection: false                # true: payload HTML'de aynen dönerse
sensitive-paths:
  - internal/admin
```

### 5. Uzak kural paketleri

```yaml
remote-rule-packs:
  - https://raw.githubusercontent.com/<org>/secscan-rules/main/company.yaml
```

`secscan update` bu adresleri (ve `secscan rules add <url>` ile eklenenleri) `%APPDATA%\SecScan\rules\remote` altına indirir.

## Bulgu bastırma

Yanlış pozitif için ilgili satıra veya bir üst satıra:

```csharp
// secscan-ignore: CS-SSRF-001  (açıklama: host whitelist'i ProxyHandler'da uygulanıyor)
```

`secscan-ignore` (id'siz) o satırdaki tüm kuralları bastırır.

## Kullanılmayan koddaki bulgular

Bulgu, taranan kodda hiçbir yerden çağrılmayan bir metodun içindeyse **KULLANILMIYOR** olarak işaretlenir. Önem derecesi değişmez; raporda ilgili yer etiketlenir, tüm yerleri kullanılmayan kodda olan kartlar bölümünün sonuna iner (HTML'de "Kullanılmayan kodu gizle" seçeneği, konsolda `[KULLANILMIYOR: Sınıf.Metot]`, JSON'da `Unused` / `UnusedMember` / `UnusedCount` / `UnusedSummary`). `--fail-on` bu bulguları da sayar.

Erişilebilirlik giriş noktalarından hesaplanır, döngüsel ölü çağrılar ve yalnız ölü koddan çağrılan metotlar da ölü sayılır. Giriş noktaları şunlardır:
- controller action'ları
- `override`, `virtual`, `abstract` ve `partial` metotlar, açık arayüz uygulamaları
- öznitelikli metotlar
- `Main`, `Configure`, `Dispose`, `Invoke` gibi çerçeve adları, `On*` ve `Page_Load` gibi olay adları
- dış bir tip/arayüzden türeyen sınıfların public metotları
- adı view, script veya config dosyalarında ya da bir string içinde geçen metotlar

Eşleştirme ada göre yapılır: aynı adlı bir metodun çağrılması hepsini canlı sayar. Hata payı "kullanılıyor" yönündedir. Başka bir çözümden veya reflection ile çağrılan metotlar yanlışlıkla kullanılmıyor görünebilir.

## Yerleşik analizörler

| Kural | Açıklama |
|---|---|
| `CS-AUTH-001` | Yetkilendirmesiz endpoint; `//[Authorize]` (ya da yorumlanmış özel yetki filtresi) varsa **KRİTİK**. `[Authorize]` dışında projede tanımlı özel yetki filtreleri de tanınır: bir filtre tabanından (`ActionFilterAttribute`, `AuthorizationFilterAttribute`, `IAuthorizationFilter`, `TypeFilterAttribute` …) doğrudan ya da proje sınıfları üzerinden türeyen ve isteği 401/403 ile reddeden öznitelikler (ör. Web API `[Auth]`). `config.Filters.Add(new Auth())` gibi global kayıtlar da o uygulamanın tüm uçlarını kapsar. Filtreler ve global kayıtları uygulama başına çözülür: bir uygulamanın filtresi, aynı adlı sınıfı olan veya hiç kaydı olmayan başka bir uygulamayı korumuş sayılmaz. |
| `CS-AUTH-002` | Durum değiştiren işlem yalnızca `[Authorize]` ile korunuyor, aynı controller'da permission politikaları var |
| `CS-AUTH-003` | `[AllowAnonymous]` durum değiştiren işlem (bilgi) |
| `CS-SQLI-001` | SQL metni içinde tırnak arasına (`N'{x}'`, `"'" + x + "'"`, `string.Format("'{0}'")`) kaçışsız değer. Değer HTTP isteğinden geliyorsa **KRİTİK** |
| `CS-UPLOAD-001/2/3` | Upload: whitelist yok (**KRİTİK**) / yalnız Content-Type / içerik (magic byte) doğrulaması yok |
| `CS-AUTH-QS-001` | GET uçta veya Web API'deki anonim uçta token/anahtar/parola query string'den alınıyor (MVC form POST'u hariç) |
| `CS-SQLI-004` | Ham SQL API'sine (`ExecuteSqlRaw`, `FromSqlRaw`, `new SqlCommand` …) sabit olmayan metin; taint'in `CS-SQLI-*` bulduğu satırda üretilmez |
| `CS-ERR-002` | `UseDeveloperExceptionPage()` ortam koşulu olmadan çağrılıyor |
| `CS-SWAGGER-001` | Swagger ortam koşulu olmadan açık (orta) |
| `CS-STATIC-001` | wwwroot dışındaki klasör `PhysicalFileProvider` ile statik dosya olarak açılıyor; yükleme/log/önbellek klasörüyse orta |
| `CFG-BUILD-001` | Derleme çıktısı (bin/obj/publish) yapılandırma dosyaları git'te izleniyor (proje başına bir bulgu). Bu kopyalardaki sırlar `CFG-SECRET-*` ile taranır; kaynaktaki satırla aynıysa ayrı bulgu yerine kaynak bulguya not düşülür. Git yoksa adım atlanır |
| `method-rules` | YAML ile tanımlanan Roslyn metot/endpoint kuralları (öznitelik, ad, HTTP fiili, parametre, gövde) |

Taint sink kuralları: `CS-SQLI-002/003`, `CS-SSRF-001/002/003`, `CS-PATH-001/002`, `CS-CMDI-001`, `CS-REDIRECT-001`, `CS-DESER-001`, `CS-XXE-001`, `CS-LDAP-001` (`rules/csharp/taint.yaml`).

### Davranış değişikliği

Aşağıdaki değişiklikler mevcut taramalarda bulgu sayısını ve `--fail-on` sonucunu değiştirebilir:

- `CS-UPLOAD-001` yüksekten **kritik**e çıktı.
- `CFG-SECRET-001/002` üretim yapılandırmasındaki gerçek değerde **kritik**; yer tutucular artık raporlanmıyor. `CFG-SECRET-002` `SecurityKey`, `ServerKey` gibi anahtar adlarını da yakalıyor.
- `CS-SWAGGER-001` ve `CS-ERR-002` YAML deseninden Roslyn analizine taşındı. Üretim dışı dallardaki çağrılar (`if (env.IsDevelopment())`, `if (!env.IsProduction())`, `if (!env.IsDevelopment()) … else`) artık raporlanmıyor; `!IsDevelopment()` dalı ve `IsDevelopment()`'in `else` dalı raporlanıyor. `CS-SWAGGER-001` orta. Bu kimlikler ekip kural dosyasında `disabled: true` ile hâlâ kapatılabilir; önemleri ise önem eşlemesi gelene kadar YAML'dan değiştirilemez.
- `CS-HARDCODED-KEY-001` yalnız string içindeki `Password=` değerini yakalıyor (`user.Password = x;` artık bulgu değil).
- `CS-ERR-001` istemciye dönen yanıttaki `ex.Message`/`StackTrace`/`ToString()` kullanımlarını da yakalıyor; log satırları hariç.
- `CS-TLS-001` `{ return true; }` ve `delegate { return true; }` biçimlerini de yakalıyor.
- Yeni kurallar: `CS-TLS-002`, `CS-LIMIT-001`, `CS-CRYPTO-004`, `CS-LOG-002`, `CS-AUTH-QS-001`, `CS-SQLI-004`, `CS-STATIC-001`, `CFG-CAPTCHA-001`, `CFG-JWT-001`, `CFG-JWT-002`, `CFG-BUILD-001`.
- `scan` artık rapor klasörüne `secscan-raw.json` (ham, süzülmemiş sonuç) da yazar. `secscan report --raw <dosya> [--out] [--format] [--min-severity] [--fail-on] [--rules]` bu dosyadan, kaynak klasörü silinmiş olsa bile aynı raporu üretir; kural metinleri raporda yeniden yüklenen kurallardan gelir ve kurallar taramadan sonra değiştiyse rapora uyarı eklenir. Taramada projenin `.secscan/rules` kuralları yüklendiyse ve bu klasör artık yoksa (web arayüzü tarama sonrası klonu siler) kural metinleri ve aileleri ham dosyadan alınır; klasörün yokluğu tek başına uyarı sebebi sayılmaz. Ham dosya raporla aynı gizlilik düzeyindedir (parola, anahtar, token ve DSN değerleri anahtar adına ve bilinen biçimlere göre maskelenir; adı sır olduğunu belli etmeyen bir değer açık kalabilir, bu yüzden dosyayı herkese açık paylaşmayın) ve web arayüzünden sunulmaz.
- `--min-severity` artık son önem düzeyi üzerinde uygulanır, `--fail-on` ise `--min-severity` ile raporda gizlenen bulguları da sayar; eskiden gizlenen bir bulgu çıkış kodunu etkilemezdi.
- Yol sanitizer listesine `CombineInside`, `EnsureInside`, `EnsureWithinRoot`, `SafeCombine`, validator listesine `IsUnderRoot` eklendi.
- Rapor düzeni değişti: bulgular artık kural × proje kartları olarak gruplanır. Rapor önce özet tablosunu ve "öncelikli 10" listesini, sonra uygulama bölümlerini (uygulamanın kendi kütüphaneleri dahil), birden fazla uygulamanın kullandığı paylaşılan kütüphaneleri, test projelerini ve paket kartlarını gösterir. Her kart tek bir kural ve proje için tüm yerleri toplar; projede (`.csproj` derlemesinde) olmayan dosyalar "projede yok" etiketi alır.
- Hiçbir projenin derlemediği ("projede yok") `.cs` dosyalarındaki bulguların önemi bir kademe düşer (ör. yüksek → orta). Bu, CI'daki `--fail-on` sonucunu değiştirebilir.
- HTML raporun üstündeki sayaçlar kartları sayar; JSON'daki `Summary` ise bulgu saymaya devam eder, bu yüzden iki sayı birbirinden farklı olur.
- SCA bulguları artık proje başına üretilir; aynı paket birden fazla projede kullanılıyorsa JSON'daki SCA bulgu sayısı artabilir. Bulgunun `Project` alanı artık manifest dosyasının ait olduğu projedir; aynı projenin birden fazla manifestinden (ör. hem `package.json` hem kilit dosyası) gelen özdeş bulgular teke indirilir, bu yüzden sayı azalabilir de.
- `MAL-` ile başlayan (kötü amaçlı paket) kayıtlar kritik önemde raporlanır.
- `--fail-on` dolaylı ve geliştirme paketlerini saymaya devam eder; bu paketler raporda ikincil listede görünse de çıkış kodunu etkiler.
- JSON çıktısına `Groups` ve `Projects` alanları eklendi; mevcut alanlar (`Source`, `Target`, `StartedAt`, `DurationSeconds`, `Summary`, `Findings`, `Endpoints`) aynen durur. `Findings` içindeki her bulguya `GroupId`, `ItemId`, `Project`, `NotInProject`, `RuleFamily`, `Detail`, `Suppressed` ve `SuppressedReason` alanları eklendi. Yeni alanlar da mevcutlar gibi PascalCase yazılır.

## Sınırlamalar

- SAST sözdizimi seviyesindedir (derleme gerekmez, hızlıdır) — tip bilgisi olmadığından sezgiseldir; bulgu "Güven" alanıyla birlikte değerlendirilmelidir.
- İkinci derece (veritabanına yazılıp sonra okunan) veri akışları takip edilmez.
- DAST'ı yalnızca test/staging gibi **yetkili olduğunuz** ortamlarda kullanın; `--unsafe` veri değiştirebilir.

## Geliştirme

```powershell
dotnet test
```
