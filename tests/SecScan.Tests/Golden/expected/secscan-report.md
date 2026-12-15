# SecScan Güvenlik Raporu

- **Kaynak:** `golden`
- **Tarih:** <TARİH>  |  **Süre:** <SÜRE> sn  |  **Kural dosyası:** <N>
- **Bulgu:** 12  |  **Kart:** 10

> projede olmayan dosyalardan 1 bulgu (önemi düşürüldü)

| Önem | Bulgu | Kart |
|---|---|---|
| 🔴 KRİTİK | 2 | 2 |
| 🟠 YÜKSEK | 3 | 3 |
| 🟡 ORTA | 7 | 5 |
| 🔵 DÜŞÜK | 0 | 0 |
| ⚪ BİLGİ | 0 | 0 |

## Özet

| Uygulama | Kendi kodu (kart) | Paylaşılan kütüphanelerden (kart) |
|---|---|---|
| Api | 2 KRİTİK · 2 YÜKSEK · 4 ORTA | — |
| Legacy | 1 YÜKSEK · 1 ORTA | — |

## Öncelikli 10

1. 🔴 KRİTİK **Konfigürasyonda düz metin parola (connection string)** — `CFG-SECRET-001` · Api · 1 yer
2. 🔴 KRİTİK **Kısıtlanmamış dosya yükleme** — `CS-UPLOAD-001` · Api · 1 yer
3. 🟠 YÜKSEK **Yetkilendirmesiz endpoint** — `CS-AUTH-001` · Legacy · 2 yer
4. 🟠 YÜKSEK **Yetkilendirmesiz endpoint** — `CS-AUTH-001` · Api · 2 yer
5. 🟠 YÜKSEK **SQL Injection: SQL metni string birleştirme ile oluşturuluyor** — `CS-SQLI-001` · Core · 1 yer
6. 🟡 ORTA **Geliştirici hata sayfası koşulsuz açık** — `CS-ERR-002` · Api · 1 yer
7. 🟡 ORTA **Ayrıntılı hata gösterimi açık** — `CFG-ERR-001` · Legacy · 1 yer
8. 🟡 ORTA **Swagger koşulsuz yayında** — `CS-SWAGGER-001` · Api · 1 yer
9. 🟡 ORTA **Gizli bilgi query string'de** — `CS-AUTH-QS-001` · Api · 1 yer
10. 🟡 ORTA **Dinamik ham SQL** — `CS-SQLI-004` · Core · 1 yer

## Uygulama: Api

#### 🔴 KRİTİK · Konfigürasyonda düz metin parola (connection string)

- **Kural:** `CFG-SECRET-001` · **Kategori:** CONFIG · **Güven:** High · **1 yer · 1 dosya** · 1 KRİTİK

Veritabanı parolası kaynak kontrolündeki konfigürasyon dosyasında düz metin olarak duruyor.

**Çözüm:** Parolayı ortam değişkeni / Key Vault / user-secrets'a taşıyın, repo geçmişinden temizleyip parolayı değiştirin.

- **Sınıf:** CWE-256 A07:2021 Identification and Authentication Failures

- `Api/appsettings.json:3` — Veritabanı parolası kaynak kontrolündeki konfigürasyon dosyasında düz metin olarak duruyor.

```
"Default": "Server=db01.demo-corp.example;Database=Demo;User Id=demo_app;Password=****;"
```

#### 🔴 KRİTİK · Kısıtlanmamış dosya yükleme

- **Kural:** `CS-UPLOAD-001` · **Kategori:** SAST · **Güven:** Medium · **1 yer · 1 dosya** · 1 KRİTİK

Yüklenen dosya diske yazılıyor ama dosya türü kontrol edilmiyor.

**Etki:** Çalıştırılabilir veya zararlı betik içeren dosyalar sunucuya yüklenebilir.

**Çözüm:** Uzantıyı whitelist ile doğrulayın, dosya imzasını (magic bytes) kontrol edin, dosya adını sunucuda üretin (Guid), Path.GetFileName ile yol bileşenlerini atın, yükleme klasöründe script çalıştırmayı kapatın ve boyut sınırı koyun.

- **Sınıf:** CWE-434 A04:2021 Insecure Design
- **Referanslar:** <https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html>

- `Api/Controllers/FilesController.cs:16` — Yüklenen dosya diske yazılıyor ancak bu metotta uzantı/whitelist kontrolü görünmüyor. .aspx/.html/.svg gibi çalıştırılabilir veya XSS içeren dosyalar yüklenebi…

```
file.CopyTo(stream);
```

#### 🟠 YÜKSEK · Yetkilendirmesiz endpoint

- **Kural:** `CS-AUTH-001` · **Kategori:** SAST · **Güven:** High · **2 yer · 1 dosya** · 1 YÜKSEK · 1 ORTA

Bu uç noktaya giriş yapmadan, kimseyle sınırlanmadan erişilebiliyor.

**Etki:** Dışarıdan herhangi biri bu işlemi çağırabilir; veri okuyabilir veya değiştirebilir.

**Çözüm:** Controller veya action seviyesine [Authorize("Permissions:...")] ekleyin; anonim olması gerekiyorsa bilinçli olarak [AllowAnonymous] ile işaretleyin. Ayrıca global FallbackPolicy tanımlamayı değerlendirin.

- **Sınıf:** CWE-306 A01:2021 Broken Access Control
- **Referanslar:** <https://learn.microsoft.com/aspnet/core/security/authorization/simple>

- `Api/Controllers/FilesController.cs:11` — POST /api/files/upload hiçbir yetkilendirme özniteliği taşımıyor ve global yetki politikası bulunamadı; anonim erişilebilir.
- `Api/Controllers/FilesController.cs:20` · ORTA — GET /api/files hiçbir yetkilendirme özniteliği taşımıyor ve global yetki politikası bulunamadı; anonim erişilebilir.

```
Upload(IFormFile file)
```

#### 🟡 ORTA · Geliştirici hata sayfası koşulsuz açık

- **Kural:** `CS-ERR-002` · **Kategori:** SAST · **Güven:** High · **1 yer · 1 dosya** · 1 ORTA

Ayrıntılı hata sayfası, ortam kontrolü yapılmadan açılıyor.

**Etki:** Üretimde hata olduğunda kullanıcıya iç kod yapısı, dosya yolları ve yığın izi gösterilir.

**Çözüm:** Çağrıyı if (env.IsDevelopment()) bloğunun içine alın.

- **Sınıf:** CWE-489 A05:2021 Security Misconfiguration

- `Api/Program.cs:7` — UseDeveloperExceptionPage() ortam koşulu olmadan çağrılıyor; üretimde stack trace, kaynak kod parçaları ve sunucu yolları gösterilir.

```
app.UseDeveloperExceptionPage();
```

#### 🟡 ORTA · Swagger koşulsuz yayında

- **Kural:** `CS-SWAGGER-001` · **Kategori:** SAST · **Güven:** Medium · **1 yer · 1 dosya** · 1 ORTA

API belgelendirme sayfası (Swagger), ortam kontrolü yapılmadan açılıyor.

**Etki:** Uygulamanın tüm uç noktaları ve veri modelleri dışarıdan görülebilir; saldırganın işini kolaylaştırır.

**Çözüm:** Swagger'ı yalnız geliştirme/test ortamında (env.IsDevelopment()) açın veya yetkilendirme arkasına alın.

- **Sınıf:** CWE-200 A05:2021 Security Misconfiguration

- `Api/Program.cs:6` — Swagger ortam koşulu olmadan açılıyor; API'nin tüm uçları ve modelleri üretimde dışarıya haritalanır.

```
app.UseSwagger();
```

#### 🟡 ORTA · Gizli bilgi query string'de

- **Kural:** `CS-AUTH-QS-001` · **Kategori:** SAST · **Güven:** Medium · **1 yer · 1 dosya** · 1 ORTA

Anahtar, token veya parola gibi bir değer adres satırında (query string) taşınıyor.

**Etki:** Değer sunucu ve ara sunucu kayıtlarına, tarayıcı geçmişine ve yönlendirme başlıklarına düşer; oradan okunabilir.

**Çözüm:** Değeri bir HTTP başlığına (ör. X-Api-Token) taşıyın ve [FromHeader] ile okuyun; anahtarı düzenli değiştirin.

**Düzeltirken dikkat:** Eski query parametresini kullanan istemciler güncellenene kadar bir süre başlıkla birlikte kabul edin; sonra kapatın. Zaten kayıtlara düşmüş anahtarı da değiştirin.

- **Sınıf:** CWE-598 A01:2021 Broken Access Control
- **Referanslar:** <https://learn.microsoft.com/aspnet/core/security/authorization/simple>

- `Api/Controllers/FilesController.cs:20` — /api/files 'apiKey' parametresini query string'den alıyor; gizli bilgi query string'de olduğunda sunucu ve proxy log'larına, tarayıcı geçmişine düşer.

```
Get(string apiKey)
```

### kütüphane: Core

#### 🟠 YÜKSEK · SQL Injection: SQL metni string birleştirme ile oluşturuluyor

- **Kural:** `CS-SQLI-001` · **Kategori:** SAST · **Güven:** Medium · **1 yer · 1 dosya** · 1 YÜKSEK

SQL sorgusu, değerler metne eklenerek oluşturuluyor; değerler sorguya parametre olarak geçmiyor.

**Etki:** Saldırgan girdiye SQL parçası yazarak sorguyu değiştirebilir; veriyi okuyabilir, değiştirebilir veya silebilir.

**Çözüm:** Parametreli sorgu kullanın (SqlCommand.Parameters / EF Core FromSqlInterpolated / ExecuteSqlInterpolated). Script üretmek zorunluysa tüm string değerleri tek bir kaçış fonksiyonundan geçirin (' -> '') ve sayısal alanları tip güvenli biçimde yazın.

**Düzeltirken dikkat:** SQL Server'da tek sorguda en fazla 2100 parametre kullanılabilir. Çok elemanlı IN listelerini parçalara bölün veya tablo değerli parametre kullanın.

- **Sınıf:** CWE-89 A03:2021 Injection
- **Referanslar:** <https://owasp.org/www-community/attacks/SQL_Injection> · <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html>

- `Core/Data/Repo.cs:14` — Kaçışsız değer(ler) SQL string literal'i içine ('...') yerleştiriliyor: 'userName'. Değer içinde ' karakteri sorguyu kırar ve keyfi SQL çalıştırılabilir.

```
var query = "SELECT * FROM Users WHERE Name = '" + userName + "'";
```

#### 🟡 ORTA · Dinamik ham SQL

- **Kural:** `CS-SQLI-004` · **Kategori:** SAST · **Güven:** Low · **1 yer · 1 dosya** · 1 ORTA

Ham SQL çalıştıran bir çağrıya sabit olmayan bir metin veriliyor; metnin nereden geldiği izlenemedi.

**Etki:** Metin kullanıcı girdisi içeriyorsa SQL Injection'a açıktır.

**Çözüm:** SQL metnini sabit tutun ve değerleri parametre olarak geçin (FromSqlInterpolated/ExecuteSqlInterpolated veya SqlParameter). Metin güvenilir bir kaynaktan geliyorsa (ör. sürüm betiği) satıra gerekçeli bir bastırma ekleyin.

- **Sınıf:** CWE-89 A03:2021 Injection
- **Referanslar:** <https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html>

- `Core/Data/Repo.cs:9` — ExecuteSqlRaw sabit olmayan bir SQL metniyle çağrılıyor ('sql'). Metnin kaynağı izlenemedi; kullanıcı girdisi içeriyorsa SQL Injection'a açıktır.

```
_db.Database.ExecuteSqlRaw(sql);
```

## Uygulama: Legacy

#### 🟠 YÜKSEK · Yetkilendirmesiz endpoint

- **Kural:** `CS-AUTH-001` · **Kategori:** SAST · **Güven:** High · **2 yer · 2 dosya** · 1 YÜKSEK · 1 ORTA

_Açıklama ve çözüm: `CS-AUTH-001` kuralının ilk kartında._

- `Legacy/Controllers/HomeController.cs:7` — POST / hiçbir yetkilendirme özniteliği taşımıyor ve global yetki politikası bulunamadı; anonim erişilebilir.
- `Legacy/Old/Unused.cs:7` · ORTA · projede yok — POST / hiçbir yetkilendirme özniteliği taşımıyor ve global yetki politikası bulunamadı; anonim erişilebilir.

```
Save(string name)
```

#### 🟡 ORTA · Ayrıntılı hata gösterimi açık

- **Kural:** `CFG-ERR-001` · **Kategori:** CONFIG · **Güven:** Medium · **1 yer · 1 dosya** · 1 ORTA

Hata ayrıntıları kullanıcıya gösterilebilir.

**Çözüm:** Üretimde ayrıntılı hataları kapatın.

- **Sınıf:** CWE-209 A05:2021 Security Misconfiguration

- `Legacy/Web.config:4` — Hata ayrıntıları kullanıcıya gösterilebilir.

```
<customErrors mode="Off" />
```

## Paylaşılan kütüphaneler

_Paylaşılan kütüphanelerde bulgu yok._

## Test projeleri

_Test projelerinde bulgu yok._

## Paketler

_Ana bağımlılıklarda bulgu yok._

## Saldırı Yüzeyi (Endpoint Envanteri)

| Metot | Route | Yetki | Proje | Konum |
|---|---|---|---|---|
| POST | `/` | ⚠ anonim | Legacy | `Legacy/Controllers/HomeController.cs:7` |
| POST | `/` | ⚠ anonim | Legacy | `Legacy/Old/Unused.cs:7` projede yok |
| GET | `/api/files` | ⚠ anonim | Api | `Api/Controllers/FilesController.cs:20` |
| POST | `/api/files/upload` | ⚠ anonim | Api | `Api/Controllers/FilesController.cs:11` |
