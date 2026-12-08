const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const SEV = ["Critical", "High", "Medium", "Low", "Info"];
const SEV_TR = { Critical: "Kritik", High: "Yüksek", Medium: "Orta", Low: "Düşük", Info: "Bilgi" };

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body ? { "Content-Type": "application/json" } : {},
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch { }
  if (!res.ok) throw new Error(data?.error || `İstek başarısız (${res.status})`);
  return data;
}

// ------------------------------------------------------------------ sekmeler
document.querySelectorAll("nav button").forEach((b) =>
  b.addEventListener("click", () => showTab(b.dataset.tab)));

function showTab(tab) {
  document.querySelectorAll("nav button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".tab").forEach((t) => t.classList.toggle("active", t.id === "tab-" + tab));
  if (tab === "reports") loadReports();
  if (tab === "rules") loadRules();
  if (tab === "connections") loadConnections();
}

// ------------------------------------------------------------------ kaynak türü (yerel / repository)
const srcType = () => document.querySelector("input[name=srctype]:checked").value;
document.querySelectorAll("input[name=srctype]").forEach((r) => r.addEventListener("change", applySrcType));
function applySrcType() {
  const repo = srcType() === "repo";
  localStorage.setItem("secscan.srctype", srcType());
  $("src-local").classList.toggle("hidden", repo);
  $("src-repo").classList.toggle("hidden", !repo);
  if (repo) loadConnSelect();
}
$("goto-conn").addEventListener("click", (e) => { e.preventDefault(); showTab("connections"); });

let connections = [];
let repos = [];
let repoSeq = 0;

async function loadConnSelect() {
  connections = await api("GET", "/api/connections");
  $("no-conn").classList.toggle("hidden", connections.length > 0);
  const prev = $("conn").value || localStorage.getItem("secscan.conn");
  $("conn").innerHTML = connections.map((c) => `<option value="${esc(c.id)}">${esc(c.provider)} — ${esc(c.name)}</option>`).join("");
  if (connections.some((c) => c.id === prev)) $("conn").value = prev;
  if (connections.length) loadRepos(); else { $("repo").innerHTML = ""; $("repo-count").textContent = ""; }
}

async function loadRepos() {
  const id = $("conn").value;
  if (!id) return;
  localStorage.setItem("secscan.conn", id);
  const seq = ++repoSeq;
  $("repo-error").textContent = "";
  $("repo-count").textContent = "(yükleniyor…)";
  try {
    const list = await api("GET", `/api/connections/${encodeURIComponent(id)}/repos?q=${encodeURIComponent(localSearch() ? "" : $("repo-search").value.trim())}`);
    if (seq !== repoSeq) return;
    repos = list;
    renderRepos();
    $("branch").value = "";
    $("branch-list").innerHTML = "";
  } catch (e) {
    if (seq !== repoSeq) return;
    repos = [];
    $("repo").innerHTML = "";
    $("repo-count").textContent = "";
    $("repo-error").textContent = e.message;
  }
}

// GitHub has no "search my repos" endpoint, so its full list is filtered here; GitLab/Bitbucket search server-side.
const localSearch = () => connections.find((c) => c.id === $("conn").value)?.provider === "GitHub";
function renderRepos() {
  const q = localSearch() ? $("repo-search").value.trim().toLowerCase() : "";
  const list = q ? repos.filter((r) => r.fullName.toLowerCase().includes(q)) : repos;
  $("repo").innerHTML = list.map((r) => `<option value="${esc(r.id)}">${r.private ? "🔒" : "🌐"} ${esc(r.fullName)}${r.defaultBranch ? `  (${esc(r.defaultBranch)})` : ""}</option>`).join("");
  $("repo-count").textContent = `(${list.length})`;
}

$("conn").addEventListener("change", () => { $("repo-search").value = ""; loadRepos(); });
$("repo-reload").addEventListener("click", loadRepos);
let searchTimer = null;
$("repo-search").addEventListener("input", () => {
  clearTimeout(searchTimer);
  if (localSearch()) renderRepos(); else searchTimer = setTimeout(loadRepos, 400);
});
$("repo").addEventListener("change", async () => {
  const r = repos.find((x) => x.id === $("repo").value);
  $("branch").value = "";
  $("branch").placeholder = r?.defaultBranch ? `varsayılan: ${r.defaultBranch}` : "";
  $("branch-list").innerHTML = "";
  if (!r) return;
  try {
    const branches = await api("GET", `/api/connections/${encodeURIComponent($("conn").value)}/branches?repo=${encodeURIComponent(r.id)}`);
    if ($("repo").value === r.id) $("branch-list").innerHTML = branches.map((b) => `<option value="${esc(b)}">`).join("");
  } catch { /* branch adı elle de yazılabilir */ }
});

// ------------------------------------------------------------------ tarama formu
const recentKey = "secscan.recent";
function recent() { try { return JSON.parse(localStorage.getItem(recentKey)) || []; } catch { return []; } }
function renderRecent() {
  $("recent").innerHTML = recent().map((p) => `<button type="button" title="${esc(p)}">${esc(p.split(/[\\/]/).filter(Boolean).slice(-2).join("\\"))}</button>`).join("");
  [...$("recent").children].forEach((b, i) => b.addEventListener("click", () => ($("source").value = recent()[i])));
}
renderRecent();

$("m-dast").addEventListener("change", () => $("dast-box").classList.toggle("hidden", !$("m-dast").checked));

$("start").addEventListener("click", async () => {
  $("form-error").textContent = "";
  const fromRepo = srcType() === "repo";
  const req = {
    sourceType: fromRepo ? "repo" : "local",
    source: fromRepo ? "" : $("source").value.trim(),
    connectionId: fromRepo ? $("conn").value : null,
    repo: fromRepo ? $("repo").value : null,
    branch: fromRepo ? $("branch").value.trim() : null,
    sast: $("m-sast").checked, sca: $("m-sca").checked, config: $("m-config").checked, dast: $("m-dast").checked,
    target: $("target").value.trim(), openApi: $("openapi").value.trim(), token: $("token").value.trim(),
    active: $("active").checked, unsafe: $("unsafe").checked, insecure: $("insecure").checked,
    offline: $("offline").checked, minSeverity: $("minsev").value, excludes: $("excludes").value,
  };
  if (req.unsafe && !confirm("POST/PUT/DELETE istekleri hedefte veri değiştirebilir. Devam edilsin mi?")) return;
  $("start").disabled = true;
  try {
    const { id } = await api("POST", "/api/scan", req);
    if (req.source) localStorage.setItem(recentKey, JSON.stringify([req.source, ...recent().filter((p) => p !== req.source)].slice(0, 6)));
    renderRecent();
    runJob(id);
  } catch (e) {
    $("form-error").textContent = e.message;
  } finally {
    $("start").disabled = false;
  }
});

let currentJob = null;
async function runJob(id) {
  currentJob = id;
  $("scan-form").classList.add("hidden");
  $("scan-run").classList.remove("hidden");
  $("result").classList.add("hidden");
  $("cancel").classList.remove("hidden");
  $("new-scan").classList.add("hidden");
  $("progress").className = "progress";
  $("run-title").textContent = "Tarama sürüyor…";
  $("log").textContent = "";
  let next = 0;
  while (currentJob === id) {
    const s = await api("GET", `/api/scan/${id}?from=${next}`);
    if (s.logs.length) {
      $("log").textContent += s.logs.join("\n") + "\n";
      $("log").scrollTop = $("log").scrollHeight;
    }
    next = s.next;
    if (s.status !== "running") return finishJob(s);
    await new Promise((r) => setTimeout(r, 700));
  }
}

function sevCards(summary) {
  return SEV.map((k) => `<div class="sev ${k}"><b>${summary?.[k] ?? 0}</b>${SEV_TR[k]}</div>`).join("");
}

function finishJob(s) {
  $("cancel").classList.add("hidden");
  $("new-scan").classList.remove("hidden");
  if (s.status !== "done") {
    $("progress").className = "progress fail";
    $("run-title").textContent = s.status === "cancelled" ? "Tarama iptal edildi" : "Tarama başarısız";
    return;
  }
  $("progress").className = "progress done";
  const total = SEV.reduce((a, k) => a + (s.summary?.[k] ?? 0), 0);
  $("run-title").textContent = `Tarama tamamlandı — ${total} bulgu`;
  $("summary").innerHTML = sevCards(s.summary);
  const base = `/reports/${encodeURIComponent(s.reportName)}/`;
  $("open-report").href = base + "secscan-report.html";
  $("dl-md").href = base + "secscan-report.md";
  $("dl-json").href = base + "secscan-report.json";
  $("report-frame").src = base + "secscan-report.html";
  $("result").classList.remove("hidden");
}

$("cancel").addEventListener("click", () => currentJob && api("POST", `/api/scan/${currentJob}/cancel`));
$("new-scan").addEventListener("click", () => {
  currentJob = null;
  $("scan-run").classList.add("hidden");
  $("scan-form").classList.remove("hidden");
});

// ------------------------------------------------------------------ klasör seçici
let pickerPath = "";
$("browse").addEventListener("click", () => { $("picker").classList.remove("hidden"); openDir($("source").value.trim()); });
$("picker-close").addEventListener("click", () => $("picker").classList.add("hidden"));
$("picker-up").addEventListener("click", () => openDir(pickerParent ?? ""));
$("picker-select").addEventListener("click", () => {
  if (!pickerPath) return;
  $("source").value = pickerPath;
  $("picker").classList.add("hidden");
});
let pickerParent = null;
async function openDir(path) {
  let d;
  try { d = await api("GET", "/api/fs?path=" + encodeURIComponent(path || "")); }
  catch { d = await api("GET", "/api/fs?path="); }
  pickerPath = d.path; pickerParent = d.parent;
  $("picker-path").textContent = d.path || "Sürücüler";
  $("picker-up").disabled = d.parent === null;
  $("picker-list").innerHTML = d.dirs.map((x) => `<li data-path="${esc(x.path)}">${x.isProject ? "📦" : "📁"} ${esc(x.name)}</li>`).join("")
    || `<li class="muted">Alt klasör yok</li>`;
  $("picker-list").querySelectorAll("li[data-path]").forEach((li) => li.addEventListener("click", () => openDir(li.dataset.path)));
}

// ------------------------------------------------------------------ raporlar
$("reload-reports").addEventListener("click", loadReports);
$("close-report").addEventListener("click", () => $("report-view").classList.add("hidden"));

async function loadReports() {
  const list = await api("GET", "/api/reports");
  $("reports-empty").classList.toggle("hidden", list.length > 0);
  $("reports-body").innerHTML = list.map((r) => `
    <tr>
      <td>${new Date(r.date).toLocaleString("tr-TR")}</td>
      <td title="${esc(r.source)}"><code>${esc(r.target || r.source || r.name)}</code></td>
      <td class="num c">${r.summary?.Critical ?? "-"}</td>
      <td class="num h">${r.summary?.High ?? "-"}</td>
      <td class="num m">${r.summary?.Medium ?? "-"}</td>
      <td class="num l">${r.summary?.Low ?? "-"}</td>
      <td style="text-align:right">
        <button class="secondary" data-open="${esc(r.name)}">Görüntüle</button>
        <a class="secondary btn" href="/reports/${encodeURIComponent(r.name)}/secscan-report.html" target="_blank">↗</a>
        <button class="secondary" data-del="${esc(r.name)}" title="Sil">🗑</button>
      </td>
    </tr>`).join("");
  $("reports-body").querySelectorAll("[data-open]").forEach((b) => b.addEventListener("click", () => {
    $("report-view-title").textContent = b.dataset.open;
    $("report-view-frame").src = `/reports/${encodeURIComponent(b.dataset.open)}/secscan-report.html`;
    $("report-view").classList.remove("hidden");
    $("report-view").scrollIntoView({ behavior: "smooth" });
  }));
  $("reports-body").querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm(`${b.dataset.del} raporu silinsin mi?`)) return;
    await api("DELETE", `/api/reports/${encodeURIComponent(b.dataset.del)}`);
    loadReports();
  }));
}

// ------------------------------------------------------------------ kurallar
const TEMPLATES = {
  pattern: `rules:
  - id: ORG-CS-001
    title: Eski şifreleme yardımcısı kullanılıyor
    category: SAST
    severity: high            # critical | high | medium | low | info
    confidence: medium
    cwe: CWE-327
    owasp: A02:2021 Cryptographic Failures
    files: ['**/*.cs']
    exclude-files: ['**/Tests/**']
    patterns:                 # herhangi biri eşleşirse bulgu
      - 'LegacyCrypto\\.Encrypt\\('
    not-patterns:             # satır bunlara uyuyorsa atlanır
      - '^\\s*//'
    message: LegacyCrypto sınıfı DES kullanıyor.
    remediation: AesGcm'e geçin.
`,
  config: `rules:
  - id: ORG-CFG-001
    title: Üretimde debug modu açık
    category: CONFIG
    severity: medium
    files: ['**/appsettings.Production.json']
    patterns:
      - '"EnableDebug"\\s*:\\s*true'
    message: Üretim ayarlarında debug açık.
    remediation: EnableDebug=false yapın.
`,
  sink: `# Uygulamaya özel tehlikeli bir metoda kullanıcı verisi ulaşırsa bulgu üretir.
sinks:
  - id: ORG-SQLI-001
    title: SQL Injection - özel komut çalıştırıcı
    kind: sql                 # sql | ssrf | path | command | redirect | ...
    severity: critical
    methods: [RunScript, RunScriptAsync]
    receiver: '(?i)dbHelper'  # (opsiyonel) çağrının yapıldığı nesneye regex
    args: [0]                 # kontrol edilecek argüman(lar)
    message: Script metni kullanıcı verisi içeriyor.
    remediation: Parametreli sorgu kullanın.
`,
  sanitizer: `# Bu metotların çıktısı ilgili tür için güvenli kabul edilir (yanlış pozitifleri azaltır).
sanitizers:
  sql: [EscapeSql, SqlLiteral]
  path: [SafeFileName]
  ssrf: [BuildTrustedUrl]

# Bir değişken bu metotlara argüman olarak verilirse doğrulanmış sayılır.
validators:
  ssrf: [IsAllowedHost]
  upload: [ValidateUpload]
`,
  package: `packages:
  - id: ORG-EOL-001
    name: '/^Contoso\\.Legacy\\..*/'   # tam ad veya /regex/
    ecosystem: NuGet                   # NuGet | npm
    below: '3.0.0'                     # (opsiyonel) bu sürümün altı
    severity: medium
    message: Eski iç kütüphane, güvenlik desteği yok.
    replacement: Contoso.Core 3.x
`,
  dast: `dast:
  - id: ORG-DAST-001
    title: NoSQL injection
    severity: high
    cwe: CWE-943
    inject: [query]                    # query | path
    payloads: ['{"$ne":null}', "';return true;//"]
    detect: ['MongoError', 'BSON']     # yanıtta aranacak regex
    message: Girdi NoSQL sorgusuna ulaşıyor.
    remediation: Girdiyi tip güvenli biçimde işleyin.

sensitive-paths:
  - internal/admin
`,
};

$("template").addEventListener("change", () => {
  const t = TEMPLATES[$("template").value];
  if (!t) return;
  if ($("rule-yaml").value.trim() && !confirm("Düzenleyicideki içerik şablonla değiştirilsin mi?")) return;
  $("rule-yaml").value = t;
});

function ruleMsg(text, ok) {
  $("rule-msg").textContent = text;
  $("rule-msg").className = ok ? "muted" : "error";
}

$("rule-validate").addEventListener("click", async () => {
  const r = await api("POST", "/api/rules/validate", { content: $("rule-yaml").value });
  if (!r.ok) return ruleMsg("✗ " + r.error, false);
  const c = r.counts;
  ruleMsg(`✓ Geçerli — ${c.rules} desen, ${c.sinks} sink, ${c.sanitizers} sanitizer, ${c.validators} validator, ${c.packages} paket, ${c.dast} DAST kuralı`, true);
});

$("rule-save").addEventListener("click", async () => {
  const name = $("rule-name").value.trim();
  if (!name) return ruleMsg("Bir dosya adı girin.", false);
  try {
    const r = await api("POST", "/api/rules/user", { name, content: $("rule-yaml").value });
    ruleMsg("✓ Kaydedildi: " + r.saved, true);
    loadRules();
  } catch (e) { ruleMsg("✗ " + e.message, false); }
});

$("rules-filter").addEventListener("input", renderRules);
let allRules = [];

async function loadRules() {
  const [info, user] = await Promise.all([
    api("GET", "/api/rules?source=" + encodeURIComponent($("source").value.trim())),
    api("GET", "/api/rules/user"),
  ]);
  allRules = info.items;
  $("user-dir").textContent = "Konum: " + info.userDir;
  $("builtin").textContent = "Yerleşik analizörler: " + info.builtIn.join(" · ");
  $("rules-warnings").innerHTML = info.warnings.map(esc).join("<br>");
  $("user-rules-empty").classList.toggle("hidden", user.length > 0);
  $("user-rules").innerHTML = user.map((f) => `
    <tr><td><code>${esc(f.name)}</code></td>
      <td style="text-align:right">
        <button class="secondary" data-edit="${esc(f.name)}">Düzenle</button>
        <button class="secondary" data-rm="${esc(f.name)}">🗑</button></td></tr>`).join("");
  $("user-rules").querySelectorAll("[data-edit]").forEach((b) => b.addEventListener("click", () => {
    const f = user.find((x) => x.name === b.dataset.edit);
    $("rule-name").value = f.name.replace(/\.ya?ml$/i, "");
    $("rule-yaml").value = f.content;
    window.scrollTo({ top: 0, behavior: "smooth" });
  }));
  $("user-rules").querySelectorAll("[data-rm]").forEach((b) => b.addEventListener("click", async () => {
    if (!confirm(`${b.dataset.rm} silinsin mi?`)) return;
    await api("DELETE", `/api/rules/user/${encodeURIComponent(b.dataset.rm)}`);
    loadRules();
  }));
  renderRules();
}

function renderRules() {
  const q = $("rules-filter").value.toLowerCase();
  const rows = allRules.filter((r) => !q || `${r.id} ${r.title} ${r.type} ${r.detail}`.toLowerCase().includes(q));
  $("rules-count").textContent = `(${rows.length})`;
  $("rules-body").innerHTML = rows.map((r) => `
    <tr title="${esc(r.detail)}"><td><code>${esc(r.id)}</code></td><td><span class="tag">${esc(r.type)}</span></td>
      <td><span class="badge b-${esc(r.severity)}">${SEV_TR[r.severity] ?? esc(r.severity)}</span></td><td>${esc(r.title)}</td></tr>`).join("");
}

// ------------------------------------------------------------------ bağlantılar
const PROVIDER_HELP = {
  GitHub: {
    base: "https://github.sirket.com", baseHint: "(GitHub Enterprise ise; github.com için boş bırakın)",
    html: `<b>Token oluşturma:</b> <a href="https://github.com/settings/personal-access-tokens/new" target="_blank" rel="noopener">GitHub → Settings → Developer settings → Personal access tokens</a>
      <ul><li><b>Fine-grained</b> (önerilen): taranacak repository'leri seçin, <i>Repository permissions → Contents: Read-only</i> (Metadata otomatik gelir).</li>
      <li><b>Classic</b>: özel repository'ler için <code>repo</code> kapsamı.</li>
      <li>Organizasyonda SSO varsa token'ı <i>Configure SSO → Authorize</i> ile yetkilendirin.</li></ul>`,
  },
  GitLab: {
    base: "https://gitlab.sirket.com", baseHint: "(kendi sunucunuz ise; gitlab.com için boş bırakın)",
    html: `<b>Token oluşturma:</b> GitLab → <i>Kullanıcı ayarları → Access tokens</i> (<a href="https://gitlab.com/-/user_settings/personal_access_tokens" target="_blank" rel="noopener">gitlab.com</a>)
      <ul><li>Kapsamlar: <code>read_api</code> ve <code>read_repository</code>.</li>
      <li>Grup / proje access token'ı da kullanılabilir (en az <i>Reporter</i> rolü, aynı kapsamlar).</li></ul>`,
  },
  Bitbucket: {
    base: "", baseHint: "",
    html: `<b>Token oluşturma:</b> <a href="https://id.atlassian.com/manage-profile/security/api-tokens" target="_blank" rel="noopener">Atlassian hesabı → Security → API tokens</a> → <i>Create API token with scopes</i> → Bitbucket
      <ul><li>Kapsamlar: <code>read:repository:bitbucket</code>, <code>read:user:bitbucket</code> (+ <code>read:workspace:bitbucket</code>).</li>
      <li>API token ile <b>Atlassian e-postanızı</b> da girin.</li>
      <li>Workspace / repository <b>access token</b> kullanıyorsanız e-postayı boş bırakıp <b>workspace</b> adını girin.</li>
      <li>Yalnızca Bitbucket Cloud (bitbucket.org) desteklenir.</li></ul>`,
  },
};

let editingConn = null;
const provider = () => document.querySelector("input[name=provider]:checked").value;
document.querySelectorAll("input[name=provider]").forEach((r) => r.addEventListener("change", applyProvider));

function applyProvider() {
  const p = provider(), h = PROVIDER_HELP[p];
  $("c-base-field").classList.toggle("hidden", p === "Bitbucket");
  document.querySelectorAll(".bb-only").forEach((el) => el.classList.toggle("hidden", p !== "Bitbucket"));
  $("c-base").placeholder = h.base;
  $("c-base-hint").textContent = h.baseHint;
  $("c-help").innerHTML = h.html;
}
applyProvider();

function connMsg(text, ok) {
  $("c-msg").textContent = text;
  $("c-msg").className = ok ? "muted" : "error";
}

function resetConnForm() {
  editingConn = null;
  $("conn-form-title").textContent = "Yeni bağlantı";
  ["c-name", "c-base", "c-user", "c-ws", "c-token"].forEach((id) => ($(id).value = ""));
  $("c-token-hint").textContent = "";
  $("c-cancel").classList.add("hidden");
  document.querySelectorAll("input[name=provider]").forEach((r) => (r.disabled = false));
}

$("c-cancel").addEventListener("click", () => { resetConnForm(); connMsg("", true); });

$("c-save").addEventListener("click", async () => {
  const body = {
    id: editingConn?.id ?? null, provider: provider(),
    name: $("c-name").value.trim() || provider(),
    baseUrl: provider() === "Bitbucket" ? "" : $("c-base").value.trim(),
    username: provider() === "Bitbucket" ? $("c-user").value.trim() : "",
    workspace: provider() === "Bitbucket" ? $("c-ws").value.trim() : "",
    token: $("c-token").value.trim(),
  };
  $("c-save").disabled = true;
  connMsg("Bağlantı test ediliyor…", true);
  try {
    const r = await api("POST", "/api/connections", body);
    connMsg("✓ " + r.message, true);
    resetConnForm();
    loadConnections();
  } catch (e) {
    connMsg("✗ " + e.message, false);
  } finally {
    $("c-save").disabled = false;
  }
});

async function loadConnections() {
  const list = await api("GET", "/api/connections");
  $("conn-empty").classList.toggle("hidden", list.length > 0);
  $("conn-body").innerHTML = list.map((c) => `
    <tr>
      <td><span class="prov ${esc(c.provider)}">${esc(c.provider)}</span></td>
      <td><b>${esc(c.name)}</b><br><span class="muted">${esc(c.baseUrl || { GitHub: "github.com", GitLab: "gitlab.com", Bitbucket: "bitbucket.org" }[c.provider])}${c.workspace ? " / " + esc(c.workspace) : ""}${c.username ? " · " + esc(c.username) : ""}</span></td>
      <td class="muted">token ${esc(c.tokenHint)}</td>
      <td style="text-align:right">
        <button class="secondary" data-test="${esc(c.id)}">Test et</button>
        <button class="secondary" data-edit="${esc(c.id)}">Düzenle</button>
        <button class="secondary" data-del="${esc(c.id)}" title="Sil">🗑</button>
      </td>
    </tr>`).join("");
  $("conn-body").querySelectorAll("[data-test]").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true;
    try { connMsg("✓ " + (await api("POST", `/api/connections/${encodeURIComponent(b.dataset.test)}/test`)).message, true); }
    catch (e) { connMsg("✗ " + e.message, false); }
    finally { b.disabled = false; }
  }));
  $("conn-body").querySelectorAll("[data-edit]").forEach((b) => b.addEventListener("click", () => {
    const c = list.find((x) => x.id === b.dataset.edit);
    editingConn = c;
    $("conn-form-title").textContent = "Bağlantıyı düzenle: " + c.name;
    document.querySelectorAll("input[name=provider]").forEach((r) => { r.checked = r.value === c.provider; r.disabled = r.value !== c.provider; });
    applyProvider();
    $("c-name").value = c.name;
    $("c-base").value = c.baseUrl || "";
    $("c-user").value = c.username || "";
    $("c-ws").value = c.workspace || "";
    $("c-token").value = "";
    $("c-token-hint").textContent = "(değiştirmeyecekseniz boş bırakın)";
    $("c-cancel").classList.remove("hidden");
    connMsg("", true);
    window.scrollTo({ top: 0, behavior: "smooth" });
  }));
  $("conn-body").querySelectorAll("[data-del]").forEach((b) => b.addEventListener("click", async () => {
    const c = list.find((x) => x.id === b.dataset.del);
    if (!confirm(`"${c.name}" bağlantısı silinsin mi?`)) return;
    await api("DELETE", `/api/connections/${encodeURIComponent(c.id)}`);
    if (editingConn?.id === c.id) resetConnForm();
    loadConnections();
  }));
}

if (localStorage.getItem("secscan.srctype") === "repo") {
  document.querySelector("input[name=srctype][value=repo]").checked = true;
  applySrcType();
}

// ------------------------------------------------------------------ güncelleme
$("run-update").addEventListener("click", async () => {
  $("run-update").disabled = true;
  $("update-log").classList.remove("hidden");
  $("update-log").textContent = "Güncelleniyor…";
  try {
    const r = await api("POST", "/api/update");
    $("update-log").textContent = r.logs.join("\n");
  } catch (e) {
    $("update-log").textContent = "HATA: " + e.message;
  } finally {
    $("run-update").disabled = false;
  }
});
