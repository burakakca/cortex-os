# CORTEX-OS Entegrasyonlar, CI Yönetişimi ve İzolasyon Rehberi

- **Belge Kapsamı:** 4 Yerel Ajan/IDE Ekosistemi (`Google Antigravity`, `Gemini CLI`, `Claude Code`, `Cursor`), GitHub Actions `cortex ci-check` (`Tier 1` & `Tier 2`), `SCIP` İşletim Sistemi Kum Havuzları, `cortex orchestrate` Meta-Harness Durum Makinesi, Soket Aktivasyonu ve `DOC-01..DOC-08` Tanılama Matrisi
- **Uyumlu Ürün / Şema Sürümü:** `v3.4.1` (`schema=3.3.0-FINAL`)
- **Üst Dizin:** [Ana Sayfa (`README.md`)](../README.md) | [Mimari ve Çalışma Prensibi](./mimari-ve-calisma-prensibi.md) | [Özellikler ve Kullanım Rehberi](./ozellikler-ve-kullanim-rehberi.md) | [Sürümleme Mimarisi](./surumleme-ve-release-mimarisi.md)

---

## 1. Dört Yerel Ajan ve IDE Ekosistemi (`cortex bootstrap`)

`cortex bootstrap --target <antigravity|gemini|claude|cursor|all>` komutu, desteklenen dört ajan ortamının tamamı için resmi güncel şemalara birebir uyan yapılandırma dosyalarını `O_NOFOLLOW` sembolik bağ korumasıyla üretir.

### Hangi CLI İçin Hangi `--target` Seçilmeli? (`agy` vs `gemini` ve `/mcp` Keşfi)

Google ekosisteminde geliştirici makinelerinde iki farklı terminal ikilisi bulunabilir ve her biri kendi yerel eklenti dizinini okur:

| Kullandığınız Terminal / IDE Aracı | İkili ve Veri Dizini | Zorunlu `bootstrap` Hedefi | `/mcp` ve Kancaların Okunduğu Konum |
| :--- | :--- | :--- | :--- |
| **Google Antigravity CLI / IDE / 2.0** | **`agy`** (`~/.gemini/antigravity-cli/`) | `--target antigravity` *(veya `--target all`)* | `.agents/plugins/cortex-os/{mcp_config.json, hooks.json, rules/AGENTS.md}` |
| **Bağımsız Açık Kaynak Gemini CLI** | **`gemini`** (`@google/gemini-cli`) | `--target gemini` *(veya `--target all`)* | `.gemini/settings.json` ve `.gemini/extensions/cortex-os/` |

- **`agy` içinde `/mcp` yazdığınızda `cortex-os` görünmüyorsa iki temel nedeni vardır:**
  1. **Yanlış hedefle önyükleme (`--target gemini`):** Yalnızca `--target gemini` çalıştırıldığında `.agents/plugins/cortex-os/mcp_config.json` üretilmez; `agy` `.gemini/GEMINI.md` dosyasını bağlam olarak okuyabilse bile yerel `/mcp` listesinde `cortex-os` sunucusunu göremez. **Çözüm:** `cortex bootstrap --target antigravity` (veya `--target all`) çalıştırın, **`.agents/` dizinini mutlaka `git add .agents && git commit` ile `HEAD` commit'ine kaydedin** (`Stop` kancası `ci-check --base HEAD` koşturduğu için commit edilmemiş `.agents/` dosyalarını `EXIT 78` `POLICY_TAMPER_DETECTED` olarak reddeder!) ve `agy` oturumunu yeniden başlatın.
  2. **`PATH` veya `CORTEX_HOME` ortamının `agy` sürecine aktarılmaması:** `mcp_config.json` içindeki `"command": "cortex"` çağrısının başarılı olması ve doğru `daemon.sock` soketine bağlanması için `agy` komutunu başlatmadan **önce aynı kabukta** `export PATH="/Users/burakakca/Documents/work/cortex-os/target/release:$PATH"` (veya kalıcı `ln -sf .../target/release/cortex ~/.local/bin/cortex`) ve özel bir dizin kullanıyorsanız `export CORTEX_HOME=...` tanımlanmış olmalıdır.

> [!WARNING]
> **Zaman Aşımı Birimi Farkı:** Bağımsız **Gemini CLI (`gemini`)** kanca yapılandırmalarında `timeout` alanını **milisaniye (`5000`, `20000`)** cinsinden yorumlarken; **Google Antigravity (`agy`)**, **Claude Code** ve **Cursor** aynı alanı **saniye (`5`, `20`)** cinsinden yorumlar. `cortex bootstrap` bu birim ayrımını her hedef için otomatik ve hatasız uygular.

---

### 1.1 Google Antigravity (`agy` CLI, Antigravity IDE, Antigravity 2.0)

```bash
cortex bootstrap --target antigravity
```

Üretilen yerel eklenti dizini (`.agents/plugins/cortex-os/`, `4` dosya):

1. **`.agents/plugins/cortex-os/plugin.json`:** Eklenti kimliği (`name: "cortex-os"`, `displayName`, `version: "3.4.1"`, `description`, `author`, `repository`, `suggestedPrompts`).
2. **`.agents/plugins/cortex-os/mcp_config.json`:** `mcpServers.cortex-os` (`command: "cortex"`, `args: ["mcp-stdio"]`, `env: {"CORTEX_EGRESS_MODE": "cloud_llm"}`).
3. **`.agents/plugins/cortex-os/hooks.json`:** Doğrudan eklenti kökünde yer alır (**`hooks/hooks.json` alt dizini Antigravity eklentilerinde yasaktır**). Saniye cinsinden zaman aşımlarıyla üç olayı bağlar:
   - `PreInvocation` (`timeout: 5`) -> `cortex hook-agy pre-invocation`
   - `PreToolUse` (`matcher: "run_command|edit_file|write_file"`, `timeout: 5`) -> `cortex hook-agy pre-tool-use`
   - `Stop` (`timeout: 20`) -> `cortex hook-agy stop`
4. **`.agents/plugins/cortex-os/rules/AGENTS.md`:** `< 24 KB` boyut sınırına uyan, YAML önyüzü içermeyen düz Markdown yönetişim kuralları.

#### `cortex hook-agy` JSON Sözleşmeleri
- **`pre-invocation`:** İstem için hibrit bellekten dönen `<cortex_context_<nonce>>` zarfını `{"injectSteps":[{"systemMessage":{"systemMessage":"<cortex_context_...>"}}],"terminationBehavior":""}` olarak döndürür; eşleşme yoksa `{}` üretir.
- **`pre-tool-use` (`< 15 ms`, `StatelessZeroModel`):** Çalışma alanını `stdin.cwd` -> `workspacePaths[0]` sırasıyla çözer (eklenti alt dizininde çalıştığı için asla kör `.` kullanmaz). Korumalı yollara veya satır içi bastırma yorumlarına dokunan araç çağrılarını `{"decision":"deny","reason":"POLICY_TAMPER_DETECTED|SUPPRESSION_BYPASS_REQUIRES_APPROVAL: ..."}` ile bloklar; temizse `{"decision":"allow"}` döndürür.
- **`stop`:** `~/.gemini/{antigravity-cli,antigravity-ide,antigravity,antigravity-acp}/` altındaki `.jsonl` transkriptlerini `O_NOFOLLOW | O_NONBLOCK` + `fstat` ile açarak tur başına en fazla `64 KiB` yeni veriyi senkronize eder. Ardından `termination_reason == "NO_TOOL_CALL"` ve `!continuation_active` ise geçici `GIT_INDEX_FILE` üstünden tek turluk `Tier 1` denetimi koşturur; ihlal varsa en fazla bir kez `{"decision":"continue","reason":"..."}`, aksi halde `{"decision":"stop"}` döndürür.

---

### 1.2 Gemini CLI (`gemini`) ve Taşınabilir Gemini Uzantısı

```bash
cortex bootstrap --target gemini
```

Hem proje bazlı `.gemini/` kurulumunu hem de taşınabilir Gemini CLI uzantısını (`5` dosya) üretir:

1. **`.gemini/settings.json`:** `mcpServers.cortex-os` (`CORTEX_EGRESS_MODE: "cloud_llm"`) ve **milisaniye** cinsinden yaşam döngüsü kancaları:
   - `BeforeAgent` (`matcher: "*"`, `timeout: 5000`) -> `cortex hook-gemini before-agent`
   - `BeforeTool` (`matcher: "run_shell_command|write_file|replace|edit_file|patch"`, `timeout: 5000`) -> `cortex hook-gemini before-tool`
   - `AfterAgent` (`matcher: "*"`, `timeout: 20000`) -> `cortex hook-gemini after-agent`
2. **`.gemini/GEMINI.md`:** `< 24 KB` Gemini CLI çalışma alanı yönetişim kuralları.
3. **`.gemini/extensions/cortex-os/gemini-extension.json`:** Resmi uzantı bildirimi (`name: "cortex-os"`, `version: "3.4.1"`, `contextFileName: "GEMINI.md"`, `mcpServers.cortex-os`).
4. **`.gemini/extensions/cortex-os/GEMINI.md`:** Uzantı bağlam kuralları.
5. **`.gemini/extensions/cortex-os/hooks/hooks.json`:** Resmi Gemini CLI uzantı standardı gereği iç içe `hooks/hooks.json` konumunda yer alan `{"hooks": {"BeforeAgent": [...], "BeforeTool": [...], "AfterAgent": [...]}}` tanımı.

> [!TIP]
> Üretilen `.gemini/extensions/cortex-os` dizini hem doğrudan `gemini extensions link .gemini/extensions/cortex-os` komutuyla bağlanabilir hem de Antigravity ortamına `agy plugin import gemini .gemini/extensions/cortex-os` komutuyla aktarılabilir.

#### `cortex hook-gemini` Çalışma Akışı ve Su İzi (`Watermark`) Güvenliği

```mermaid
sequenceDiagram
    participant Gem as "Gemini CLI (gemini)"
    participant Hook as "cortex hook-gemini"
    participant Srv as "cortex serve (0600 UDS)"
    participant Git as "Geçici GIT_INDEX_FILE (Tier 1)"

    Gem->>Hook: "BeforeAgent stdin {session_id, cwd, prompt}"
    Hook->>Srv: "recall_context (egress_mode = cloud_llm)"
    Srv-->>Hook: "128-bit Nonce XML Bağlam Zarfı"
    Hook-->>Gem: "stdout JSON {decision: allow, hookSpecificOutput.additionalContext}"

    Gem->>Hook: "BeforeTool stdin {tool_name, tool_input, cwd}"
    Hook->>Hook: "StatelessZeroModel (< 15 ms): POSIX namei + Kabuk Alt-Jeton Taraması"
    Hook-->>Gem: "stdout JSON {decision: allow | deny, reason}"

    Gem->>Hook: "AfterAgent stdin {session_id, transcript_path, cwd, stop_hook_active}"
    Hook->>Hook: "O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC + EUID Doğrulamalı Transkript Açılışı"
    Hook->>Srv: "Artımlı Delta Yutma (session-*.json 1:1 Dizi İndeksi / .jsonl 64 KiB Ofset)"
    Hook->>Git: "stop_hook_active == false ise İzole Tier 1 Denetimi"
    Git-->>Hook: "İhlal Sayısı"
    Hook-->>Gem: "stdout JSON {decision: allow} veya Tek Turluk {decision: deny, reason}"
```

`cortex hook-gemini` üzerindeki kritik güvenlik garantileri:
- **Saf JSON `stdout`:** Çıkış kodu `0` olduğunda `stdout` kanalına yalnızca tek satırlık geçerli JSON yazılır; tüm tanılama mesajları `stderr` kanalına yönlendirilir.
- **Eksik `cwd` Durumunda Kapalı-Güvenli Red (`BeforeTool`):** Araç yükünde `cwd` eksik veya boşsa `evaluate_before_tool_payload` varsayılan olarak `"deny"` döndürür.
- **Kimlik Bilgisi İzolasyonu ve Çift Formatlı Su İzi (`gemini_transcript.rs`):** `open_verified_gemini_transcript` yalnızca `~/.gemini/{tmp,chats,sessions,history,transcripts,antigravity*}/` alt dizinlerindeki normal dosyaları kabul eder; üst seviye **`~/.gemini/oauth_creds.json`**, **`~/.gemini/google_accounts.json`** ve **`~/.gemini/settings.json`** dosyalarının sahte bir `transcript_path` ile okunmasını çekirdek seviyesinde reddeder. Yeniden yazılan `session-*.json` dosyaları (`8 MiB` üst sınır) `1:1` ham `messages` dizi indeksiyle (`thought: true` ve araç çağrısı parçaları atlanarak), eklemeli `.jsonl` dosyaları ise `64 KiB` bayt ofsetiyle izlenir; dosya küçülür veya sıfırlanırsa su izi otomatik olarak başa sarılır (`truncation-safe reset`).

---

### 1.3 Claude Code (`--target claude`)

```bash
cortex bootstrap --target claude
```

Üretilen dosyalar (`3` dosya):
- **`.mcp.json` (Depo Kökü):** Güncel Claude Code proje kapsamlı MCP standardına uygun `mcpServers.cortex-os` (`command: "cortex"`, `args: ["mcp-stdio"]`, `CORTEX_EGRESS_MODE: "cloud_llm"`).
- **`.claude/settings.json`:** Saniye cinsinden zaman aşımlarıyla `UserPromptSubmit` (`5` sn -> `cortex hook-claude user-prompt-submit`), `PreToolUse` (`matcher: "Bash|Edit|Write|MultiEdit|NotebookEdit"`, `5` sn -> `cortex hook-claude pre-tool-use`) ve `Stop` (`20` sn -> `cortex hook-claude stop`).
- **`.claude/CLAUDE.md`:** Claude Code çalışma alanı yönetişim kuralları.

`cortex hook-claude` çıktıları: `user-prompt-submit` için `{"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"..."}}` (veya `{}`), `pre-tool-use` için `permissionDecision: "allow" | "deny"`, `stop` için `!stop_hook_active` ve `Tier 1` ihlali varsa `{"decision":"block","reason":"..."}` (aksi halde `{}`).

---

### 1.4 Cursor (`--target cursor`)

```bash
cortex bootstrap --target cursor
```

Üretilen dosyalar (`3` dosya):
- **`.cursor/mcp.json`:** `mcpServers.cortex-os` (`cortex mcp-stdio`, `CORTEX_EGRESS_MODE: "cloud_llm"`).
- **`.cursor/hooks.json`:** `"version": 1` şemasıyla `beforeShellExecution` (`command: "cortex hook-cursor before-shell"`, `timeout: 5`, `failClosed: true`) ve `stop` (`command: "cortex hook-cursor stop"`, `timeout: 20`, `loop_limit: 1`).
- **`.cursor/rules/cortex-os.mdc`:** Zorunlu MDC YAML önyüzüne (`description` ve `alwaysApply: true`) sahip çalışma alanı yönetişim kural dosyası.

`cortex hook-cursor` çıktıları: `before-shell` için `{"permission":"deny","user_message":"...","agent_message":"..."}` veya `{"permission":"allow"}`; `stop` için `loop_count == 0` ve `Tier 1` ihlali varsa `{"followup_message":"..."}` (aksi halde `{}`).

---

## 2. GitHub Actions ve İki Seviyeli PR Yönetişimi (`cortex ci-check`)

`.github/workflows/cortex-ci.yml`, PR doğrulamasını iki durumsuz aşamada (`StatelessZeroModel`, `< 120 MB` RSS) yürütür:

### 2.1 Kısmi Klon (`blob:none`) Hidrasyonu ve Kimlik Bilgisi Temizliği
- `actions/checkout` sonrasında `http.<url>.extraheader` yetkilendirme başlıkları konteyner ortamına girmeden önce temizlenir.
- `--filter=blob:none` kısmi klonlarında yalnızca değişen dosyaların `base` ve `head` nesneleri toplu olarak hidrate edilir; sığ klon (`shallow`) algılanırsa `EXIT 64` (`CORTEX_ERR_SHALLOW_REPO`) ile erken uyarı verilir.

### 2.2 `Tier 1`: Politika Kilidi, Bastırma Kapısı ve `4` Kurallı Rename Mutabakatı
1. **Güvenilir `--base` Politika Yükleme (`EXIT 78`):** Kurallar PR dalındaki çalışma ağacından **değil**, doğrudan `--policy-dir` veya `git show <base>:<path>` üzerinden okunur. PR farkı `40` korumalı yönetişim/eklenti/kum-havuzu/`.env*` yolundan herhangi birini `--policy-approved` etiketi olmadan değiştirirse anında `EXIT 78` (`POLICY_TAMPER_DETECTED`) döner.
2. **Yeni Bastırma Kapısı (`EXIT 79`):** Farkın yalnızca yeni eklenen (`+`) satırlarında `// cortex-ignore` veya `// ast-grep-ignore` taranır (`--suppression-approved` yoksa `EXIT 79`). `ast-grep` tarafından taranmayan saf Markdown dokümantasyon dosyaları (`*.md`, `*.markdown`) yanlış pozitif üretmemek için bu taramadan muaftır.
3. **`4` Kurallı Kuhn-Munkres `AST` Yeniden Adlandırma Mutabakatı (`0.871` Tuzağı Koruması):**
   - Dosya taşıma veya yeniden adlandırma (`git diff -M70% --diff-filter=R`) sırasında önceden var olan teknik borcun yeni ihlal sayılmasını önler.
   - Ancak `3-4` satırlık kısa hata sarmalayıcılarının kazara **`0.871` (`%87.1`)** gibi yüksek Jaccard skoru üreterek gerçek yeni ihlalleri maskelemesini önlemek için dört koşul birlikte aranır:
     1. Normalize edilmiş `AST` jeton Jaccard benzerliği **`>= 0.80`**,
     2. `AST` düğüm sayısı tabanı **`min_ast_nodes >= 15`**,
     3. Normalize edilmiş jeton sayısı tabanı **`min_normalized_tokens >= 25`**,
     4. İki parçalı grafik üzerinde **birebir (`1:1`) Kuhn-Munkres** optimal eşleşmesi.
   - Eşiğin altında kalan taşımalar gizlenmez, inceleyici için `[MOVED_SYMBOL_CANDIDATE]` notuyla raporlanır.
4. **Rota Muhafızı (`Route-Guard`) `AST` Farkı:** `--max-fanout-files 200` sınırıyla uç nokta koruma kaldırımlarını denetler.

### 2.3 `Tier 2`: `RISK-019-SCIP` Çağrı Grafiği Erişilebilirliği ve `SARIF 2.1.0`
- `--base-scip` ve `--head-scip` indekslerini karşılaştırarak dışa açık giriş noktalarından hassas iç fonksiyonlara yeni açılan **`<= 5` adımlı (`hop`)** doğrulanmamış çağrı yollarını (`RISK-019-SCIP`) yakalar.
- Bulgular `--sarif-out <PATH>` bayrağıyla `O_NOFOLLOW` güvencesinde **SARIF `2.1.0`** formatında dışa aktarılır.

---

## 3. Sır-Korumalı `SCIP` İşletim Sistemi Kum Havuzları (`scip_runner.rs`)

Derleme zamanı makroları (`build.rs`, `proc-macro`) veya paket betikleri çalıştırabilen dil indeksleyicileri (`rust-analyzer scip`, `scip-typescript`, `scip-python`, `scip-go`) asla ham geliştirici kabuğunda koşturulmaz:

| İşletim Sistemi | İzolasyon Mekanizması ve Profil Dosyası | Gizli Dizin ve Ağ Koruması | Hata / Geri Dönüş Kodu |
| :--- | :--- | :--- | :--- |
| **macOS** | `launchd` `cortex serve` **Mode A** + `/usr/bin/sandbox-exec` (`profiles/scip-macos-seatbelt.sb`) | `(deny network*)`, çalışma alanı dışına `(deny file-write*)` ve `~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.gemini`, `~/Library/Keychains`, `.env*` dahil `17` sır yoluna `(deny file-read*)` uygular. | İç içe Seatbelt algılanırsa `EXIT 71` (`XNU_NESTED_SEATBELT`); `cortex serve` üzerinden Mode A ile çözülür. |
| **Linux** | `bwrap` (Bubblewrap) + `OverlayFS` / `fuse-overlayfs` (`scripts/cortex-scip-linux-sandbox.sh`) | `--unshare-net` ile tam ağ izolasyonu, sır dizinlerinin gizlenmesi ve kaynak ağacını kirletmeyen geçici `OverlayFS` üst katmanı (`upperdir`) sağlar. | `bwrap` veya `OverlayFS` yoksa `EXIT 77` (`CORTEX_ERR_SANDBOX_UNAVAILABLE`). |

- **`8–10 GiB` LRU Önbellek ve Tek-Uçuş (`Singleflight`):** `~/.cortex/scip-cache` dizini `8 GiB` hedef ve `10 GiB` yüksek su iziyle otomatik budanır; çalışma alanı başına `10 sn` sıçrama önleme (`debounce`) ve `singleflight` kilidi uygulanır.
- **Araç Zinciri Bütünlüğü (`toolchains.lock.json`):** İndeksleyici arşivleri kullanılmadan önce `SHA-256` özetleri doğrulanır; uyuşmazlıkta `EXIT 74` (`CORTEX_ERR_CHECKSUM_MISMATCH`) üretilir.

---

## 4. `cortex orchestrate` Meta-Harness ve İzolasyon Durum Makinesi

`cortex orchestrate`, harici alt-ajanları izole bir çalışma sınırında koşturur ve sonuçları insan müdahalesine gerek kalmadan kapalı devre doğrular:

```mermaid
stateDiagram-v2
    [*] --> PreSnapshot: "1. Ön-Koşul Anlık Görüntüsü (.env* ve Worktree SHA-256 Baseline)"
    PreSnapshot --> StageSandbox: "0400 srt Ayar Evrelemesi (~/.cortex/run) veya container-use UID 1000"
    StageSandbox --> RunSubagent: "Alt-Ajan Çalıştırma (CORTEX_ORIGIN_TRACE_ID Kilitli)"
    RunSubagent --> QuarantineUtterances: "Aday Çıktılar -> PROVISIONAL + local_only Karantinası"
    QuarantineUtterances --> GitIndexGate: "Geçici GIT_INDEX_FILE Anlık Görüntüsü + Tier 1 ci-check"

    GitIndexGate --> Exit78: "Korumalı Yol / .env* / Symlink Kurcalaması"
    GitIndexGate --> Exit80: "Yeni // cortex-ignore veya // ast-grep-ignore"
    GitIndexGate --> RunTests: "Tier 1 (+ İsteğe Bağlı Tier 2 SCIP) Temiz"

    RunTests --> Exit0: "Testler Başarılı (EXIT 0)"
    GitIndexGate --> RetryCheck: "Mekanik AST Kural İhlali"
    RunTests --> RetryCheck: "Test Hatası"

    RetryCheck --> StageSandbox: "Deneme < (1 + max_retries) -> Geri Bildirimle Yeniden Dene"
    RetryCheck --> Exit81: "Deneme Bütçesi Tükendi -> Devre Kesici Açık"

    Exit78: "EXIT 78 (POLICY_TAMPER_DETECTED)"
    Exit80: "EXIT 80 (HITL_BYPASS_REVIEW)"
    Exit81: "EXIT 81 (NEEDS_HUMAN_INTERVENTION)"
    Exit0: "EXIT 0 (Doğrulanmış Çalışma Ağacı)"
```

### Kritik İzolasyon Garantileri
1. **`0400` Salt-Okunur `srt` Evrelemesi:** `profiles/.srt-settings.json` (`19` `denyRead` sır yolu + korumalı `denyWrite` kuralları) `O_NOFOLLOW` ile okunur, doğrulanır ve `0700` izinli `~/.cortex/run/` dizinine **`0400`** izniyle kopyalanır; alt-ajan çalışma esnasında kum havuzu ayarlarını değiştiremez.
2. **`container-use` `UID 1000` Zorunluluğu:** `.container-use/environment.json` profili köksüz `UID 1000` (`agent`) kullanıcısını ve `0755` izinli `/workdir` bağlamasını zorunlu kılar.
3. **Görmezden Gelinen (`.gitignore`) `.env*` ve Bağlı Worktree Koruması:** Çalıştırma öncesinde çalışma ağacındaki ve ortak Git dizinindeki (`--git-common-dir`) tüm `.env*` ve korumalı dosyaların `(path, sha256)` özeti kaydedilir; alt-ajan Git'in izlemediği bir `.env` dosyasını bile değiştirirse `EXIT 78` ile yakalanır.
4. **Öz-Onaylama Yasağı (`Non-Self-Corroboration`):** `CORTEX_ORIGIN_TRACE_ID` damgası alt-ajan ortamına enjekte edilir; alt-ajandan gelen hiçbir tümce `HUMAN_VERIFIED` olamaz ve doğrudan `PROVISIONAL` + `local_only` karantinasına yazılır.

---

## 5. İşletim Sistemi Soket Aktivasyonu (`launchd` ve `systemd --user`)

`cortex serve`, sürekli boşta beklemek yerine ilk `UDS` bağlantısı geldiğinde işletim sistemi tarafından uyandırılacak şekilde yapılandırılabilir (`services/`):

### macOS `launchd` (`services/com.cortex.serve.plist`)
`Sockets.Listeners` altında `~/.cortex/run/daemon.sock` yolunu `SockPathMode = 384` (sekizlik **`0600`**) ile bağlar ve `cortex serve --launchd-socket Listeners` komutunu başlatır:
```bash
mkdir -p ~/.cortex/run && chmod 0700 ~/.cortex/run
cp services/com.cortex.serve.plist ~/Library/LaunchAgents/
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.cortex.serve.plist
```

### Linux `systemd --user` (`services/cortex.socket` + `services/cortex.service`)
`SocketMode=0600` ve `DirectoryMode=0700` ile `%h/.cortex/run/daemon.sock` dinleyicisini açar; servis `Type=notify` ve `MI_PURGE_DELAY=0` ile `cortex serve --systemd-notify` sürecini yönetir:
```bash
mkdir -p ~/.config/systemd/user
cp services/cortex.socket services/cortex.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now cortex.socket
```

---

## 6. `cortex doctor` (`DOC-01..DOC-08`) Salt-Okunur Tanılama ve Sorun Giderme Matrisi

`cortex doctor --json`, çalışma alanında veya `$CORTEX_HOME` altında **sıfır dosya oluşturarak** (`StatelessZeroModel`, `heavy_inits == 0`) sekiz sağlık ve güvenlik kapısını denetler:

| Kontrol Kodu | Denetlenen Alt Sistem (`title`) | Tipik Hata Kodu | Çözüm (`Remediation`) |
| :---: | :--- | :---: | :--- |
| **`DOC-01`** | `Git >= 2.38 & Full History (Non-Shallow)` | `64` | Git sürümünü `>= 2.38` seviyesine yükseltin; sığ klonlarda `git fetch --unshallow` (CI'da `fetch-depth: 0`) çalıştırın. |
| **`DOC-02`** | `In-Process ast-grep-core AST Engine` | `77` | `cortex --version --ast-grep` ile kontrol edin; bozuk derleme varsa `mise exec -- cargo build --release` ile yeniden derleyin. |
| **`DOC-03`** | `Linux Bubblewrap + OverlayFS SCIP Sandbox` | `77` / `78` | Linux iş istasyonlarında `bubblewrap` ve `fuse-overlayfs` kurun; `scripts/cortex-scip-linux-sandbox.sh` dosyasının sembolik bağ olmadığını doğrulayın. |
| **`DOC-04`** | `macOS XNU Seatbelt & 0600 UDS Socket Security` | `77` / `78` | `/usr/bin/sandbox-exec` ve `profiles/scip-macos-seatbelt.sb` bütünlüğünü kontrol edin; `daemon.sock` izni `0600` değilse eski soketi silip `cortex serve` sürecini yeniden başlatın. |
| **`DOC-05`** | `SCIP 8-10 GiB Cache, Node Runtime & Toolchain SHA-256` | `64` / `74` / `78` | `chmod 0700 ~/.cortex/scip-cache`, `Node.js >= 18 LTS` ve `cortex toolchain install --all` ile `toolchains.lock.json` özetlerini doğrulayın. |
| **`DOC-06`** | `0600 snapshot.key (32B) & 0700 ~/.cortex/run Directory` | `78` | `chmod 0600 ~/.cortex/snapshot.key` (`32` bayt normal dosya) ve `chmod 0700 ~/.cortex/run` izinlerini düzeltin. |
| **`DOC-07`** | `Subagent Isolation Profiles (srt & container-use)` | `78` | `profiles/.srt-settings.json` ve `.container-use/environment.json` dosyalarının sembolik bağ olmadığını ve kanonik `denyRead`/`denyWrite`/`UID 1000` kurallarını koruduğunu doğrulayın. |
| **`DOC-08`** | `Multi-Harness Native Layouts, Egress Fail-Closed & Hook Self-Tests` | `64` / `78` | `cortex hook-{agy,gemini,claude,cursor} --self-test` komutlarını koşturun; mevcut kurulumlarda bozuk şema veya sembolik bağ varsa ilgili hedef için `cortex bootstrap --target <antigravity\|gemini\|claude\|cursor>` çalıştırın. |
