# CORTEX-OS

**Yerel-Öncelikli Hibrit Bilişsel Dış-Beyin (`MCP Exocortex`), Harici İzolasyon Üstü Meta-Harness ve İki Seviyeli Durumsuz PR Yönetişim Çekirdeği**

- **Ürün / İkili Sürümü (`SemVer`):** `3.4.1` (`Cargo.toml` Tek Doğruluk Kaynağı · [Değişiklik Günlüğü (`CHANGELOG.md`)](CHANGELOG.md) · Depolama ve Tel Şeması: `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`)
- **Rust Sürümü ve Araç Zinciri:** `rust-version = "1.100"` (`edition = "2024"`, `mise.toml`: `rust = "1.100.0"`, `node = "26.13.1"`, `pnpm = "10.26.0"`, `python = "3.15.2"`, `go = "1.27.4"`, `cortex-cli` genelinde `#![forbid(unsafe_code)]`)
- **Doğrulanmış Test ve Kıyaslama Durumu:** `111/111` çalışma alanı testi yeşil (`71` `cortex-cli` + `40` `cortex-core`), `120` PR pilot kıyaslamasında `%1.64` yanlış pozitif oranı (`<= %5.0` tavanı) ve `%100` bastırma / kural yakalama oranı
- **Lisans:** `Apache-2.0`

> [!TIP]
> **CORTEX-OS ile İlk Kez mi Tanışıyorsunuz?** Jargonsuz ürün özeti, karşılaştırma tablosu, sıfırdan yeni projelerde (`Greenfield`) 3 dakikada kurulum ve mevcut/eski kod tabanlarına (`Brownfield`) sıfır kesintiyle geçiş yol haritası için **[Ürün Tanıtımı ve Başlangıç Rehberi (`docs/urun-tanitimi-ve-baslangic-rehberi.md`)](docs/urun-tanitimi-ve-baslangic-rehberi.md)** sayfasından başlayın.

---

## 1. Yönetici ve Mühendislik Özeti

**CORTEX-OS**, yapay zeka destekli yazılım mühendisliğinde uzun süreli ajan oturumlarının yol açtığı **bağlam çürümesini (context rot)**, **mimari kaymayı (architectural drift)**, **alt-ajan politika/sır sızıntılarını** ve **LLM öz-onaylama halüsinasyonlarını** deterministik olarak ortadan kaldıran tek ikili (`single-binary`) bir Rust mühendislik çekirdeğidir.

Sistem, ağır sunucu altyapılarına veya harici vektör veritabanlarına ihtiyaç duymadan üç tamamlayıcı sütun üzerinde çalışır:

1. **Yerel-Öncelikli Hibrit Bilişsel Dış-Beyin (`cortex serve` + `cortex mcp-stdio`):** Geliştiricinin ve ekibin mühendislik anayasasını (`_genesis/constitution.yaml`), insan onaylı mimari karar kayıtlarını (`ADR`), yürürlükten kaldırılmış kararları (`<revoked_decisions>`) ve `SCIP` sembol grafiğini çift-SQLite (`cortex.sqlite` + `cortex_code.sqlite`) ve kilitsiz `ArcSwap<ActiveSnapshot>` `RCU` belleğinde birleştirir. IDE ve CLI ajanlarına `0600` izinli Unix Domain Socket (`UDS`) ve `+0 MB` ek bellek tüketen `cortex mcp-stdio` köprüsü üzerinden bağlanır.
2. **İki Seviyeli Durumsuz Takım PR Kapısı (`cortex ci-check`):** Gömme (`embedding`) modeli veya SQLite veritabanı yüklemeden (`StatelessZeroModel`, `< 120 MB` RSS) çalışan **Tier 1** süreç içi `ast-grep-core` kapısı (`P95 <= 8 sn` yerel sıcak ikili / `< 15 sn` CI konteyner tavanı) ile önbellekli `SCIP` sembol grafiği üzerinde `<= 5` adım (`hop`) erişilebilirlik analizi yürüten **Tier 2** semantik kapısını (`RISK-019-SCIP`, `P95 < 90 sn`, `SARIF 2.1.0`) tek komutta sunar.
3. **Harici İzolasyon Üstü Meta-Harness (`cortex orchestrate`):** Alt-ajan görevlerini (`agy`, `gemini`, `claude`, `codex`, `aider`) salt-okunur evrelenmiş (`0400`) `srt` (Anthropic Sandbox Runtime) veya `UID 1000` `container-use` izolasyonunda koşturur; alt-ajan bittiği anda geçici `GIT_INDEX_FILE` anlık görüntüsü üstünden kapalı devre `Tier 1` denetimini ve proje testlerini çalıştırır; en fazla `2` otomatik onarım döngüsünden sonra çözülmezse `EXIT 81` (`NEEDS_HUMAN_INTERVENTION`) ile devreyi keser.

---

## 2. CORTEX-OS Hangi Temel Problemleri Çözer?

| Problem Sınıfı | Klasik Ajan İş Akışındaki Arıza Modu | CORTEX-OS Deterministik Çözümü |
| :--- | :--- | :--- |
| **`/compact` Bağlam Amnezisi** | Uzun oturumlarda bağlam penceresi sıkıştırıldığında eski mimari kısıtlar unutulur; iptal edilmiş desenler yeniden kodlanır. | Oturum ve istem öncesinde (`PreInvocation` / `BeforeAgent` / `UserPromptSubmit`) `FTS5 BM25 + 384-boyutlu e5-small + 2-Hop Graf + RRF (k=60)` hibrit aramasıyla aktif ve iptal edilmiş kararlar `128-bit CSPRNG` nonce korumalı XML zarfıyla enjekte edilir. |
| **Mimari Kayma ve Kısa Sarmalayıcı Tuzağı** | Kod incelemesinden kaçan kural ihlalleri ve dosya taşıma (`rename`) sırasında gizlenen regresyonlar ana dala sızar. | `Tier 1` kapısı `4` kurallı Kuhn-Munkres `AST` yeniden adlandırma mutabakatı (`Jaccard >= 0.80`, `min_ast_nodes >= 15`, `min_normalized_tokens >= 25`) ile `%87.1` sahte eşleşme tuzağını engeller; `Tier 2` `SCIP` çağrı grafiğini doğrular. |
| **Politika Kurcalama ve Sır Sızıntısı** | Bir ajan kendi kural dosyasını (`AGENTS.md`, `GEMINI.md`, `.cortex/rules`), kancalarını (`hooks.json`) veya `.env` dosyalarını değiştirerek denetimi atlatabilir. | `< 15 ms` durumsuz `PreToolUse` / `BeforeTool` kancaları (`POSIX namei` ata-sembolik-bağ çözümlü + kabuk alt-jeton tarayıcısı) ve `ci-check` / `orchestrate` koruma katmanları `40` korumalı yolu ve satır içi bastırma yorumlarını `EXIT 78` / `79` ile anında reddeder. |
| **LLM Öz-Onaylama (`Self-Corroboration`)** | Bir alt-ajanın ürettiği hatalı varsayım, kalıcı ekip kuralı (`HUMAN_VERIFIED`) gibi belleğe yazılıp gelecekteki oturumları zehirler. | `origin_trace_id` kilidi ve SQLite `trg_nodes_guard_verified_hitl` tetikleyicisi, ajan kaynaklı her çıktıyı `PROVISIONAL` + `local_only` karantinasına hapseder; `HUMAN_VERIFIED` terfisi yalnızca yerel terminalde insan onayıyla (`cortex approve`) gerçekleşir. |

> [!IMPORTANT]
> CORTEX-OS'te hiçbir yapay zeka ajanı doğrudan `HUMAN_VERIFIED` veya `CONSTITUTIONAL` statüsünde düğüm üretemez, silemez (`PHYSICAL_DELETE_FORBIDDEN`) veya yönetişim kurallarını gevşetemez. Epistemik otorite her zaman yerel geliştirici terminalindedir.

---

## 3. Sistem Mimarisi

Aşağıdaki diyagram, dört yerel ajan ekosisteminin (`Google Antigravity`, `Gemini CLI`, `Claude Code`, `Cursor`), `0600` yerel `UDS` arka plan sunucusunun, çift-SQLite + `RCU` bellek katmanının ve durumsuz `CI / Orchestrate` kapılarının uçtan uca etkileşimini gösterir:

```mermaid
flowchart TD
    subgraph Harnesses["Yerel IDE ve CLI Ajan Ekosistemleri"]
        AGY["Google Antigravity (agy CLI / IDE / 2.0)"]
        GEM["Gemini CLI (.gemini + Extension)"]
        CLD["Claude Code (.mcp.json + .claude)"]
        CUR["Cursor (.cursor/mcp.json + hooks.json)"]
    end

    subgraph Bridges["Sıfır-Model Köprüler (StatelessZeroModel)"]
        MCP["cortex mcp-stdio (+0 MB RAM, JSON-RPC 2.0)"]
        HAGY["cortex hook-agy (PreInvocation / PreToolUse / Stop)"]
        HGEM["cortex hook-gemini (BeforeAgent / BeforeTool / AfterAgent)"]
        HCLD["cortex hook-claude (UserPromptSubmit / PreToolUse / Stop)"]
        HCUR["cortex hook-cursor (beforeShellExecution / stop)"]
    end

    subgraph Daemon["Bilişsel Çekirdek Arka Plan Süreci (cortex serve)"]
        UDS["0600 UDS + EUID Eşleşmesi + ws_cap.token"]
        UGATE["İki Dilli U-Gate (TR/EN Polarite + J_stem Yönlendirme)"]
        RCU["ArcSwap ActiveSnapshot + 1024-Slot DeltaOverlay"]
        EMB["multilingual-e5-small (384d pread: F32 / F16 / Q8_0)"]
        RET["FTS5 BM25 + 2-Hop Graf + RRF (k=60) + CSPRNG XML Zarfı"]
    end

    subgraph Storage["Çift-SQLite ve Kriptografik Anlık Görüntü"]
        DB1["cortex.sqlite (WAL + 4 PRAGMA + HITL Tetikleyicileri)"]
        DB2["cortex_code.sqlite (SCIP Sembol ve Çağrı Grafiği)"]
        SNAP["snapshot.bin (CXSNAP33 + Keyed BLAKE3 MAC)"]
    end

    subgraph Gates["Durumsuz Yönetişim ve İzolasyon Kapıları"]
        ORCH["cortex orchestrate (srt 0400 / container-use UID 1000)"]
        CI1["cortex ci-check --tier 1 (Süreç İçi AST + Rename Mutabakatı)"]
        CI2["cortex ci-check --tier 2 (RISK-019-SCIP <= 5 Hop + SARIF 2.1.0)"]
        SCIPS["SCIP İndeksleyici (macOS Seatbelt Mode A / Linux bwrap + OverlayFS)"]
    end

    AGY --> MCP
    AGY --> HAGY
    GEM --> MCP
    GEM --> HGEM
    CLD --> MCP
    CLD --> HCLD
    CUR --> MCP
    CUR --> HCUR

    MCP --> UDS
    HAGY --> UDS
    HGEM --> UDS
    HCLD --> UDS

    UDS --> UGATE
    UDS --> RET
    UGATE --> DB1
    DB1 --> RCU
    DB1 <--> SNAP
    EMB --> RET
    RCU --> RET
    DB2 --> RET

    HAGY --> CI1
    HGEM --> CI1
    HCLD --> CI1
    HCUR --> CI1
    ORCH --> CI1
    CI1 --> CI2
    SCIPS --> DB2
```

---

## 4. Kurulum ve Üçlü Derleme Matrisi (`mise` + `Cargo`)

Depo kökündeki `mise.toml` ve `.cargo/config.toml`, yerel geliştirme ve üretim derlemelerini deterministik olarak sabitler (`RUSTC_WRAPPER=""`, sıfır `RUST_MIN_STACK` ortam değişkeni mutasyonu):

```bash
# 1. Sabitlenmiş araç zincirini (Rust 1.100.0, Node 26.13.1, pnpm 10.26.0, Python 3.15.2, Go 1.27.4) etkinleştirin
mise install

# 2. Çalışma alanı testlerini koşturun (cortex-core + cortex-cli)
mise exec -- cargo test --workspace

# 3. Üretim (release) ikilisini derleyin
mise exec -- cargo build --release

# 4. İkiliyi PATH üzerindeki yerel dizine kopyalayın (isteğe bağlı)
install -m 0755 ./target/release/cortex ~/.local/bin/cortex
```

### Üçlü Hedef (`Triple-Target`) Derleme ve Kuantizasyon Matrisi

| Hedef Mimari (`Target Triple`) | Cargo Özellik Bayrakları (`Features`) | Gömme Çalışma Zamanı ve `model_id` | Bağlayıcı (`Linker`) ve Bellek Sertleştirmesi |
| :--- | :--- | :--- | :--- |
| `aarch64-apple-darwin` | Varsayılan (`embed-runtime`: `cfg(target_os = "macos")` -> `candle-core` Accelerate) | Saf-Rust `pread` `IEEE 754 binary16` (`multilingual-e5-small-v1-f16`) | Yerel Apple Silicon Mach-O, sıfır `mmap` (`SIGBUS` bağışıklığı) |
| `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` | Varsayılan (`embed-runtime`: `cfg(target_env = "gnu")` -> `ort`) | ONNX Runtime `QInt8` (`multilingual-e5-small-v1-ort-qint8`) | `-Wl,--enable-new-dtags -Wl,-rpath,$ORIGIN` |
| `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` | Varsayılan (`embed-runtime`: `tract-onnx`) veya `--no-default-features --features ci-slim` | Saf-Rust `tract-onnx` `QInt8` (`multilingual-e5-small-v1-tract-qint8-opset14`) | `+crt-static`, `-Wl,-z,stack-size=2097152` (`PT_GNU_STACK = 2 MiB`) + `mimalloc` (`MI_PURGE_DELAY=0`) |

> [!TIP]
> Linux `musl` statik CI konteyner imajı (`Dockerfile.ci`), `rust:1.100.0-alpine3.24` derleyicisi ve `alpine:3.24` çalışma zamanı üzerinde `UID 10001` (`cortex`) köksüz kullanıcısıyla çalışır ve `Tier 1` kapısını `< 120 MB` tepe RSS altında tamamlar.

---

## 5. 5 Dakikada Uçtan Uca Hızlı Başlangıç

Aşağıdaki akış, yeni bir Git deposunda CORTEX-OS'i sıfırdan ayağa kaldırır:

```bash
# 1. Mühendislik anayasasını (_genesis/constitution.yaml) 12 ikilemle kalibre edin
cortex calibrate --defaults

# 2. Arka plan bellek sunucusunu 0600 UDS soketiyle başlatın (veya launchd/systemd kullanın)
cortex serve --verify-local-endpoint &

# 3. Kullandığınız IDE/CLI ajan ortamını (antigravity | gemini | claude | cursor | all) kurun
cortex bootstrap --target antigravity

# 4. İnsan onaylı bir mimari kararı (ADR) kaydedin ve Markdown damgasını vurun
cortex decide \
  --title "Veritabanı Silme Politikası" \
  --body "nodes ve edges tablolarında fiziksel DELETE yasaktır; yalnızca DEPRECATED geçişi kullanılır." \
  --reversibility one_way_door \
  --sensitivity shareable

# 5. Durumsuz Tier 1 PR yönetişim kapısını çalıştırın
cortex ci-check --tier 1 --base HEAD~1 --head HEAD --json

# 6. Bir alt-ajan görevini izole ortamda çalıştırıp kapalı devre doğrulayın
cortex orchestrate \
  --runner direct-test \
  --cmd "cargo test --workspace" \
  --base HEAD \
  --json

# 7. Ortam, sandbox, soket, araç zinciri ve eklenti sağlığını salt-okunur denetleyin (DOC-01..DOC-08)
cortex doctor --json
```

> [!TIP]
> Boş bir klasörde (`~/cortex-gemini-demo`) sıfırdan örnek bir mikro-servis kurarak tüm CORTEX-OS katmanlarını ve çıkış kodlarını (`0`, `1`, `78`, `79`, `80`, `81`) **Google Antigravity CLI (`agy`)** (veya bağımsız `gemini` CLI) ile `/mcp` üzerinden adım adım canlı deneyimlemek için **[Uygulamalı Antigravity (`agy`) & Gemini CLI Demo Rehberi (`docs/gemini-demo-reproduce-rehberi.md`)](docs/gemini-demo-reproduce-rehberi.md)** dokümanını izleyin.

---

## 6. Desteklenen Ajan ve IDE Ekosistem Matrisi (`cortex bootstrap`)

`cortex bootstrap --target <hedef>` komutu, tüm yapılandırma dosyalarını `O_NOFOLLOW` sembolik bağ korumasıyla oluşturur ve `cortex doctor` (`DOC-08`) her birini salt-okunur olarak doğrular:

| Ajan Ekosistemi ve İkili (`Binary`) | `--target` Değeri | Üretilen Dosya Düzeni | Kanca Alt Komutu | Zaman Aşımı Birimi | Yaşam Döngüsü Kancaları |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Google Antigravity** (`agy` CLI `~/.gemini/antigravity-cli/`, IDE, 2.0) | `antigravity` | `.agents/plugins/cortex-os/{plugin.json, mcp_config.json, hooks.json, rules/AGENTS.md}` | `cortex hook-agy` | **Saniye** (`5` / `5` / `20`) | `PreInvocation`, `PreToolUse`, `Stop` |
| **Bağımsız Gemini CLI** (`gemini` / `@google/gemini-cli` + Uzantı) | `gemini` | `.gemini/{settings.json, GEMINI.md}` + `.gemini/extensions/cortex-os/{gemini-extension.json, GEMINI.md, hooks/hooks.json}` | `cortex hook-gemini` | **Milisaniye** (`5000` / `5000` / `20000`) | `BeforeAgent`, `BeforeTool`, `AfterAgent` |
| **Claude Code** (`claude`) | `claude` | `.mcp.json` + `.claude/{settings.json, CLAUDE.md}` | `cortex hook-claude` | **Saniye** (`5` / `5` / `20`) | `UserPromptSubmit`, `PreToolUse`, `Stop` |
| **Cursor** | `cursor` | `.cursor/{mcp.json, hooks.json, rules/cortex-os.mdc}` | `cortex hook-cursor` | **Saniye** (`5` / `20`) | `beforeShellExecution`, `stop` |

> [!IMPORTANT]
> **`agy` CLI vs Bağımsız `gemini` CLI (`/mcp` Keşif Kuralı):** Google Antigravity ekosistemindeki terminal ikilisi **`agy`** (`~/.gemini/antigravity-cli/`), MCP sunucularını `.gemini/settings.json` dosyasından **değil**, `.agents/plugins/cortex-os/mcp_config.json` eklentisinden keşfeder. Terminalde **`agy`** kullanıyorsanız **`cortex bootstrap --target antigravity`** (veya hem `agy` hem bağımsız `gemini` dosyalarını birlikte üreten **`--target all`**) çalıştırın, üretilen `.agents/` dizinini `git add` + `git commit` ile `HEAD`'e kaydedin ve `agy` komutunu `cortex` ikilisinin `PATH` üzerinde (ve özel `CORTEX_HOME` kullanıyorsanız aynı kabukta export edilmiş) olduğu terminalde başlatın.

---

## 7. Dokümantasyon Haritası

Teknik derinlik, tam CLI referansı ve entegrasyon/izolasyon sözleşmeleri için aşağıdaki Türkçe mühendislik rehberlerine başvurun:

### Ana Teknik ve Kullanım Rehberleri
- **[Ürün Tanıtımı ve Başlangıç Rehberi (`docs/urun-tanitimi-ve-baslangic-rehberi.md`)](docs/urun-tanitimi-ve-baslangic-rehberi.md):** İlk kez tanışan geliştiriciler, takım liderleri ve CTO'lar için 30 saniyelik değer önerisi, "Önce vs. Sonra" günlük kriz senaryoları, 4 temel sütun, kapsamlı araç karşılaştırma tablosu, sıfırdan (`Greenfield`) ve mevcut/yıllanmış projelere (`Brownfield` / Monorepo) adım adım geçiş rehberi ve sıkça sorulan sorular.
- **[Uygulamalı Antigravity (`agy`) & Gemini CLI Demo Rehberi (`docs/gemini-demo-reproduce-rehberi.md`)](docs/gemini-demo-reproduce-rehberi.md):** Boş bir klasörde (`~/cortex-gemini-demo`) sıfırdan örnek bir `checkout-api` mikro-servisi kurarak **`agy` CLI (`/mcp` yerel araç keşfi + `PreInvocation` / `PreToolUse` / `Stop` `.jsonl` su izi)** ve bağımsız `gemini` CLI üzerinde `+0 MB` Exocortex MCP araçları (`recall_context`, `cortex_steelman_challenge`, `cortex_socratic_explain`, `cortex_teach_rule` -> `cortex approve`), `cortex ci-check` (`EXIT 0 / 1 / 78 / 79`), `cortex critic` (`STRIDE-001`) ve `cortex orchestrate` (`EXIT 0 / 80 / 81`) katmanlarının tamamını adım adım yeniden üretme laboratuvarı.
- **[Mimari ve Çalışma Prensibi (`docs/mimari-ve-calisma-prensibi.md`)](docs/mimari-ve-calisma-prensibi.md):** Çift-SQLite `4 PRAGMA` `WAL` şeması ve tetikleyiciler, `ArcSwap<ActiveSnapshot>` + `DeltaOverlay` kilitsiz `RCU` belleği, `CXSNAP33` `blake3` `SIGKILL` kurtarma protokolü, Fairseq `+1` `multilingual-e5-small` `pread` gömme motoru, tek-sorgulu `FTS5` `BOLA`/`egress_mode` izolasyonu + `2-Hop` graf + `RRF (k=60)`, iki dilli `LanguageProfile` **U-Gate** (`Step 0`, `6` polarite kuralı, kademeli `J_stem`) ve `cortex adr stamp --staged` ADR senkronizasyonu.
- **[Özellikler ve Kullanım Rehberi (`docs/ozellikler-ve-kullanim-rehberi.md`)](docs/ozellikler-ve-kullanim-rehberi.md):** Kök bayraklar, `CommandInitPolicy` (`StatelessZeroModel` vs `LazyStatefulAllowed`), **22 alt komutun tamamı** için bayrak ve örnekler, kanonik çıkış kodları (`0`, `1`, `64..81`), `+0 MB` Exocortex MCP araçları (`recall_context`, `cortex_steelman_challenge`, `cortex_teach_rule`, `cortex_socratic_explain`), `_genesis/constitution.yaml` (`DIL-01..DIL-12`), `.cortex-pack` `3-Hop` Satranç Eleştirmeni (`falsifiable_if`, `confidence >= 0.75`) ve Kör Çift-Ajanlı (`Blind Dual-Agent`) `AST` kural sentezi.
- **[Entegrasyonlar ve İzolasyon (`docs/entegrasyonlar-ve-izolasyon.md`)](docs/entegrasyonlar-ve-izolasyon.md):** **Google Antigravity**, **Gemini CLI** (`session-*.json` ve `.jsonl` su izi senkronizasyonu, `agy plugin import gemini`), **Claude Code** ve **Cursor** kurulum/kanca şemaları; GitHub Actions `cortex ci-check` (`Tier 1` `4` kurallı rename mutabakatı ve `0.871` tuzağı + `Tier 2` `RISK-019-SCIP` + `SARIF 2.1.0` + `blob:none`), `SCIP` OS kum havuzları (`Seatbelt Mode A` ve `bwrap` + `OverlayFS`), `cortex orchestrate` durum makinesi (`EXIT 78/80/81`), `launchd`/`systemd` soket aktivasyonu ve `DOC-01..DOC-08` sorun giderme matrisi.
- **[4 Katmanlı Sürümleme ve Release Mühendisliği Mimarisi (`docs/surumleme-ve-release-mimarisi.md`)](docs/surumleme-ve-release-mimarisi.md) & [Değişiklik Günlüğü (`CHANGELOG.md`)](CHANGELOG.md):** İki Eksenli Tek Doğruluk Kaynağı (`Cargo.toml` SemVer `3.4.1` vs `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`), `build.rs` Git köken damgalaması (`CORTEX_BUILD_VERSION`, `CORTEX_GIT_SHA`), `cliff.toml` Conventional Commits kuralları, `release-plz.toml` + `cargo-semver-checks` Release-PR otomasyonu ve `mise run version-check | next-version | release-prep` görevleri.

### Dondurulmuş Üretim Planları ve Denetim Spesifikasyonları (`docs/plans/`)
- [Üretim Mimari Spesifikasyonu (`CORTEX-OS-v3.3-FINAL-Uretim-Mimari-Plani.md`)](docs/plans/CORTEX-OS-v3.3-FINAL-Uretim-Mimari-Plani.md)
- [DevOps, CI ve İzolasyon Paketi (`CORTEX-OS-v3.3-DevOps-CI-ve-Izolasyon-Paketi.md`)](docs/plans/CORTEX-OS-v3.3-DevOps-CI-ve-Izolasyon-Paketi.md)
- [Ürün Stratejisi ve Sprint Planı (`CORTEX-OS-v3.3-Urun-Stratejisi-ve-Sprint-Plani.md`)](docs/plans/CORTEX-OS-v3.3-Urun-Stratejisi-ve-Sprint-Plani.md)
- [AppSec Güvenlik Kapısı (`CORTEX-OS-v3.3-FINAL-AppSec-Gate.md`)](docs/plans/CORTEX-OS-v3.3-FINAL-AppSec-Gate.md)
- [QA Doğrulama Kapısı (`CORTEX-OS-v3.3-FINAL-QA-Gate.md`)](docs/plans/CORTEX-OS-v3.3-FINAL-QA-Gate.md)
- [Ekip Kilit Özeti (`CORTEX-OS-v3.3-FINAL-Ekip-Kilit-Ozeti.md`)](docs/plans/CORTEX-OS-v3.3-FINAL-Ekip-Kilit-Ozeti.md)
- [Birleşik Tam Plan (`CORTEX-OS-v3.3-FINAL-TAM-PLAN.md`)](docs/plans/CORTEX-OS-v3.3-FINAL-TAM-PLAN.md)
