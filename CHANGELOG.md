# Değişiklik Günlüğü (Changelog)

Bu projedeki tüm dikkat çekici değişiklikler [Keep a Changelog 1.1.0](https://keepachangelog.com/tr/1.1.0/) ve [Semantic Versioning 2.0.0](https://semver.org/lang/tr/) standartlarına uygun olarak belgelenir. Mimari detaylar ve 4 katmanlı otomasyon akışı için **[Sürümleme ve Release Mühendisliği Mimarisi (`docs/surumleme-ve-release-mimarisi.md`)](docs/surumleme-ve-release-mimarisi.md)** rehberine başvurun.

## İki Eksenli Tek Doğruluk Kaynağı (`Two-Axis SSOT`) Politikası

1. **Eksen 1 — Ürün ve İkili Sürümü (`SemVer` — `3.4.1`):**
   - Yalnızca kök `Cargo.toml` içindeki `[workspace.package].version` alanında tanımlanır ve Rust derleme zamanında `env!("CARGO_PKG_VERSION")` + `crates/cortex-cli/build.rs` (`CORTEX_BUILD_VERSION`, `CORTEX_GIT_SHA`, `CORTEX_GIT_DESCRIBE`) üzerinden tüm CLI, MCP (`serverInfo.version`), yerel ajan eklentileri (`plugin.json`, `gemini-extension.json`), `SARIF 2.1.0` (`driver.version`) ve `doctor` / `status` yüzeylerine yayılır.
   - Conventional Commits kurallarıyla ilerler: `feat` -> **MINOR** (`3.x.0`), `fix` / `perf` / `security` -> **PATCH** (`3.4.x`), `BREAKING CHANGE` veya `!:` -> **MAJOR** (`x.0.0`).
2. **Eksen 2 — Ayrıştırılmış Depolama ve Tel Şema Sözleşmesi (`CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`):**
   - `CORTEX_SCHEMA_VERSION` (`cortex.sqlite` / `cortex_code.sqlite`), `PROTOCOL_VERSION` (`0600` UDS IPC), `CXSNAP33` / `CXEMB33` ikili başlıkları ve `toolchains.lock.json` (`schema_version = "3.3.0"`) ürün sürümünden bilinçli olarak ayrıştırılmıştır.
   - Bu sayede `v3.3.0 -> v3.4.0 -> v3.4.1` ikili yükseltmeleri mevcut yerel veritabanlarını, RCU anlık görüntülerini veya çevrimdışı araç zinciri önbelleklerini **asla kırmaz**.

---

## [3.4.1] - 2026-11-16

### Eklenenler (Added)
- **4 Katmanlı Sürümleme ve Release Mühendisliği Mimarisi:**
  - **Katman 1 (`crates/cortex-cli/build.rs`):** `#![forbid(unsafe_code)]` ve sıfır harici bağımlılıkla derleme zamanı Git köken (`CORTEX_GIT_SHA`, `CORTEX_GIT_DESCRIBE`, `CORTEX_BUILD_VERSION`) damgalaması; `cortex --version [--ast-grep]`, `cortex doctor --json` ve `cortex status --json` çıktılarında `build_version`, `git_sha` ve `schema_version` raporlaması.
  - **Katman 2 (`cliff.toml`):** `git-cliff` tabanlı Conventional Commits ayrıştırıcısı ve Türkçe/İngilizce Keep-a-Changelog üretim şablonu.
  - **Katman 3 (`release-plz.toml`):** `cortex-core` (`semver_check = true`, `cargo-semver-checks` AST API kırılma kapısı) ve `cortex-cli` için atomik `version_group = "cortex-os"` Release-PR yapılandırması.
  - **Katman 4 (`release.toml` + `mise.toml` Görevleri):** `cargo-release` yapılandırması ve yerel `mise run version-check`, `mise run next-version`, `mise run release-prep` otomasyon görevleri.
- **Kamu ve Ekip Başlangıç Rehberleri:**
  - İlk kez tanışan geliştiriciler, takım liderleri ve CTO'lar için kapsamlı karşılaştırma tablosu, `Greenfield` / `Brownfield` geçiş yol haritası, ajanla ortak karar türetme (`%95` ajan taslağı + `1 sn` insan mührü) ve Dolaylı İstem Enjeksiyonu (`Indirect Prompt Injection`) SSS bölümünü içeren `docs/urun-tanitimi-ve-baslangic-rehberi.md` eklendi (`0f6de05`, `afdb969`).
  - 4 katmanlı sürümleme mimarisi ve hazır GitHub Actions `release-plz.yml` iş akışı şablonunu belgeleyen `docs/surumleme-ve-release-mimarisi.md` eklendi.
- **Sürüm Tutarlılığı Regresyon Testleri (`111/111` Çalışma Alanı Testi):** `cortex-core` (`version_two_axis_ssot_core_and_sarif_driver_parity`) ve `cortex-cli` (`version_ssot_and_schema_contract_parity`) üzerinde tüm ürün yüzeylerinin `env!("CARGO_PKG_VERSION")` ile birebir eşleştiğini doğrulayan testler eklendi.

### Düzeltilenler ve Performans (Fixed)
- **`cortex_teach_rule` Sıfır Çakışmalı Karantina ve Canlı `wal_seq` RCU Senkronizasyonu (`2636701`):**
  - `cortex_teach_rule` çağrılarının çalışma ağacındaki korumalı `.cortex/rules/` dizinine taslak dosya yazarak `Stop` / `ci-check` kapılarında `EXIT 78` (`POLICY_TAMPER_DETECTED`) tetiklemesi engellendi (`draft_rule_path: null`; aday kurallar yalnızca `cortex.sqlite` içinde evrelenir).
  - `cortex approve <MUTATION_ID>` komutuna `--sensitivity <shareable|local_only|public>` bayrağı eklendi (`PROMOTE_TEACH_RULE` üzerinde varsayılan `shareable` terfisi).
  - Çalışan `cortex serve` arka plan sunucusuna, harici CLI süreçlerinin (`cortex approve`, `cortex decide`) yaptığı `wal_seq` artışlarını sunucuyu yeniden başlatmaya gerek kalmadan (`zero-restart`) anında `ArcSwap<ActiveSnapshot>` belleğine yansıtan canlı `RCU` yakalama mekanizması eklendi.
- **Tek Doğruluk Kaynağı (`SSOT`) Sürüm Hizalaması:** Kök `Cargo.toml`, `CORTEX_VERSION`, MCP `serverInfo.version`, `plugin.json`, `gemini-extension.json`, `SARIF` sürücüsü ve tüm Türkçe dokümantasyon seti arasındaki sürüm kaymaları giderildi.

---

## [3.4.0] - 2026-11-16

### Eklenenler (Added)
- **Yerel 4-Harness Ajan Yaşam Döngüsü Köprüleri (`3e8be27`):**
  - `cortex bootstrap --target <antigravity|gemini|claude|cursor|all>` ile **Google Antigravity** (`.agents/plugins/cortex-os/`), **Bağımsız Gemini CLI** (`.gemini/` + taşınabilir `.gemini/extensions/cortex-os/`), **Claude Code** (`.mcp.json` + `.claude/settings.json`) ve **Cursor** (`.cursor/mcp.json` + `hooks.json` + `.mdc`) şemalarının `O_NOFOLLOW` güvencesiyle üretimi.
  - `cortex hook-gemini` (`before-agent`, `before-tool`, `after-agent`), `cortex hook-claude` (`user-prompt-submit`, `pre-tool-use`, `stop`) ve `cortex hook-cursor` (`before-shell`, `stop`) olay köprüleri ve `--self-test` duman testleri.
  - `gemini_transcript.rs`: `~/.gemini/oauth_creds.json` ve kimlik dosyalarını çekirdek seviyesinde reddeden, hem yeniden yazılan `session-*.json` (`1:1` dizi indeksi) hem de eklemeli `.jsonl` (`64 KiB` bayt ofseti) transkriptlerini su iziyle (`transcript_watermarks`) senkronize eden güvenli okuyucu.
  - `cortex doctor` `DOC-08` kontrolünün dört ajan ekosistemini salt-okunur olarak doğrulayacak şekilde genişletilmesi.
- **Uygulamalı Laboratuvar ve Türkçe Mühendislik Dokümantasyonu (`3e8be27`, `24271ab`, `13bf877`):**
  - `docs/mimari-ve-calisma-prensibi.md`, `docs/ozellikler-ve-kullanim-rehberi.md`, `docs/entegrasyonlar-ve-izolasyon.md` ve uçtan uca `checkout-api` yeniden üretim laboratuvarı `docs/gemini-demo-reproduce-rehberi.md` (`agy` CLI `/mcp` keşfi ve bağımsız `gemini` CLI hizalamasıyla) yayımlandı.

### Değişenler (Changed)
- **Markdown Dokümantasyon Bastırma Muafiyeti (`3e8be27`):** `ast-grep` tarafından taranmayan saf `.md` / `.markdown` dokümantasyon dosyalarının örnek olarak içerdiği bastırma dizgelerinin `EXIT 79` yanlış pozitifi üretmemesi sağlandı.

---

## [3.3.0] - 2026-11-15

### Eklenenler (Added)
- **Sprint 1 (`EP-01` — `20a5daa`): Çift-SQLite, Kilitsiz RCU ve `0600` UDS Çekirdeği:**
  - `cortex.sqlite` + `cortex_code.sqlite` `4 PRAGMA` `WAL` şeması, `trg_nodes_guard_verified_hitl` ve `PHYSICAL_DELETE_FORBIDDEN` tetikleyicileri.
  - `ArcSwap<ActiveSnapshot>` + `1024` yuvalı `DeltaOverlay` kilitsiz `RCU` belleği ve `CXSNAP33` Keyed `BLAKE3` MAC anlık görüntü kurtarma protokolü.
  - Saf-Rust SentencePiece Fairseq `+1` `multilingual-e5-small` `pread` gömme motoru (`F16` / `QInt8`), tek-sorgulu `FTS5 BM25 + 2-Hop Graf + RRF (k=60)` hibrit arama ve `128-bit CSPRNG` XML zarflaması.
- **Sprint 2 (`EP-02` & `EP-03` — `46f4c03`): İki Dilli `U-Gate`, ADR Damgalama ve `+0 MB` MCP Exocortex:**
  - Türkçe ve İngilizce `LanguageProfile` `U-Gate` (`6` polarite kuralı ve kademeli `J_stem`), `cortex calibrate` (`DIL-01..DIL-12`), `cortex decide`, `cortex approve`, `cortex adr stamp --staged`.
  - `+0 MB` ek bellekli `cortex mcp-stdio` köprüsü (`recall_context`, `cortex_steelman_challenge`, `cortex_teach_rule`, `cortex_socratic_explain`) ve `cortex hook-agy` kancaları.
- **Sprint 3 (`EP-04` — `3dd7a87`): Sır-Korumalı `SCIP` Kum Havuzları ve `3-Hop` Satranç Eleştirmeni:**
  - macOS `Seatbelt Mode A` (`profiles/scip-macos-seatbelt.sb`) ve Linux `bwrap + OverlayFS` (`scripts/cortex-scip-linux-sandbox.sh`) altında ağsız ve sır-korumalı `cortex scip` indeksleme.
  - `.cortex-pack` alan kartuşları ve `falsifiable_if` / `confidence >= 0.75` kapılı `cortex critic`.
- **Sprint 4 (`EP-04` & `EP-05` — `70c90a4`): Kör Çift-Ajanlı Sentez ve İki Seviyeli `cortex ci-check`:**
  - `cortex synthesize-rule` Kör Çift-Ajanlı süreç içi `ast-grep-core` kural sentez kapısı.
  - Durumsuz (`< 120 MB` RSS) `cortex ci-check`: `Tier 1` politika kurcalama kilidi (`EXIT 78`), bastırma kapısı (`EXIT 79`), `4` kurallı Kuhn-Munkres AST yeniden adlandırma uzlaştırması (`0.871` kısa sarmalayıcı koruması) ve `Tier 2` `RISK-019-SCIP` (`<= 5` hop) + `SARIF 2.1.0`.
- **Sprint 5 (`EP-06` — `5354759`): `cortex orchestrate`, `cortex doctor` ve `120` PR Kıyaslama Kapısı:**
  - `0400` salt-okunur `srt` ve `UID 1000` `container-use` izolasyonlu kapalı devre alt-ajan yürütücüsü (`EXIT 0 / 78 / 80 / 81`).
  - `DOC-01..DOC-08` salt-okunur `cortex doctor`, `SHA-256` kilitli `cortex toolchain install` (`EXIT 74`) ve `%1.64` yanlış pozitif oranlı `120` PR pilot doğrulaması (`cortex eval`).
