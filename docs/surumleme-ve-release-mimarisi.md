# CORTEX-OS 4 Katmanlı Sürümleme ve Release Mühendisliği Mimarisi

- **Belge Kapsamı:** İki Eksenli Tek Doğruluk Kaynağı (`Two-Axis SSOT`), `build.rs` Derleme Zamanı Git Kökeni (`Provenance`), `cliff.toml` Conventional Commits Kuralları, `release-plz.toml` + `cargo-semver-checks` Otomasyonu, `mise` Görevleri ve GitHub Actions `release-plz.yml` Şablonu
- **Uyumlu Ürün / Şema Sürümü:** `v3.4.1` (`CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"`)
- **Üst Dizin:** [Ana Sayfa (`README.md`)](../README.md) · [Değişiklik Günlüğü (`CHANGELOG.md`)](../CHANGELOG.md) · [Ürün Tanıtımı](./urun-tanitimi-ve-baslangic-rehberi.md) · [Özellikler ve CLI Rehberi](./ozellikler-ve-kullanim-rehberi.md)

---

## 1. Neden 4 Katmanlı Mimari? (Çözülen Mühendislik Problemi)

Büyüyen Rust çalışma alanlarında sürüm numaralarının kaynak kodda, eklenti şablonlarında, CI çıktılarında ve dokümantasyonda elle tutulması üç kritik arızaya yol açar:

1. **Sürüm Kayması (`Version Drift`):** `Cargo.toml` içinde `3.3.0` kalırken kod sabitlerinde `"3.3.0-FINAL"` ve commit mesajlarında `v3.4` yazılması, sahadaki ikilinin hangi commit'ten üretildiğini belirsizleştirir.
2. ** Depolama Şeması ile Ürün Sürümünün Birbirine Karışması:** Yeni bir CLI özelliği (`MINOR`) veya hata düzeltmesi (`PATCH`) çıktığında veritabanı şema sürümünün de artırılması, kullanıcıların mevcut `cortex.sqlite` ve `snapshot.bin` dosyalarını gereksiz yere geçersiz kılar.
3. **Etiketsiz (`Untagged`) Dağıtımlar:** Git etiketleri (`v3.3.0`, `v3.4.0`, `v3.4.1`) ile ikili sürüm arasında kriptografik/derleme zamanı bağı olmadığında hata ayıklama (`cortex doctor --json`) sırasında sahadaki ikilinin kirli (`dirty`) mi yoksa resmi etiket derlemesi mi olduğu anlaşılamaz.

CORTEX-OS bu problemi **İki Eksenli Tek Doğruluk Kaynağı (`Two-Axis SSOT`)** ve **4 Katmanlı Release Mühendisliği Mimarisi** ile kalıcı olarak çözer.

```mermaid
flowchart TD
    subgraph SSOT["Tek Doğruluk Kaynakları (SSOT)"]
        CARGO["Kök Cargo.toml ([workspace.package].version = 3.4.1)"]
        GIT["Git Grafiği (.git/HEAD + Annotated v* Etiketleri)"]
        SCHEMA["schema.rs (CORTEX_SCHEMA_VERSION = 3.3.0-FINAL)"]
    end

    subgraph L1["Katman 1: Derleme Zamanı Kökeni (crates/cortex-cli/build.rs)"]
        ENVPKG["env!(CARGO_PKG_VERSION) -> CORTEX_VERSION, CLI, MCP, Eklenti, SARIF"]
        ENVGIT["CORTEX_BUILD_VERSION + CORTEX_GIT_SHA -> --version, doctor, status"]
    end

    subgraph L2["Katman 2: Conventional Commits ve Changelog (cliff.toml)"]
        CLIFF["git-cliff Kuralları (feat->MINOR, fix/perf->PATCH, !->MAJOR)"]
        CHLOG["CHANGELOG.md (Keep a Changelog 1.1.0 + SemVer 2.0.0)"]
    end

    subgraph L3["Katman 3: CI Release-PR ve API Kırılma Kapısı (release-plz.toml)"]
        SEMCHK["cargo-semver-checks (cortex-core AST API Uyumluluk Denetimi)"]
        RELPR["Atomik version_group = cortex-os Release PR + vX.Y.Z Etiketi"]
    end

    subgraph L4["Katman 4: Yerel Geliştirici Otomasyonu (mise.toml + release.toml)"]
        VCHK["mise run version-check (5-Yüzeyli Sürüm Eşitlik Kapısı)"]
        NVER["mise run next-version (Salt-Okunur SemVer Hesaplayıcı)"]
        RPREP["mise run release-prep (Test + Bump + Changelog + Tag + Temiz İkili)"]
    end

    CARGO --> ENVPKG
    GIT --> ENVGIT
    SCHEMA --> ENVGIT
    GIT --> CLIFF
    CLIFF --> CHLOG
    CARGO --> SEMCHK
    CHLOG --> RELPR
    SEMCHK --> RELPR
    ENVPKG --> VCHK
    ENVGIT --> VCHK
    GIT --> NVER
    NVER --> RPREP
```

---

## 2. İki Eksenli Sürümleme Sözleşmesi (`Two-Axis SSOT Contract`)

CORTEX-OS'te **ürün sürümü** ile **depolama/protokol şema sürümü** kesin bir sınırla birbirinden ayrılmıştır:

| Sürüm Ekseni | Kanonik Kaynak | Mevcut Değer | Yansıtıldığı Yüzeyler | Ne Zaman Değişir? |
| :--- | :--- | :---: | :--- | :--- |
| **Eksen 1: Ürün ve İkili Sürümü (`SemVer`)** | Kök `Cargo.toml` (`[workspace.package].version`) | **`3.4.1`** | `CORTEX_VERSION`, `cortex --version`, `cortex doctor --json` (`version`), `cortex status --json` (`version`), `mcp-stdio` (`serverInfo.version`), `.agents/.../plugin.json`, `gemini-extension.json`, `SARIF 2.1.0` (`driver.version`) | Her resmi `PATCH` (`fix`/`perf`), `MINOR` (`feat`) ve `MAJOR` (`BREAKING CHANGE`) sürümünde. |
| **Eksen 1b: Derleme Kökeni (`Build Provenance`)** | `crates/cortex-cli/build.rs` + `.git/` | **`3.4.1`** *(etikette)* veya **`3.4.1+g<sha>[.dirty]`** | `cortex --version` (`build=...`), `cortex doctor --json` (`build_version`, `git_sha`), `cortex status --json` (`build_version`, `git_sha`) | Her yeni Git commit'inde, etiket (`git tag -a`) işleminde veya kirli çalışma ağacı derlemesinde otomatik güncellenir. |
| **Eksen 2: Depolama ve Tel Şeması (`Schema & Wire`)** | `crates/cortex-core/src/schema.rs` & `serve.rs` | **`3.3.0-FINAL`** *(ve lockfile `3.3.0`)* | `CORTEX_SCHEMA_VERSION`, `PROTOCOL_VERSION`, `SCHEMA_VERSION`, `cortex_meta.schema_version`, `CXSNAP33` / `CXEMB33` başlıkları, `toolchains.lock.json` | **Yalnızca** SQLite tablo şemasında veya `0600` UDS tel çerçevesinde geriye dönük uyumsuz bir göç (`migration`) gerektiğinde. |

> [!IMPORTANT]
> **Sıfır Kırılmalı İkili Güncelleme Garantisi:** Eksen 2 (`3.3.0-FINAL`) sabit tutulduğu için bir ekip `cortex` ikilisini `3.3.0` sürümünden `3.4.0` veya `3.4.1` sürümüne yükselttiğinde mevcut `~/.cortex/cortex.sqlite`, `cortex_code.sqlite` ve `snapshot.bin` dosyaları hiçbir dönüştürme veya veri kaybı olmadan doğrudan çalışmaya devam eder.

---

## 3. Katmanların Teknik İşleyişi

### 3.1 Katman 1 — `crates/cortex-cli/build.rs` Derleme Zamanı Kökeni (`Provenance`)

`crates/cortex-cli/build.rs` betiği `#![forbid(unsafe_code)]` ilkesiyle, **sıfır harici crate bağımlılığı** ve **sıfır ortam değişkeni mutasyonu** ile çalışır:

- **`CORTEX_GIT_SHA`:** `git rev-parse --short=10 HEAD` çıktısını gömer (`.git` dizini olmayan kaynak arşivlerinde veya `Dockerfile.ci` katmanlarında güvenli `"nogit"` değerine döner).
- **`CORTEX_BUILD_VERSION`:**
  - İkili tam olarak temiz bir `v3.4.1` etiketi üzerinde derlendiğinde: **`3.4.1`**.
  - Etiketten sonraki geliştirme commit'lerinde veya değiştirilmiş çalışma ağacında: **`3.4.1+g<sha>`** veya **`3.4.1+g<sha>.dirty`**.
- **Akıllı Artımlı Yeniden Derleme (`Zero-Overhead Rerun`):** Tüm kaynak ağacını izlemek yerine yalnızca `.git/HEAD`, çözümlenen dal referansı (`refs/heads/...`), `.git/packed-refs` ve `.git/refs/tags` yollarına `cargo:rerun-if-changed` uygular. Böylece normal `cargo check` / `cargo test` döngüleri milisaniyelik hızını korurken, her yeni commit veya `git tag` işlemi derleme damgasını anında yeniler.

Doğrulama komutları ve çıktıları:

```bash
# Tam sürüm, derleme kökeni, şema sözleşmesi ve süreç içi AST motoru kontrolü
cortex --version --ast-grep
# Çıktı (etiketli temiz sürümde):
# cortex 3.4.1 (build=3.4.1, schema=3.3.0-FINAL, profile=multilingual-e5-small-v1-f16, ast-grep-core=in-process-ok, smoke_matches=1)

# JSON tanılama çıktısında sürüm ve Git köken alanları
cortex doctor --json
# {"status":"ok","exit_code":0,"version":"3.4.1","build_version":"3.4.1","git_sha":"...","schema_version":"3.3.0-FINAL",...}
```

---

### 3.2 Katman 2 — `cliff.toml` ve Conventional Commits SemVer Kuralları

Depo kökündeki [`cliff.toml`](../cliff.toml), commit geçmişini deterministik olarak SemVer artışlarına ve [`CHANGELOG.md`](../CHANGELOG.md) bölümlerine dönüştürür:

| Commit Öneki / İmza | SemVer Etkisi | `CHANGELOG.md` Bölümü | Örnek Commit Başlığı |
| :--- | :---: | :--- | :--- |
| `<tip>!:` veya gövdede `BREAKING CHANGE:` | **MAJOR** (`X.0.0`) | `Kırıcı Değişiklikler (Breaking)` | `feat(ipc)!: require v4 binary handshake frame` |
| `feat:` / `feat(<kapsam>):` | **MINOR** (`3.X.0`) | `Eklenenler (Added)` | `feat(bootstrap): add native Cursor and Claude hooks` |
| `fix:` / `perf:` | **PATCH** (`3.4.X`) | `Düzeltilenler ve Performans (Fixed)` | `fix(cli): sync external wal_seq live in cortex serve` |
| `security:` / `sec:` / `fix(sec):` | **PATCH** (`3.4.X`) | `Güvenlik (Security)` | `security(sandbox): block nested symlink escape` |
| `refactor:` | Artış yok (`0`) | `Değişenler (Changed)` | `refactor(core): simplify RCU snapshot arc swap` |
| `docs:` | Artış yok (`0`) | `Dokümantasyon (Documentation)` | `docs(guide): add brownfield monorepo onboarding` |
| `test:` / `ci:` / `build:` / `chore:` | Artış yok (`0`) | *(Günlükten atlanır)* | `chore(release): v3.4.1` *(döngüyü önlemek için otomatik atlanır)* |

---

### 3.3 Katman 3 — `release-plz.toml` ve CI Release-PR Otomasyonu

Depo kökündeki [`release-plz.toml`](../release-plz.toml), `cortex-core` ve `cortex-cli` paketlerini tek bir atomik ürün olarak yönetir:

- **`version_group = "cortex-os"`:** `cortex-core` ve `cortex-cli` sürümlerinin birbirinden kopmasını engeller; her iki paket her zaman kök `[workspace.package].version` değerini paylaşır.
- **AST Seviyesinde API Kırılma Kapısı (`semver_check = true`):** `cortex-core` kütüphanesinde farkında olmadan kamuya açık (`pub`) bir Rust fonksiyon imzası veya struct alanı kırıldığında `cargo-semver-checks` bunu AST düzeyinde yakalar ve yanlışlıkla `PATCH`/`MINOR` çıkılmasını önler (`cortex-cli` ikili paket olduğu için `semver_check = false` olarak yapılandırılmıştır).
- **Tekil Çalışma Alanı Etiketi (`git_tag_name = "v{{ version }}"`):** Kafa karıştırıcı paket bazlı etiketler yerine depo genelinde tek bir `v3.4.1` etiketi üretir.

#### Hazır GitHub Actions İş Akışı Şablonu (`.github/workflows/release-plz.yml`)

> [!NOTE]
> CORTEX-OS'te `.github/workflows/**` dizini `POLICY_TAMPER_DETECTED` (`EXIT 78`) koruması altındadır. CI üzerinde otomatik Release-PR açmak istediğinizde aşağıdaki şablonu `.github/workflows/release-plz.yml` olarak kaydedip PR'ınıza `cortex:policy-approved` etiketini ekleyerek (`--policy-approved`) güvenle devreye alabilirsiniz:

```yaml
# Şablon Konumu: .github/workflows/release-plz.yml
name: CORTEX-OS Release-PR & Tag Automation

on:
  push:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: write
  pull-requests: write

concurrency:
  group: release-plz-${{ github.ref }}
  cancel-in-progress: false

jobs:
  release-plz-pr:
    name: "Update Release PR (SemVer + cargo-semver-checks + CHANGELOG.md)"
    runs-on: ubuntu-latest
    if: ${{ github.repository_owner != '' }}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: dtolnay/rust-toolchain@stable
      - uses: taiki-e/install-action@cargo-semver-checks

      - name: Run release-plz release-pr
        uses: release-plz/action@v0.5
        with:
          command: release-pr
          config: release-plz.toml
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          CARGO_REGISTRY_TOKEN: ${{ secrets.CARGO_REGISTRY_TOKEN }}

  release-plz-tag:
    name: "Tag Merged Release Commit (vX.Y.Z)"
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - uses: dtolnay/rust-toolchain@stable

      - name: Run release-plz release
        uses: release-plz/action@v0.5
        with:
          command: release
          config: release-plz.toml
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
```

---

### 3.4 Katman 4 — Yerel Geliştirici Görevleri (`mise.toml` & `release.toml`)

Harici hiçbir araç kurmadan, doğrudan depo kökündeki [`mise.toml`](../mise.toml) içine gömülü üç deterministik görevle sürüm yaşam döngüsünü yerel makinenizde yönetebilirsiniz:

#### 1. `mise run version-check` (5-Yüzeyli Sürüm Eşitlik Kapısı)
`Cargo.toml`, `Cargo.lock` (`cortex-core` + `cortex-cli`), `CHANGELOG.md` en üst sürüm başlığı, `CORTEX_SCHEMA_VERSION` (`3.3.0-FINAL`) ve derlenmiş `./target/release/cortex --version` ikilisinin birebir uyumlu olduğunu doğrular:

```bash
mise run version-check
```

#### 2. `mise run next-version` (Salt-Okunur Sonraki SemVer Hesaplayıcı)
Hiçbir dosyayı değiştirmeden son `v*` etiketinden bu yana atılan Conventional Commits kayıtlarını analiz eder ve bir sonraki sürüm numarasını hesaplar:

```bash
mise run next-version
```

#### 3. `mise run release-prep` (Uçtan Uca Yerel Sürüm Hazırlayıcı)
Temiz bir çalışma ağacında tek komutla tüm sürüm adımlarını hatasız yürütür (`auto` varsayılan olarak commit geçmişinden artış tipini seçer; isteğe bağlı `patch`, `minor` veya `major` verilebilir):

```bash
# Commit geçmişine göre otomatik SemVer artışı (veya: mise run release-prep patch)
mise run release-prep
```

`release-prep` sırasıyla şu 7 adımı atomik olarak uygular:
1. Çalışma ağacının temiz (`git status --porcelain`) olduğunu doğrular.
2. Hedef SemVer numarasını hesaplar ve `cargo test --workspace` test kapısını koşturur.
3. Kök `Cargo.toml` ve `Cargo.lock` sürümlerini günceller.
4. Son etiketten bu yana gelen commit'leri gruplayarak `CHANGELOG.md` başına `## [X.Y.Z] - YYYY-MM-DD` bölümünü ekler.
5. `cargo build --release` ve `cortex doctor --json` sağlık kapısını doğrular.
6. `chore(release): vX.Y.Z` commit'ini ve açıklamalı (`annotated`) **`vX.Y.Z`** Git etiketini oluşturur.
7. Etiketli `HEAD` üzerinde `cargo build --release` çalıştırarak `./target/release/cortex` ikilisinin tam temiz `build=X.Y.Z` damgasıyla üretilmesini sağlar.

 *(Alternatif olarak sisteminizde `cargo-release` kuruluysa [`release.toml`](../release.toml) sözleşmesi üzerinden `cargo release --workspace` de aynı etiket ve commit kurallarını paylaşır.)*
