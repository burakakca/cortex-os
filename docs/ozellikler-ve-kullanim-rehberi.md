# CORTEX-OS Özellikler ve Kullanım Rehberi

- **Belge Kapsamı:** Tam CLI Komut Referansı (`22` Alt Komut + Kök Bayraklar), Kanonik Çıkış Kodları, `+0 MB` Exocortex MCP Araçları, `_genesis/constitution.yaml` Kalibrasyonu, `.cortex-pack` `3-Hop` Satranç Eleştirmeni ve Kör Çift-Ajanlı `AST` Kural Sentezi
- **Uyumlu Ürün / Şema Sürümü:** `v3.4.1` (`schema=3.3.0-FINAL`)
- **Üst Dizin:** [Ana Sayfa (`README.md`)](../README.md) | [Mimari ve Çalışma Prensibi](./mimari-ve-calisma-prensibi.md) | [Entegrasyonlar ve İzolasyon](./entegrasyonlar-ve-izolasyon.md) | [Sürümleme Mimarisi](./surumleme-ve-release-mimarisi.md)

---

## 1. Kök Bayraklar ve Tembel İlklendirme Politikası (`CommandInitPolicy`)

`cortex` ikilisi, alt komuta bağlı olarak ağır bileşenlerin (`multilingual-e5-small` gömme modeli ve SQLite bağlantıları) yüklenmesini kesin olarak kapılayan iki çalışma politikası uygular:

```bash
# İkili sürümünü, derleme kökenini (build), şema sözleşmesini ve aktif kuantizasyon profilini yazdır
cortex -V
cortex --version
# -> cortex 3.4.1 (build=3.4.1, schema=3.3.0-FINAL, profile=multilingual-e5-small-v1-f16)

# Süreç içi ast-grep-core motorunun duman testini sürümle birlikte doğrula (DOC-02)
cortex --version --ast-grep
# -> cortex 3.4.1 (build=3.4.1, schema=3.3.0-FINAL, profile=multilingual-e5-small-v1-f16, ast-grep-core=in-process-ok, smoke_matches=1)
```

| Politika Sınıfı | Garanti | Kapsanan Alt Komutlar |
| :--- | :--- | :--- |
| **`StatelessZeroModel`** (`heavy_inits == 0`) | Başlangıçta ve çalışma boyunca **sıfır** model dosyası ve **sıfır** SQLite bağlantısı açar; `< 15 ms` kanca gecikmesi ve `< 120 MB` CI RSS tavanını korur. | `ci-check`, `synthesize-rule`, `doctor`, `mcp-stdio`, `calibrate`, `adr`, `toolchain`, tüm `--self-test` bayrakları, `hook-agy pre-invocation\|pre-tool-use`, `hook-gemini before-agent\|before-tool`, `hook-claude user-prompt-submit\|pre-tool-use`, `hook-cursor before-shell` |
| **`LazyStatefulAllowed`** | Yalnızca ihtiyaç duyulan SQLite / `RCU` / `SCIP` bileşenlerini tembel (`lazy`) olarak ilklendirir. | `serve`, `recall`, `status`, `bootstrap`, `decide`, `approve`, `ingest-hook`, `eval`, `scip`, `critic`, `orchestrate`, `hook-agy stop`, `hook-gemini after-agent`, `hook-claude stop`, `hook-cursor stop` |

---

## 2. Tam CLI Komut ve Bayrak Referansı (`22` Alt Komut)

### 2.1 Bellek Sunucusu, Durum ve Hibrit Arama (`serve`, `recall`, `status`, `mcp-stdio`)

#### `cortex serve`
`0600` izinli `UDS` bellek, `U-Gate` ve `SCIP` arka plan sunucusunu başlatır (`launchd` ve `systemd --user` soket aktivasyonu desteklidir).
- **Bayraklar:** `--socket <PATH>`, `--launchd-socket <KEY>`, `--systemd-notify`, `--db <PATH>`, `--code-db <PATH>`, `--workers <N=2>`, `--verify-local-endpoint`
```bash
cortex serve --workers 2 --verify-local-endpoint
```

#### `cortex recall`
`0600` `UDS` üzerinden hibrit `BM25 + e5-small + 2-Hop Graf + RRF (k=60)` araması yürütür; varsayılan olarak `<cortex_context_<nonce>>` XML zarfı veya `--json` çıktısı döndürür.
- **Konumsal Argüman:** `<QUERY>`
- **Bayraklar:** `--workspace <DIR>`, `--namespace <NS>`, `--token-budget <N=2048>`, `--socket <PATH>`, `--json`, `--verify-local-endpoint`
```bash
cortex recall "SQLite fiziksel silme ve HITL onay kuralları" --token-budget 2048 --json
```

#### `cortex status`
Çalışan `cortex serve` sunucusunun kimlik doğrulamalı sağlık, aktif `model_id`, `RCU` ve çalışma alanı durumunu raporlar.
- **Bayraklar:** `--workspace <DIR>`, `--socket <PATH>`, `--json`
```bash
cortex status --json
```

#### `cortex mcp-stdio`
Ajan başına **`+0 MB`** ek model/veritabanı belleği tüketen `JSON-RPC 2.0` (`2024-11-05`) stdio köprüsüdür; hem satır sonu ayrılmış (`newline-delimited`) hem de `Content-Length` çerçevelemesini otomatik algılar ve çağrıları `cortex serve` soketine iletir.
- **Bayraklar:** `--socket <PATH>`, `--workspace <DIR>`, `--verify-local-endpoint`
```bash
cortex mcp-stdio --workspace /path/to/repo
```

---

### 2.2 Anayasa Kalibrasyonu, Karar Yönetimi ve Epistemik Onay (`calibrate`, `decide`, `approve`, `adr`, `ingest-hook`)

#### `cortex calibrate`
`12` kıdemli mühendislik ikilemini (`DIL-01..DIL-12`) etkileşimli veya deterministik olarak yanıtlayarak `<workspace>/_genesis/constitution.yaml` dosyasını üretir.
- **Bayraklar:** `--workspace <DIR>`, `--defaults`, `--answers <A,B,...>`
```bash
cortex calibrate --answers "A,A,A,A,A,A,A,A,A,A,A,A"
```

#### `cortex decide`
Doğrudan yerel insan otoritesiyle (`HUMAN_VERIFIED`) yeni bir mimari karar düğümü oluşturur ve tek kullanımlık `HITL` kanıtıyla SQLite grafiğine işler.
- **Zorunlu Bayraklar:** `--title <STR>`, `--body <STR>`
- **İsteğe Bağlı Bayraklar:** `--reversibility <two_way_door|one_way_door>` (varsayılan: `two_way_door`), `--sensitivity <shareable|public|local_only>` (varsayılan: `shareable`), `--uid <UID>`, `--namespace <NS>`, `--workspace <DIR>`, `--db <PATH>`, `--json`
```bash
cortex decide \
  --title "Sıfır mmap Tensör Okuma Kuralı" \
  --body "Gömme ağırlıkları SIGBUS riskini önlemek için yalnızca pread ile okunur." \
  --reversibility one_way_door \
  --sensitivity shareable \
  --json
```

#### `cortex approve`
`pending_hitl_mutations` kuyruğunda bekleyen bir mutasyonu (`PROMOTE_TEACH_RULE`, `DEPRECATE`, `MODIFY_CONSTITUTIONAL` veya çelişki çözümü) yerel insan onayıyla yürürlüğe alır. `PROMOTE_TEACH_RULE` eyleminde kuralı varsayılan olarak `(HUMAN_VERIFIED, shareable)` seviyesine yükseltir ve çalışan `cortex serve` süreci `wal_seq` artışını yeniden başlatma gerekmeden (`zero-restart`) anında `ArcSwap<ActiveSnapshot>` belleğine senkronize eder.
- **Konumsal Argüman:** `<MUTATION_ID>`
- **Bayraklar:** `--reviewer <STR=local_human_cli>`, `--note <STR>`, `--sensitivity <shareable|local_only|public>`, `--workspace <DIR>`, `--db <PATH>`, `--json`
```bash
cortex approve mut_019a8c4e7f --reviewer "burak" --note "Takım mimari incelemesinde onaylandı" --sensitivity shareable --json
```

#### `cortex adr stamp`
Git indeksine evrelenmiş (`staged`) `.md` ADR dosyalarını `O_NOFOLLOW` ve kısmi evreleme (`git add -p` / `MM`) korumasıyla kriptografik olarak damgalar.
- **Alt Komut ve Bayraklar:** `stamp --staged [--workspace <DIR>] [--db <PATH>]`
```bash
cortex adr stamp --staged
```

#### `cortex ingest-hook`
Tekil tümceleri, `.jsonl` veya Gemini CLI `session-*.json` oturum dökümlerini (`transcript_watermarks` su iziyle) ya da salt-okunur `.md` karar dosyalarını iki dilli `LanguageProfile` **U-Gate** hattından geçirir.
- **Bayraklar:** `--text <STR>`, `--lang <ISO=tr>`, `--md <PATH>`, `--transcript <PATH>`, `--conversation-id <ID>`, `--workspace <DIR>`, `--db <PATH>`, `--socket <PATH>`, `--origin-trace-id <ID>`, `--json`
```bash
cortex ingest-hook --text "Üretim konteynerlerinde root kullanıcı çalıştırmak kesinlikle yasaktır." --lang tr --json
```

---

### 2.3 Çoklu-Harness Önyükleme ve Yaşam Döngüsü Kancaları (`bootstrap`, `hook-agy`, `hook-gemini`, `hook-claude`, `hook-cursor`)

#### `cortex bootstrap`
Hedef ajan/IDE ortamı için yerel eklenti, MCP yapılandırması, yaşam döngüsü kancaları ve yönetişim kurallarını `O_NOFOLLOW` güvencesiyle oluşturur.
- **Bayraklar:** `--target <antigravity|gemini|claude|cursor|all>` (varsayılan: `antigravity`), `--workspace <DIR>`, `--db <PATH>`
- **`agy` vs `gemini` Seçim Kuralı (`/mcp` Keşfi):**
  - **`agy` CLI (`Google Antigravity CLI`, `~/.gemini/antigravity-cli/`):** `.agents/plugins/cortex-os/mcp_config.json` ve `hooks.json` dosyalarını okur. `agy` içinde **`/mcp`** komutunun `cortex-os` sunucusunu görmesi ve `PreInvocation` / `PreToolUse` / `Stop` kancalarının çalışması için **`--target antigravity`** (veya `--target all`) kullanılmalı, üretilen `.agents/` dizini **`git add` + `git commit` ile `HEAD`'e kaydedilmeli** ve `agy` başlatılmadan önce aynı kabukta `cortex` `PATH` üzerinde (ve varsa `CORTEX_HOME` export edilmiş) olmalıdır.
  - **Bağımsız `gemini` CLI (`@google/gemini-cli`):** `.gemini/settings.json` ve `.gemini/extensions/cortex-os/` düzenini okur; **`--target gemini`** (veya `--target all`) kullanılır.
```bash
# Google Antigravity CLI (agy) ve IDE için yerel eklentiyi üret (.agents/plugins/cortex-os/...)
cortex bootstrap --target antigravity

# Bağımsız açık kaynak Gemini CLI (gemini) kurulumunu üret (.gemini/settings.json + .gemini/extensions/cortex-os/...)
cortex bootstrap --target gemini

# Dört ekosistemin tamamını tek seferde üret
cortex bootstrap --target all
```

#### `cortex hook-agy`, `cortex hook-gemini`, `cortex hook-claude`, `cortex hook-cursor`
Dört ajan ekosisteminin olay güdümlü kanca köprüleridir (`stdin` JSON okur, saf `stdout` JSON döndürür):

| Komut | Olay Argümanları (`<EVENT>`) | Ortak Bayraklar |
| :--- | :--- | :--- |
| `cortex hook-agy` | `pre-invocation` \| `pre-tool-use` \| `stop` | `--self-test`, `--socket <PATH>`, `--db <PATH>` |
| `cortex hook-gemini` | `before-agent` \| `before-tool` \| `after-agent` | `--self-test`, `--socket <PATH>`, `--db <PATH>` |
| `cortex hook-claude` | `user-prompt-submit` \| `pre-tool-use` \| `stop` | `--self-test`, `--socket <PATH>`, `--db <PATH>` |
| `cortex hook-cursor` | `before-shell` \| `stop` | `--self-test`, `--socket <PATH>`, `--db <PATH>` |

```bash
cortex hook-agy --self-test
cortex hook-gemini --self-test
cortex hook-claude --self-test
cortex hook-cursor --self-test
```

---

### 2.4 Kod Grafiği, Semantik Eleştirmen ve Kural Sentezi (`scip`, `critic`, `synthesize-rule`)

#### `cortex scip`
Sır-korumalı OS kum havuzu (`macOS Seatbelt Mode A` veya `Linux bwrap + OverlayFS`) içinde `SCIP` indeksleyicisini çalıştırır (`index`) veya hazır `.scip`/`.json` dosyasını doğrular (`ingest`) ve `cortex_code.sqlite` veritabanına yazar.
- **Alt Komutlar:** `index` (varsayılan), `ingest`
- **Bayraklar:** `--workspace <DIR>`, `--socket <PATH>`, `--direct`, `--code-db <PATH>`, `--cortex-home <DIR>`, `--profile <PATH>`, `--linux-sandbox-script <PATH>`, `--cmd <STR>`, `--scip-file <PATH>`, `--force`, `--ci-ephemeral`, `--offline`, `--json`
```bash
cortex scip index --offline --json
cortex scip ingest --scip-file ./index.scip --json
```

#### `cortex critic`
Değişen dosyaları ve `1-hop` `SCIP` sembol komşularını analiz ederek en fazla `2` adet `.cortex-pack` alan kartuşunu etkinleştirir ve `3-Hop` Satranç Eleştirmeni adaylarını filtreler.
- **Bayraklar:** `--files <PATH1,PATH2>`, `--diff <BASE..HEAD>`, `--packs-dir <DIR>`, `--candidates-json <STR_OR_PATH>`, `--synthesize-rule <PATH>`, `--workspace <DIR>`, `--db <PATH>`, `--code-db <PATH>`, `--json`
```bash
cortex critic --diff HEAD~1..HEAD --json
```

#### `cortex synthesize-rule`
Kör Çift-Ajanlı (`Blind Dual-Agent`) süreç içi `ast-grep-core` kural sentez kapısını çalıştırır.
- **Konumsal / Bayrak:** `[<BUNDLE_POS>]`, `--bundle <PATH>`, `--rule-yaml <STR_OR_PATH>`, `--description <STR>`, `--generator-id <ID>`, `--tester-id <ID>`, `--must-catch <CODE>...`, `--must-pass <CODE>...`, `--clean-dir <DIR>`, `--out-dir <DIR>`, `--no-stage`, `--workspace <DIR>`, `--json`
```bash
cortex synthesize-rule --bundle ./draft-rule-bundle.json --no-stage --json
```

---

### 2.5 Durumsuz PR Kapısı, Meta-Harness, Araç Zinciri ve Tanılama (`ci-check`, `orchestrate`, `toolchain`, `doctor`, `eval`)

#### `cortex ci-check`
İki seviyeli durumsuz (`StatelessZeroModel`, `< 120 MB` RSS) PR yönetişim kapısıdır. Kuralları çalışma ağacından değil, güvenilir `--policy-dir` veya `git show <base>:<path>` kaynağından okur.
- **Bayraklar:** `--tier <1|2>` (varsayılan: `1`), `--base <REF>`, `--head <REF>`, `--head-tree <OID>`, `--policy-dir <DIR>`, `--rename-map <TSV>`, `--max-fanout-files <N=200>`, `--min-ast-nodes <N=15>`, `--min-normalized-tokens <N=25>`, `--base-scip <PATH>`, `--head-scip <PATH>`, `--no-ignore`, `--policy-approved`, `--suppression-approved`, `--sarif-out <PATH>`, `--ci-ephemeral`, `--offline`, `--skip-worktree-ignored-probe`, `--workspace <DIR>`, `--json`
```bash
# Tier 1: Durumsuz süreç içi AST + politika kurcalama + bastırma + yeniden adlandırma mutabakatı
cortex ci-check --tier 1 --base origin/main --head HEAD --no-ignore --sarif-out tier1.sarif --json

# Tier 2: Tier 1 + SCIP sembol erişilebilirlik analizi (RISK-019-SCIP <= 5 hop)
cortex ci-check --tier 2 --base origin/main --head HEAD --base-scip base.scip --head-scip head.scip --sarif-out tier2.sarif --json
```

#### `cortex orchestrate`
Alt-ajan komutlarını `srt` veya `container-use` izolasyonunda çalıştırır, geçici `GIT_INDEX_FILE` üzerinden kapalı devre `ci-check` ve test doğrulaması uygular.
- **Zorunlu Bayraklar:** `--runner <srt|container-use|direct-test>`, `--cmd <STR>`
- **İsteğe Bağlı Bayraklar:** `--base <REF>`, `--base-scip <PATH>`, `--head-scip <PATH>`, `--max-retries <N=2>`, `--test-cmd <STR>`, `--workspace <DIR>`, `--cortex-home <DIR>`, `--srt-bin <PATH>`, `--container-use-bin <PATH>`, `--srt-settings <PATH>`, `--origin-trace-id <ID>`, `--db <PATH>`, `--candidate-utterance <STR>...`, `--lang <ISO=tr>`, `--json`
```bash
cortex orchestrate \
  --runner srt \
  --cmd "agy --prompt 'Modül hata işleme tiplerini güncelle'" \
  --test-cmd "cargo test --workspace" \
  --max-retries 2 \
  --json
```

#### `cortex toolchain install`
`toolchains.lock.json` dosyasında `SHA-256` özeti sabitlenmiş `SCIP` indeksleyicilerini ve model artefaktlarını doğrular/kurar (`uyuşmazlıkta EXIT 74`).
- **Argüman ve Bayraklar:** `[<TOOL>]`, `--all`, `--lockfile <PATH=toolchains.lock.json>`, `--platform <KEY>`, `--archive <PATH>`, `--dest-root <DIR>`, `--json`
```bash
cortex toolchain install --all --json
```

#### `cortex doctor`
`DOC-01..DOC-08` ortam, kum havuzu, soket, araç zinciri ve 4-harness eklenti düzenini salt-okunur olarak denetler (`StatelessZeroModel`, `heavy_inits == 0`).
- **Bayraklar:** `--workspace <DIR>`, `--cortex-home <DIR>`, `--socket <PATH>`, `--json`
```bash
cortex doctor --json
```

#### `cortex eval`
`U-Gate` (`FP/FN <= %5`), `recall_context` (`MRR@5 >= 0.80`) ve `120` PR pilot kıyaslama kapılarını (`FPR <= %5.0`, `%100` bastırma yakalama) koşturur.
- **Bayraklar:** `--ugate-corpus <PATH=eval/sprint2_ugate_corpus.json>`, `--recall-corpus <PATH=eval/sprint2_recall_corpus.json>`, `--pr-corpus <PATH=eval/sprint5_pr_benchmark.json>`, `--json`
```bash
cortex eval --json
```

---

## 3. Kanonik Çıkış Kodları (`crates/cortex-cli/src/exit_codes.rs`)

CI boru hatları ve meta-harness otomasyonları, metin ayrıştırmak yerine aşağıdaki deterministik çıkış kodlarını kullanır:

| Çıkış Kodu | Sembolik Adı | Tetiklendiği Durum |
| :---: | :--- | :--- |
| `0` | `EXIT_OK` | Tüm yönetişim, doğrulama veya çalışma adımları hatasız tamamlandı. |
| `1` | `EXIT_CI_VIOLATION` | `Tier 1` `AST` kural ihlali, rota muhafızı (`route-guard`) regresyonu veya `Tier 2` `RISK-019-SCIP` çağrı yolu ihlali saptandı. |
| `64` | `CORTEX_ERR_SHALLOW_REPO` / `CLI_USAGE_ERROR` | Sığ klon (`shallow clone` / eksik `--base` nesnesi), geçersiz CLI kullanımı veya bozuk eklenti şeması. |
| `65` | `CORTEX_ERR_NO_PROJECT_MARKER` | Desteklenen proje belirteci (`Cargo.toml`, `tsconfig.json`, `pyproject.toml`, `go.mod`) bulunamadı. |
| `71` | `XNU_NESTED_SEATBELT` | macOS üzerinde iç içe `sandbox-exec` kısıtı algılandı (`cortex scip` çağrısı `launchd` `cortex serve` Mode A üzerinden yönlendirilmelidir). |
| `74` | `CORTEX_ERR_CHECKSUM_MISMATCH` | `toolchains.lock.json` içindeki `SHA-256` özeti ile indirilen/kurulu ikili uyuşmuyor. |
| `76` | `CORTEX_ERR_IPC_PROTOCOL` | `0600` `UDS` soket protokolü, `EUID` eşleşmesi veya `ws_cap.token` doğrulama hatası. |
| `77` | `CORTEX_ERR_SANDBOX_UNAVAILABLE` | Gerekli OS izolasyon aracı (`sandbox-exec`, `bwrap` + `OverlayFS`, `srt` veya `container-use`) bulunamadı veya çalışmıyor. |
| `78` | `POLICY_TAMPER_DETECTED` | Korumalı yönetişim/eklenti/kum-havuzu/`.env*` yollarına onaysız müdahale veya sembolik bağ (`symlink`) kurcalaması algılandı. |
| `79` | `SUPPRESSION_BYPASS_REQUIRES_APPROVAL` | PR farkında (`+` satırlarında) insan onayı (`--suppression-approved`) olmadan eklenmiş `// cortex-ignore` veya `// ast-grep-ignore` yorumu saptandı (saf `.md`/`.markdown` dokümantasyon dosyaları muaftır). |
| `80` | `HITL_BYPASS_REVIEW` | `cortex orchestrate` alt-ajan çalıştırmasında yeni bastırma yorumu saptandı; otomatik onarım yerine insan incelemesi için durduruldu. |
| `81` | `NEEDS_HUMAN_INTERVENTION` | `cortex orchestrate` kapalı devre `1 + max_retries` deneme bütçesini tüketti; devre kesici açıldı. |

---

## 4. Bilişsel Dış-Beyin (`Exocortex`) MCP Araçları (`+0 MB` Bellek)

`cortex mcp-stdio`, bağlı tüm IDE ve CLI ajanlarına dört bilişsel araç (`MCP tools/list`) sunar:

| MCP Aracı | Zorunlu Parametreler (`inputSchema`) | Bilişsel İşlevi ve Güvenlik Garantisi |
| :--- | :--- | :--- |
| **`recall_context`** | `query` *(isteğe bağlı: `namespace`, `token_budget` `>= 64`, varsayılan `2048`)* | Hibrit `RRF` belleğini ve sınırlı `SCIP` sembol grafiğini sorgular; `<revoked_decisions>` ve gözden geçirme ufku (`review horizon`) uyarılarını `128-bit CSPRNG` XML zarfında döndürür. |
| **`cortex_steelman_challenge`** | `decision_summary`, `reversibility` (`one_way_door` \| `two_way_door`) *(isteğe bağlı: `namespace`)* | Geri dönüşü zor (`one_way_door`) kararlar öncesinde `_genesis/constitution.yaml` aksiyomlarını ve geçmiş arıza kayıtlarını kullanarak **en güçlü karşı tezi (`steelman`)** ve **en az `3` kör noktayı (`blind spots`)** üretir. |
| **`cortex_teach_rule`** | `title`, `body` *(isteğe bağlı: `reversibility`, `namespace`)* | Kullanıcının öğrettiği doğal dil kuralını çalışma ağacına (`draft_rule_path: null`, `.cortex/rules/` dizinine `0` dosya yazımı) dokunmadan doğrudan `cortex.sqlite` içinde `PROVISIONAL` + `local_only` karantinasına yazar ve `PROMOTE_TEACH_RULE` `HITL` kaydı açar (`cortex approve` sonrası sıfır yeniden başlatma ile `(HUMAN_VERIFIED, shareable)` olarak yayınlanır). Alt-ajan oturumlarında (`CORTEX_ORIGIN_TRACE_ID` doluysa) `JSONRPC_PERMISSION_DENIED (-32001)` ile kesin olarak reddedilir. |
| **`cortex_socratic_explain`** | `concept` *(isteğe bağlı: `scip_symbol_opt`, `namespace`)* | Geliştiricinin `active_growth` (aktif gelişim) alanlarında hazır şablon kod dökmek yerine mevcut `mastery` alanlarıyla ve `SCIP` sembolleriyle köprü kuran Sokratik yönlendirici sorular üretir. |

> [!IMPORTANT]
> `McpBridgeConfig::effective_origin_trace_id`, ortam değişkeninden gelen `CORTEX_ORIGIN_TRACE_ID` değerini kilitler; böylece bir alt-ajan MCP çağrısı içinde `origin_trace_id: null` göndererek kendi kimliğini gizleyemez veya `cortex_teach_rule` kilidini aşamaz.

---

## 5. `_genesis/constitution.yaml` (`12` Mühendislik İkilemi)

`cortex calibrate`, ekibin mimari tercihlerini `DIL-01` ile `DIL-12` arasındaki on iki eksende kodlar (`crates/cortex-cli/src/calibrate.rs`). Bu anayasa `CONSTITUTIONAL` epistemik statüsüyle `cortex_steelman_challenge` ve `cortex_socratic_explain` araçlarına doğrudan girdi sağlar:

1. **`DIL-01` (Şema Evrimi):** Katı ileriye dönük göçler ve SQLite `CHECK`/tetikleyici garantileri vs esnek şemasız JSON belgeler.
2. **`DIL-02` (Hata İşleme):** Açık, tipli hata sınırları ve kanonik çıkış kodları vs örtük istisna yayılımı.
3. **`DIL-03` (Eşzamanlılık):** Kilitsiz `RCU` / mesaj geçişi ve sınırlı iş parçacığı yığınları vs paylaşımlı kilitli durum.
4. **`DIL-04` (Bağımlılık Politikası):** Minimal, `SHA-256` kilitli ve saf-Rust öncelikli bağımlılık ağacı vs hızlı üçüncü parti paket kullanımı.
5. **`DIL-05` (Gizlilik ve Veri Çıkışı):** Kapalı-güvenli `cloud_llm` filtresi ve yerel-öncelikli saklama vs bulut-öncelikli telemetri.
6. **`DIL-06` (Soyutlama Zamanlaması):** Üç somut kullanım kanıtlanmadan soyutlama yapmama (`Rule of Three`) vs erken genelleştirme.
7. **`DIL-07` (Test Stratejisi):** Deterministik entegrasyon ve mülkiyet/sınır testleri vs yoğun sahte nesne (`mock`) kullanımı.
8. **`DIL-08` (Performans ve Bellek):** Sıfır-`mmap` `pread`, sabit üst sınırlı arabellekler ve `< 120 MB` CI RSS bütçesi vs sınırsız önbellekleme.
9. **`DIL-09` (Güvenlik Sınırları):** `O_NOFOLLOW`, `0600` `UDS` `EUID` doğrulaması ve OS kum havuzu izolasyonu vs uygulama katmanı güveni.
10. **`DIL-10` (Geriye Dönük Uyumluluk):** Açık protokol sürümleme (`3.3.0-FINAL`) ve aşamalı kullanımdan kaldırma (`DEPRECATED`) vs kırıcı güncellemeler.
11. **`DIL-11` (Ajan Özerkliği ve Yönetişim):** `one_way_door` kararlarda zorunlu `HITL` onayı ve devre kesici vs tam özerk otomatik birleştirme.
12. **`DIL-12` (Teknik İletişim Dili):** Kanonik İngilizce sistem/kod terimlerini koruyan açık ve doğal Türkçe mühendislik dokümantasyonu.

---

## 6. `.cortex-pack` Etiket Yönlendirici ve `3-Hop` Satranç Eleştirmeni (`critic.rs`)

Genel amaçlı LLM kod inceleyicilerinin ürettiği spekülatif gürültüyü önlemek için `crates/cortex-core/src/critic.rs` iki kademeli deterministik bir filtre uygular:

1. **`.cortex-pack` Alan Kartuşları ve Etiket Yönlendirici (`<= 2` Kartuş):**
   - `<workspace>/.cortex-pack/*.pack` altındaki kartuşlar dosya yolu desenleri, dil etiketleri ve `1-hop` `SCIP` sembol komşuluklarıyla eşleştirilir.
   - Bağlam şişmesini önlemek için tek bir incelemede en yüksek puanlı **en fazla `2` kartuş** etkinleştirilir ve kartuş içeriğinin kanonik `BLAKE3` özeti doğrulanır.
2. **`3-Hop` Kanıt Zinciri ve `falsifiable_if` Filtresi (`confidence >= 0.75`):**
   - Her eleştiri adayı somut bir `3` adımlı nedensel zincir (`Hop 1: Tetikleyici Değişiklik` -> `Hop 2: Etkilenen Sembol/Sınır` -> `Hop 3: Gözlemlenebilir Arıza`) sunmak zorundadır.
   - Adayın boş olmayan, somut ve yanlışlanabilir bir **`falsifiable_if`** koşulu yoksa veya güven skoru **`0.75` altındaysa** bulgu deterministik olarak çöpe atılır.

---

## 7. Kör Çift-Ajanlı (`Blind Dual-Agent`) `AST` Kural Sentezi (`ast_synthesis.rs`)

Bir mimari kararın `Tier 1` kapısında otomatik denetlenebilmesi için yazılan `ast-grep` kuralları, tek bir ajanın kendi yazdığı kuralı yüzeysel örneklerle doğrulaması riskine karşı **Kör Çift-Ajanlı Sentez** kapısından (`cortex synthesize-rule`) geçer:

```mermaid
flowchart LR
    GEN["Üretici Ajan (generator_id)"] -->|"Taslak ast-grep YAML"| GATE["cortex synthesize-rule (Süreç İçi ast-grep-core)"]
    DESC["Doğal Dil Kural Tanımı (YAML Gizli!)"] --> TST["Kör Test Ajanı (tester_id != generator_id)"]
    TST -->|"must_catch (>= 3 Farklı AST Yapısı) + must_pass (Temiz Kod)"| GATE
    GATE -->|"100% must_catch + 0 Yanlış Pozitif"| OUT[".cortex/rules/rule_id.yml (Aday Evreleme)"]
    GATE -->|"Aynı Ajan Kimliği / Yüzeysel AST / FP > 0"| REJ["Reddedildi (Doğrulama Raporu)"]
```

Sentez kapısının zorunlu kabul koşulları şunlardır:

1. **Ayrık Ajan Kimliği:** `generator_agent_id != blind_tester_agent_id` olmalıdır; aynı ajan hem kuralı yazıp hem test örneklerini üretemez.
2. **Yapısal `AST` Çeşitliliği (`>= 3`):** `must_catch` dizisinde yalnızca değişken adı değiştirilmiş kopyalar kabul edilmez; en az `3` yapısal olarak farklı `AST` ağacı kural tarafından yakalanmalıdır.
3. **Sıfır Yanlış Pozitif (`0` FP):** `must_pass` temiz kod parçacıklarının tamamında ve varsa `--clean-dir` altındaki gerçek depo dosyalarında eşleşme sayısı kesinlikle **`0`** olmalıdır.

> [!TIP]
> Dört ajan ekosisteminin (`Antigravity`, `Gemini CLI`, `Claude Code`, `Cursor`) kanca şemaları, GitHub Actions `ci-check` boru hattı, `SCIP` kum havuzları ve `DOC-01..DOC-08` tanılama matrisi için **[Entegrasyonlar ve İzolasyon (`docs/entegrasyonlar-ve-izolasyon.md`)](./entegrasyonlar-ve-izolasyon.md)** rehberini inceleyin.
