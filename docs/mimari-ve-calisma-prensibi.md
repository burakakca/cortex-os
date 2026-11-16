# CORTEX-OS Mimari ve Çalışma Prensibi

- **Belge Kapsamı:** İç Veri Yapıları, Çift-SQLite Şeması, Kilitsiz `RCU` Bellek Motoru, `CXEMB33` / `CXSNAP33` İkili Protokolleri, Hibrit Arama ve İki Dilli `U-Gate` Yutma Hattı
- **Uyumlu Ürün / Şema Sürümü:** `v3.4.1` (`CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"` — `crates/cortex-core` & `crates/cortex-cli`)
- **Üst Dizin:** [Ana Sayfa (`README.md`)](../README.md) | [Özellikler ve Kullanım Rehberi](./ozellikler-ve-kullanim-rehberi.md) | [Entegrasyonlar ve İzolasyon](./entegrasyonlar-ve-izolasyon.md) | [Sürümleme Mimarisi](./surumleme-ve-release-mimarisi.md)

---

## 1. Mimari Tasarım İlkeleri ve `AX-003` Sınırları

CORTEX-OS, yerel geliştirici makinesinde ve CI boru hatlarında deterministik gecikme, sıfır bellek sızıntısı ve kriptografik/epistemik bütünlük sağlamak üzere beş temel mühendislik aksiyomu üzerine inşa edilmiştir:

1. **Tek İkili, Çift Çalışma Modu (`CommandInitPolicy`):** Aynı `cortex` ikilisi hem uzun ömürlü bellek sunucusunu (`LazyStatefulAllowed`) hem de `< 15 ms` kanca ve `< 120 MB` RSS CI kapılarını (`StatelessZeroModel`, `heavy_inits == 0`) çalıştırır.
2. **Fiziksel Veritabanı Ayrımı:** Kalıcı mimari kararlar (`cortex.sqlite`) ile yüksek hacimli/yeniden üretilebilir kaynak kodu sembol grafiği (`cortex_code.sqlite`) birbirinden tamamen izole edilmiştir.
3. **Okuma Yolunda Sıfır Kilit (`Lock-Free RCU`):** Ajan istemlerinin tetiklediği `recall_context` çağrıları hiçbir zaman yazma işlemleriyle `Mutex` veya `RwLock` çekişmesine girmez.
4. **Sıfır `mmap` (`pread` Tabanlı Tensör Okuma):** Disk kesintisi veya eşzamanlı dosya değişimlerinde `SIGBUS` çökmesine yol açabilen `mmap` yerine deterministik ofsetli `pread` (`FileExt::read_at`) kullanılır.
5. **Kapalı-Güvenli Epistemik ve Gizlilik Sınırları:** Ajan çıktıları kendi kendini onaylayamaz (`origin_trace_id` karantinası) ve kimliği doğrulanmamış her istemci varsayılan olarak `"cloud_llm"` gizlilik moduna kilitlenir.

---

## 2. Çift-SQLite Depolama Mimarisi, `4 PRAGMA` Sözleşmesi ve Tetikleyiciler

CORTEX-OS durumlu katmanı (`crates/cortex-core/src/schema.rs` ve `db.rs`), `CORTEX_SCHEMA_VERSION = "3.3.0-FINAL"` şema sürümüyle iki ayrı SQLite veritabanı yönetir.

### 2.1 Bağlantı Başına Zorunlu `4 PRAGMA` ve `WAL` Kancası

Havuzdan alınan veya oluşturulan her `rusqlite::Connection` nesnesine sorgu çalıştırılmadan önce `apply_connection_init_hook` (`CONNECTION_INIT_PRAGMAS`) kancası uygulanır:

| PRAGMA Ayarı | Zorunlu Değer | Mühendislik Gerekçesi |
| :--- | :--- | :--- |
| `journal_mode` | `WAL` | Eşzamanlı okuyucuların tekil yazıcıyı bloklamamasını ve atomik geri alma / ileri sarma bütünlüğünü sağlar. |
| `foreign_keys` | `ON` (`1`) | Kenar (`edges`), revizyon ve onay tablolarındaki referans bütünlüğünü bağlantı bazında zorlar. |
| `recursive_triggers` | `OFF` (`0`) | Arşivleme ve `wal_seq` güncelleme tetikleyicilerinin sonsuz döngüye girmesini deterministik olarak engeller. |
| `synchronous` | `NORMAL` | `WAL` modunda tam dayanıklılık/performans dengesini korur; ani `SIGKILL` kurtarması `snapshot.bin + wal_seq` ile tamamlanır. |
| `busy_timeout` | `5000` (`ms`) | Kısa süreli yazma çakışmalarında `SQLITE_BUSY` hatası yerine `5` saniyeye kadar kontrollü geri çekilme uygular. |

### 2.2 `cortex.sqlite` Bilişsel Graf Tabloları (`11` Yapı)

| Tablo / Sanal Tablo | Birincil Anahtar | Rolü ve Kritik Sütun Kısıtları (`schema.rs`) |
| :--- | :--- | :--- |
| `cortex_meta` | `id INTEGER` (`CHECK (id = 1)`) | Tek satırlık üst veri kaydı: `schema_version` (`3.3.0-FINAL`), `model_id`, monoton `next_wal_seq` ve `snapshot_epoch`. |
| `nodes` | `rowid_id INTEGER` (`uid TEXT UNIQUE`) | Bilişsel düğümler (`namespace`, `node_type` `DECISION\|RULE\|AXIOM\|CONVENTION\|GOTCHA\|ANTI_PATTERN`, `stage_status` `ACTIVE\|DEPRECATED\|ARCHIVED`, `epistemic_status` `PROVISIONAL\|HUMAN_VERIFIED\|CONSTITUTIONAL`, `reversibility` `one_way_door\|two_way_door`, `sensitivity` `public\|shareable\|local_only`, `model_id`, `rev_seq`, `wal_seq`, `origin_trace_id`, `review_horizon_days`). Yoğun `384d` vektörler SQLite `BLOB` yerine `ActiveSnapshot` / `snapshot.bin` içinde tutulur. |
| `node_revisions` | `(node_uid, rev_seq)` | `nodes` üzerindeki anlamlı her `UPDATE` sonrasında (`AFTER UPDATE`) önceki revizyonu `valid_from` / `valid_until` (`CHECK (valid_until > valid_from)`) ve `wal_seq` ile arşivler. |
| `nodes_fts` | Sanal (`FTS5`) | `content='nodes'`, `content_rowid='rowid_id'` ve `tokenize='unicode61 remove_diacritics 2'` ile `uid`, `namespace`, `title`, `body` tam metin indeksini tutar. |
| `edges` | `edge_id TEXT` | Düğümler arası yönlü ilişkiler (`src_uid`, `dst_uid`, `relation` `SUPERSEDES\|DEPENDS_ON\|CONFLICTS_WITH\|DERIVES_FROM\|GOVERNED_BY`, `weight`, `stage_status` `ACTIVE\|DEPRECATED`, `rev_seq`, `wal_seq`). |
| `edge_revisions` | `(edge_id, rev_seq)` | `edges` güncellemelerinin denetim tarihçesini `AFTER UPDATE` aşamasında saklar. |
| `pending_hitl_mutations` | `mutation_id TEXT` | İnsan onayı (`cortex approve`) bekleyen mutasyon kayıtları: `target_uid`, `target_rev_seq`, `requested_action` (`DEPRECATE\|ARCHIVE\|DEMOTE\|MODIFY_CONSTITUTIONAL\|PROMOTE_TEACH_RULE`), `status` (`PENDING\|APPROVED\|REJECTED\|EXPIRED`), `actor`, `reason`, `created_at`, `resolved_at`. |
| `pending_compaction_ops` | `op_seq INTEGER` | Arka plan `RCU` kompaksiyonu çalışırken gelen canlı mutasyonları (`snapshot_epoch`, `op_kind` `UPSERT_ACTIVE\|TOMBSTONE_DEPRECATED`, `rowid_id`, `node_uid`, `wal_seq`) sıraya alır. |
| `node_access_counts` | `rowid_id INTEGER` | Bellek içi `PagedAtomicCounter` erişim sayaçlarının (`access_count >= 0`, `updated_at`) kalıcı tablosu. |
| `outbox_queue` | `outbox_id TEXT` | `NOVELTY_QUEUE`, `MUTATION_QUEUE` ve `RULE_CANDIDATE` olaylarını (`namespace`, `payload_json`, `sensitivity`, `origin_trace_id`, `status`) tutan işlemsel kutu. |
| `transcript_watermarks` | `(conversation_id, namespace)` | Oturum dökümlerinin (`transcript_path`, `session-*.json` dizi indeksi veya `.jsonl` bayt ofseti olarak `byte_offset >= 0`, `updated_at`) artımlı okuma su izlerini saklar. |

### 2.3 `cortex_code.sqlite` SCIP Kod Grafiği Tabloları (`4` Yapı)

- **`scip_meta` (`id = 1`):** `scip_version`, indekslenen Git taahhüdü (`commit_sha`) ve `indexed_at` zaman damgası.
- **`scip_symbols` (`PRIMARY KEY (file_path, symbol)`):** Göreli dosya yolu (`file_path` üzerinde `..`, başlangıç `/`, ters eğik çizgi `\` ve `NUL` baytlarını reddeden SQLite `CHECK` kısıtları), kanonik `symbol`, `kind`, `display_name` ve `doc_summary`.
- **`scip_relationships`:** Semboller arası `CALLS`, `IMPLEMENTS`, `REFERENCES`, `TYPE_DEF` ve `EXPORTS` kenarları (`Tier 2` `RISK-019-SCIP` ve `3-Hop` Satranç Eleştirmeni tarafından sorgulanır).
- **`scip_occurrences` (`PRIMARY KEY (file_path, symbol, start_line, start_col)`):** Sembollerin dosya, satır/sütun aralığı ve `role_flags` geçiş konumları.

### 2.4 Ortogonal SQLite Bütünlük Tetikleyicileri

Veritabanı katmanı, uygulama kodunda bir hata olsa bile çiğnenemeyecek beş grup SQLite tetikleyicisi barındırır:

1. **Fiziksel Silme Yasağı (`trg_nodes_prevent_physical_delete`, `trg_edges_prevent_physical_delete`):** `DELETE FROM nodes` veya `DELETE FROM edges` çağrıldığında `RAISE(ABORT, 'PHYSICAL_DELETE_FORBIDDEN')` fırlatır. Yaşam döngüsü yalnızca `stage_status` (`ACTIVE -> DEPRECATED | ARCHIVED`) geçişiyle yönetilir.
2. **Revizyona Bağlı İnsan Onayı Kilidi (`trg_nodes_guard_verified_hitl`):** `OLD.epistemic_status IN ('HUMAN_VERIFIED', 'CONSTITUTIONAL')` olan düğümlerdeki güncellemeleri denetleyen 4 bloklu `BEFORE UPDATE` tetikleyicisidir. `pending_hitl_mutations` tablosunda `target_uid = OLD.uid`, **`target_rev_seq = OLD.rev_seq`** ve `status = 'APPROVED'` koşulunu sağlayan ilgili `requested_action` (`DEPRECATE`, `ARCHIVE`, `DEMOTE`, `MODIFY_CONSTITUTIONAL`) kaydı yoksa `RAISE(ABORT, 'HITL_APPROVAL_REQUIRED')` fırlatır. Güncelleme tamamlandığında `trg_nodes_archive_revision` düğümün `rev_seq` değerini `OLD.rev_seq + 1` yaptığı için onay kaydı başka bir revizyonda yeniden kullanılamaz (otomatik tek kullanımlık tüketim).
3. **Monoton Zaman Damgası (`trg_nodes_monotonic_valid_from`, `trg_edges_monotonic_valid_from`):** Anlamlı alan güncellemelerinde `NEW.valid_from <= OLD.valid_from` ise `NON_MONOTONIC_VALID_FROM` hatasıyla işlemi durdurur.
4. **Otomatik `wal_seq` Ataması ve `AFTER UPDATE` Revizyon Arşivleme (`trg_*_assign_wal_seq_insert`, `trg_*_archive_revision`):** `AFTER INSERT` ve `AFTER UPDATE` aşamalarında `cortex_meta.next_wal_seq` değeri satıra yazılıp atomik olarak `+1` artırılır; güncellemelerde eski satır `(node_uid, rev_seq)` / `(edge_id, rev_seq)` anahtarıyla revizyon tablosuna arşivlenir ve `rev_seq` artırılır.
5. **FTS5 Metin Senkronizasyonu (`trg_nodes_fts_ai`, `trg_nodes_fts_au`):** Eklenen veya `namespace`/`title`/`body` alanları değişen düğümleri `nodes_fts` sanal tablosuyla senkronize tutar; `stage_status = 'ACTIVE'` yaşam döngüsü süzmesi ise doğrudan `retrieval.rs` içindeki tek-sorgulu `FTS5 JOIN` aşamasında zorlanır.

---

## 3. Kilitsiz `RCU` Bellek Motoru ve `CXSNAP33` `SIGKILL` Kurtarma Protokolü

`crates/cortex-core/src/rcu.rs` modülü, yüksek eşzamanlı okuma trafiğini sıfır bloklamayla karşılayan hibrit bir **Read-Copy-Update (`RCU`)** yapısı uygular:

```mermaid
flowchart LR
    subgraph Writers["Yazma ve Kompaksiyon Yolu"]
        MUT["SQLite WAL Mutasyonu (wal_seq artışı)"]
        DOV["DeltaOverlay (1024 Yuva + AtomicU64x16 Bitmask)"]
        PCO["pending_compaction_ops Günlüğü"]
        CMP["Arka Plan Kompaksiyonu + Mikrosaniye Yayın Kilidi"]
        SNP["snapshot.bin (CXSNAP33 + Keyed BLAKE3 MAC)"]
    end

    subgraph Readers["Kilitsiz Okuma Yolu (0 Mutex)"]
        ASW["ArcSwap ActiveSnapshot"]
        PAC["PagedAtomicCounter (4096 x AtomicU32 / Sayfa)"]
        QRY["recall_context / Hibrit Arama"]
    end

    MUT --> DOV
    MUT --> PCO
    DOV --> QRY
    ASW --> QRY
    QRY --> PAC
    PCO --> CMP
    CMP --> ASW
    CMP --> SNP
```

### 3.1 `ArcSwap<ActiveSnapshot>`, `DeltaOverlay` ve `PagedAtomicCounter`

- **`ActiveSnapshot`:** Tüm aktif/iptal edilmiş düğüm özetlerini, yoğun `384d` vektör matrisini ve komşuluk listelerini tutan salt-okunur anlık görüntüdür; `ArcSwap` üzerinden atomik işaretçi değişimiyle okunur.
- **`DeltaOverlay` (`1024` Yuva):** İki tam kompaksiyon arasında gerçekleşen sıcak yazımlar, sabit boyutlu `1024` yuvalı dairesel arabelleğe yerleştirilir. Aktif yuvalar `[AtomicU64; 16]` (`16 * 64 = 1024` bit) atomik bit maskesiyle izlenir; aynı düğüm birden fazla kez güncellenirse en yüksek sıra numaralı yuva kazanır. Yuvalar dolduğunda senkron kompaksiyon otomatik tetiklenir.
- **Yarışsız Kompaksiyon (`Deprecated-Leakage == 0.00`):** Arka plan iş parçacığı yeni `ActiveSnapshot` hazırlarken gelen tüm mutasyonlar `pending_compaction_ops` tablosuna kaydedilir. Yeni anlık görüntü `ArcSwap::store` ile yayınlanmadan hemen önce mikrosaniyelik yayın kilidi altında bekleyen tüm farklar uygulanır; böylece `DEPRECATED` edilmiş hiçbir düğüm bir mikrosaniye bile aktif olarak sızmaz (`Deprecated-Leakage == 0.00`).
- **`PagedAtomicCounter`:** Düğüm erişim frekansları, değişmez `rowid_id` ile indekslenen `4096` girişlik (`16 KiB`) `AtomicU32` sayfalarında kilitsiz olarak artırılır ve periyodik olarak `node_access_counts` tablosuna aktarılır.

### 3.2 `snapshot.bin` (`CXSNAP33`) İkili Çerçevesi ve İleri Sarma (`Forward Replay`)

`cortex serve` beklenmedik bir `SIGKILL` veya güç kesintisi sonrasında tüm veritabanını baştan taramak yerine `~/.cortex/snapshot.bin` dosyasından milisaniyeler içinde ayağa kalkar:

1. **Kriptografik Doğrulama:** Dosya başlığı `8` bayt sihirli dizi (`CXSNAP33`), ardından `~/.cortex/snapshot.key` (`0600` izinli `32` bayt rastgele anahtar) kullanılarak `blake3::keyed_hash` ile üretilmiş `32` bayt MAC, `8` bayt küçük-sonlu (`LE`) gövde uzunluğu ve serileştirilmiş gövdeden oluşur. MAC doğrulaması başarısız olursa bozuk/kurcalanmış anlık görüntü reddedilir ve SQLite `WAL` kaynağından temiz kurulum yapılır.
2. **`wal_seq` İleri Sarma:** Geçerli `snapshot.bin` yüklendikten sonra `nodes` ve `edges` tablolarında `wal_seq > snapshot_wal_seq` koşulunu sağlayan tüm satırlar sırasıyla belleğe uygulanarak kesinti anına kadarki tam durum geri kazanılır.

---

## 4. Sıfır-`mmap` `multilingual-e5-small` (`384d`) Gömme Motoru

`crates/cortex-core/src/tensor.rs`, iki dilli (`Türkçe` ve `İngilizce`) anlamsal benzerlik için `intfloat/multilingual-e5-small` (`384` boyut, `250.037` sözcük dağarcığı, `512` azami jeton) mimarisini kullanır.

### 4.1 Fairseq `+1` Jeton Eşlemesi ve Görev Önekleri

XLM-RoBERTa / Fairseq tabanlı `multilingual-e5-small` modeli, ham SentencePiece kimliklerini doğrudan kabul etmez; deterministik Fairseq `+1` kaydırması uygulanır:

- `sp_id == 0` -> `3` (`<unk>`)
- `sp_id == 1` -> `0` (`<s>` başlangıç jetonu)
- `sp_id == 2` -> `2` (`</s>` bitiş jetonu)
- `sp_id >= 3` -> `sp_id + 1` (dolgu jetonu `<pad> = 1` ayrıldığı için `+1` kaydırılır)
- Arama sorguları zorunlu olarak `"query: "`, depolanan karar metinleri ise `"passage: "` önekiyle kodlanır ve maskeli ortalama havuzlama (`attention-masked mean pooling`) + `L2` normalizasyonu uygulanır.

### 4.2 `CXEMB33\0` `pread` Formatı, Kuantizasyon ve Anizotropi Düzeltmesi

- **Sıfır `mmap` Okuma:** Model ağırlıkları veya önbellek tensörleri `CXEMB33\0` ikili başlığıyla saklanır ve işletim sistemi sayfa önbelleğinden `FileExt::read_at` (`pread`) ile okunur. Üç veri tipi desteklenir: tam duyarlıklı `F32`, saf-Rust `IEEE 754 binary16` (`F16`) ve her `32` ağırlık bloğunu `1` adet `f16` ölçek + `32` adet `i8` (`34` bayt) olarak kodlayan simetrik `Q8_0`.
- **Anizotropi Kalibrasyonu:** Çok dilli `e5` gömme uzayında rastgele metin çiftlerinin bile `~0.72` taban kosinüs benzerliği üretmesi nedeniyle ham skor doğrusal olarak kalibre edilir:
  $$\text{calibrated\_cos}(u, v) = \max\left(0.0,\; \frac{\cos(u, v) - 0.72}{0.28}\right)$$
- **Çapraz Hedef Eşliği (`>= 0.992`):** macOS `F16` (`multilingual-e5-small-v1-f16`), Linux GNU ORT `QInt8` (`multilingual-e5-small-v1-ort-qint8`) ve Linux musl `tract` `QInt8` (`multilingual-e5-small-v1-tract-qint8-opset14`) profilleri arasında en az `0.992` kosinüs eşliği garanti edilir. `cortex_meta.model_id` değiştiğinde uyumsuz vektörler otomatik yeniden hesaplanır.

---

## 5. Hibrit Geri Getirim, `BOLA`/`egress_mode` İzolasyonu ve `CSPRNG` XML Zarfı

Bir ajan `recall_context` çağırdığında veya yaşam döngüsü kancası tetiklendiğinde (`PreInvocation`, `BeforeAgent`, `UserPromptSubmit`), `crates/cortex-core/src/retrieval.rs` ve `crates/cortex-cli/src/ipc.rs` beş aşamalı bir güvenlik ve sıralama hattı işletir:

```mermaid
sequenceDiagram
    participant Client as "Ajan Kancası / mcp-stdio"
    participant UDS as "cortex serve (0600 UDS)"
    participant FTS as "SQLite FTS5 + BOLA/Egress JOIN"
    participant RCU as "RCU 384d + 2-Hop Graf + RRF"

    Client->>UDS: "HELLO (ws_cap.token + CORTEX_EGRESS_MODE)"
    UDS->>UDS: "EUID Eşleşmesi + Sabit-Zamanlı Token Doğrulaması"
    UDS->>UDS: "Kapalı-Güvenli Egress Çözümü (Varsayılan: cloud_llm)"
    Client->>UDS: "RecallRequest (query, token_budget)"
    UDS->>FTS: "sanitize_fts5_query + Tek-Sorgu JOIN (namespace, ACTIVE, HUMAN_VERIFIED, sensitivity)"
    FTS-->>UDS: "BM25 Adayları (2.5x Başlık, 1.0x Gövde)"
    UDS->>RCU: "Yoğun e5-small Arama + 2-Hop Komşuluk (max_degree=32) + SUPERSEDES Zinciri"
    RCU-->>UDS: "Parametresiz RRF (k=60.0) + Token Bütçesi Kesimi"
    UDS-->>Client: "128-bit OsRng Nonce XML Zarfı (Tam Karakter Kaçışlı)"
```

### 5.1 Soket Kimlik Doğrulaması ve Tek-Sorgulu `BOLA` / `egress_mode` Filtresi

1. **Çekirdek Kimliği ve Yetenek Jetonu:** `cortex serve`, soket dosyasını `0600` izniyle oluşturur; macOS'te `LOCAL_PEERCRED`, Linux'ta `SO_PEERCRED` ile bağlanan sürecin etkin kullanıcı kimliğini (`peer_uid == geteuid()`) doğrular. Ardından `.git/cortex/ws_cap.token` (`0600`) içindeki gizli jetonu sabit zamanda karşılaştırarak istemciyi `ws:<32hex>` ad alanına kilitler.
2. **Tek-Sorgulu `FTS5 JOIN`:** Kiracı (`namespace`), yaşam döngüsü (`stage_status = 'ACTIVE'`), epistemik otorite (`HUMAN_VERIFIED` veya `CONSTITUTIONAL`) ve gizlilik (`sensitivity`) filtreleri uygulama belleğinde sonradan **değil**, doğrudan SQLite `FTS5 JOIN` sorgusunun `WHERE` koşulunda uygulanır (`bm25(nodes_fts, 0.0, 0.0, 2.5, 1.0)`).
3. **Kapalı-Güvenli `egress_mode`:** İstemci açıkça doğrulanmış bir yerel uç noktadan `strictly_local` bildirmediği sürece oturum `"cloud_llm"` moduna düşer ve `sensitivity = 'local_only'` olan düğümler sorgu motorundan asla dışarı çıkmaz.

### 5.2 `2-Hop` Graf Genişletmesi, `RRF (k = 60.0)` ve `128-bit` XML Sınırı

- **Graf ve İptal Zinciri:** Tohum düğümlerin etrafındaki kenarlar düğüm başına en fazla `MAX_GRAPH_DEGREE = 32` komşu sınırı ile `2` adıma kadar genişletilir. Eğer bir karar daha yeni bir karar tarafından `SUPERSEDES` kenarıyla geçersiz kılınmışsa, eski karar `<revoked_decisions>` bölümüne eklenerek ajanın eski desene geri dönmesi engellenir.
- **Parametresiz `RRF`:** Seyrek (`BM25`), yoğun (`e5-small`) ve graf sıralamaları ağırlık kalibrasyonu gerektirmeyen **Reciprocal Rank Fusion** formülüyle birleştirilir (`k = 60.0`), sonuçlar `LRU-4096` önbelleğinde tutulur.
- **Rastgele Sınır Etiketli XML Zarfı:** Üretilen bağlam, her çağrıda işletim sistemi CSPRNG'sinden (`OsRng`) alınan `128-bit` (`32` hex karakter) tekil bir nonce ile `<cortex_context_<nonce>>...</cortex_context_<nonce>>` etiketleri arasına sarılır; düğüm başlık ve gövdelerindeki `&`, `<`, `>`, `"` ve `'` karakterleri tam XML varlıklarına dönüştürülerek dolaylı istem enjeksiyonu (`indirect prompt injection`) engellenir.

---

## 6. İki Dilli (`TR` / `EN`) Deterministik `U-Gate` Yutma Hattı

Kullanıcı ve ajan diyaloglarından gelen ham tümceler (`ingest-hook`, `Stop` / `AfterAgent` transkript senkronizasyonu veya `orchestrate` adayları), veritabanına ulaşmadan önce `crates/cortex-core/src/ugate.rs` içindeki deterministik **U-Gate** filtresinden geçer:

```mermaid
stateDiagram-v2
    [*] --> LocaleDetect: "Ham Diyalog Tümcesi"
    LocaleDetect --> QuarantineProvisional: "Bilinmeyen Dil (DefaultFallbackProfile)"
    LocaleDetect --> Step0Check1: "TrProfile (İ->i, I->ı) veya EnProfile"

    Step0Check1 --> DropTentative: "1. Soru / Spekülasyon (?, mi/mı, acaba, what if)"
    Step0Check1 --> Step0Check2: "Soru Değil"

    Step0Check2 --> PolarityEngine: "2. Kesin Kural / Yasak (yasak, zorunlu, asla, must not)"
    Step0Check2 --> Step0Check3: "Açık Zorunluluk Yok"

    Step0Check3 --> DropTentative: "3. Geçici Deneme (şimdilik, test için, for now)"
    Step0Check3 --> PolarityEngine: "Kalıcı İfade Adayı"

    PolarityEngine --> JStemRouter: "6 SOV/SVO Polarite Kuralı + Birim Kanonikleştirme + Kök Kalkanı"
    JStemRouter --> NoveltyQueue: "Düşük J_stem (Yeni Kural Adayı -> PROVISIONAL)"
    JStemRouter --> ReinforceOnly: "Yüksek J_stem + Aynı Polarite (Erişim Sayacı Artışı)"
    JStemRouter --> MutationQueue: "Yüksek J_stem + Zıt Polarite / Birim Farkı (HITL Çelişki Adayı)"
    JStemRouter --> QuarantineProvisional: "Orta/Belirsiz Bölge (Karantina)"
```

### 6.1 Türkçe Harf Dönüşümü ve `Step 0` Kesin `1 -> 2 -> 3` Sırası

- **Türkçe Unicode Doğruluğu (`turkish_lowercase`):** Standart Unicode küçük harf dönüşümünün `İ` harfini `i\u{0307}` (birleştirici noktalı bozuk dizi) ve `I` harfini `i` yapması kök eşleşmesini bozar. `TrProfile`, `İ -> i` ve `I -> ı` dönüşümünü sıfır birleştirici karakterle deterministik olarak uygular.
- **`Step 0` Sıra Garantisi:**
  1. **Adım 1 (Soru Elemesi):** Tümce soru işareti, Türkçe soru eki (`mi`, `mı`, `mu`, `mü` ve çekimleri) veya spekülatif kip (`acaba`, `what if`, `should we`) içeriyorsa anında `DropTentative` olarak düşürülür (`"Bunu şimdilik yasaklayalım mı?"` kural olarak yutulmaz).
  2. **Adım 2 (Kesin Yasak/Zorunluluk Önceliği):** Soru olmayan tümcede `yasak`, `zorunlu`, `asla`, `kesinlikle`, `must not`, `forbidden`, `never` geçiyorsa doğrudan `PassToUGate` verilir.
  3. **Adım 3 (Geçicilik Elemesi):** Kesin zorunluluk taşımayan ama `şimdilik`, `test için`, `geçici olarak`, `for now`, `temporarily` içeren tümceler `DropTentative` ile elenir.

### 6.2 `6` SOV / SVO Polarite Kuralı ve Kök Kalkanları

Türkçe sondan eklemeli (`SOV`) ve İngilizce (`SVO`) tümcelerde sahte polarite terslenmesini önlemek için altı dilbilimsel kural sırayla çalışır:

1. **Karşıt Bağlaç Bölme (`"ise"` / `"whereas"`):** `"Okuma yolu kilitsizdir, yazma yolu ise onay gerektirir"` tümcesi iki bağımsız önermeye bölünerek her öznenin kendi yüklem polaritesi korunur.
2. **Yaptırım Yan Tümcesi Kesme (`", yoksa"` / `"aksi halde"` / `"otherwise"`):** `"Anahtarları 0600 ile koru, yoksa bağlantı reddedilir"` cümlesindeki yaptırım kısmı kesilerek ana emrin yanlışlıkla negatif (`Negative`) sayılması engellenir.
3. **Koşullu `"eğer ... yoksa"` Kesme:** Koşul yan tümcesindeki yokluk ifadesi ana yargının polaritesini kirletmez.
4. **Olumlu `-sız / -siz` Sıfat Kalkanı:** `durumsuz` (`stateless`), `bağımsız`, `kilitsiz` (`lock-free`), `sorunsuz`, `kesintisiz`, `hatasız` gibi olumlu mühendislik terimleri olumsuzluk eki olarak sınıflandırılmaz.
5. **Yüklem Sonu Yalın `-ma / -me` Emir Kipi vs İsim Kalkanı:** Tümce sonundaki `kullanma`, `silme`, `ekleme` emirleri negatif yakalanırken; `şema`, `küme`, `okuma`, `yazma`, `çalışma`, `doğrulama` gibi isim/mastar kökleri kalkanla korunur.
6. **`"yerine"` Değiştirme vs `"yerine getir*"` Deyim Ayrımı:** `"mmap yerine pread kullan"` ifadesinde `mmap` negatif, `pread` pozitif ayrıştırılırken; `"koşulları yerine getirmelidir"` deyimi bozulmadan olumlu tutulur.

Ek olarak **birim kanonikleştirici** (`5 sn == 5000 ms`, `2 MiB == 2097152 B`), **Türkçe bitişik ek soyucu** (`SQLite'ı -> sqlite`, `UDS'ten -> uds`) ve **İngilizce `-s` kök kalkanı** (`redis`, `postgres`, `https`, `kubernetes`, `tls`, `serverless`, `stateless`) uygulandıktan sonra kademeli `J_stem` (`Jaccard`) benzerliği ile `4` yollu yönlendirme tamamlanır.

---

## 7. Salt-Okunur Markdown ADR Senkronizasyonu ve `cortex adr stamp --staged`

`crates/cortex-core/src/md_sync.rs`, depodaki Markdown mimari karar dosyaları (`docs/adr/*.md`, `_cortex/decisions/*.md`) ile SQLite grafiği arasındaki çift yönlü bütünlüğü korur:

- **Salt-Okunur Yutma ve Harici Dal Karantinası:** Arka plan senkronizasyonu Markdown dosyalarını asla sessizce yeniden yazmaz. Harici bir PR veya birleştirilmemiş dal üzerinden gelen ve yerel kriptografik damgası doğrulanmamış karar değişiklikleri otomatik olarak `PROVISIONAL` statüsüne düşürülür; böylece kötü niyetli bir PR, inceleme bitmeden kendisini `HUMAN_VERIFIED` olarak enjekte edemez.
- **`cortex adr stamp --staged` Güvenlik Kilitleri:**
  1. Hedef dosyaları `O_NOFOLLOW` ile açarak sembolik bağ saldırılarını (`EXIT 78`) reddeder.
  2. Git indeksindeki (`:0:<path>`) içerik ile çalışma ağacındaki dosya arasında **kısmi evreleme (`partial staging` / `MM`)** farkı tespit ederse evrelenmemiş satırların ezilmesini önlemek için işlemi durdurur.
  3. Gövde metninin kanonik `SHA-256` özetini hesaplayarak YAML önyüzüne (`cortex_content_sha256`) yazar ve dosyayı atomik olarak günceller.

> [!NOTE]
> Tüm alt komutların bayrakları, kanonik çıkış kodları ve bilişsel MCP araçlarının çalışma sözleşmeleri için bir sonraki belge olan **[Özellikler ve Kullanım Rehberi (`docs/ozellikler-ve-kullanim-rehberi.md`)](./ozellikler-ve-kullanim-rehberi.md)** sayfasına geçebilirsiniz.
