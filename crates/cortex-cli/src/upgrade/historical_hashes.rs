//! Embedded historical (`3.5.0`, `3.6.0`, `3.7.0`, `3.7.1`, `3.8.0`, `3.8.1`, `3.9.0`, `3.9.1`,
//! `3.10.0`, `3.10.1`, `3.11.0`) template SHA-256 tables for non-destructive `cortex upgrade`
//! `SAFE_TEMPLATE_UPDATE` classification (`ADR-0001`).

#![forbid(unsafe_code)]

/// Static SHA-256 table of verbatim `v3.5.0` shipped workspace templates (verified against tag `v3.5.0`).
pub const HISTORICAL_V350_HASHES: &[(&str, &str)] = &[
    (
        "profiles/.srt-settings.json",
        "8551c9571afae7d24a2576374b6d8d00aa5a03456be328c3b6512fc52b16d19e",
    ),
    (
        ".container-use/environment.json",
        "16b0db39e3104ba73b95a7b42f4e976dc6e0a4e31093a12c7e85830288806244",
    ),
    (
        "scripts/cortex-scip-linux-sandbox.sh",
        "6f983412e7cc9698d4926f751835f0583a9f79c7a32f8afe9969fb422ddf3627",
    ),
    (
        "profiles/scip-macos-seatbelt.sb",
        "6eaf3b4f3707513d490f28dfaf854b867381363878028725cd13b60ac11e6d57",
    ),
    (
        ".github/workflows/cortex-ci.yml",
        "3c11ca89632eefbe05885e4d654ef66e927e45f952005f02a71a97a2d35ee77e",
    ),
    (
        ".agents/plugins/cortex-os/plugin.json",
        "8d2d49e2fbce176e1e56af422407389cf232b220c69cf31a7849f40adb997ff6",
    ),
    (
        ".agents/plugins/cortex-os/mcp_config.json",
        "97fb71268e1c5269ba17216b4cb01489c5d2b81f394596ad28bb8d571ea32fe0",
    ),
    (
        ".agents/plugins/cortex-os/hooks.json",
        "8400d6e180c4424b367c7fed3ee6045819fa67924793b8f875c318a1d615cf5dd",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "e0ab92b858a860e7084749cd50f41d0c920d9885ccc8676b13d97fcc025787dd",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
        "e2c92f1dd3f01f16b94df5b626fb96295eac36e683fe7cf769edf16ab67cbfa2",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        "2a63c63674cd78da960bf9c70c58c44ece55451838d83c4ecae80e558a202f62",
    ),
];

/// Static SHA-256 table of verbatim `v3.6.0` shipped workspace templates (verified against tag
/// `v3.6.0` and exact `v3.6.0` harness renderers) so `v3.6.0 -> v3.7.0` `cortex upgrade` cleanly
/// classifies unmodified `v3.6.0` templates as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V360_HASHES: &[(&str, &str)] = &[
    // Antigravity plugin templates changed between v3.6.0 and v3.7.0
    (
        ".agents/plugins/cortex-os/plugin.json",
        "a658a979f6ebfe01f9ce1facc308e560dfb376566b79ce36ca777f3bddf316f0",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "3036c181929d50401d57b3880f6c38cc6e0b0740f4bd16e0d6e9d08bab54880b",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "6fbbb834a31e69b7a70871aee1697203a74feb22ee21ea2ab3267fd161584e2a",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        "ec7f9823650a276418144c9a269ad9d70e676335b2cb44924df6d09faa80a3c0",
    ),
    // Root AGENTS.md & other harness rule templates changed in v3.7.0 (socratic + lean)
    (
        "AGENTS.md",
        "a599f6faaea8ccea6df7144d9b9ee2ca50525b20bd6fdfe3867c12d18a23ec6d",
    ),
    (
        "AGENTS.md",
        "d62de3ae0a736461f629d96a053e40acdd866d74f37af2308877ee962c843b52",
    ),
    (
        ".claude/CLAUDE.md",
        "556cbdb700efc69c5b849f0a506760ccb6d10510bb17012fef9ad0fc1598ce96",
    ),
    (
        ".claude/CLAUDE.md",
        "40426e4bb359f44832d8023f872df60af6609b0c8f862e65a76371ebc0c98d63",
    ),
    (
        ".claude/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".claude/skills/cortex-diagnostics/SKILL.md",
        "ec7f9823650a276418144c9a269ad9d70e676335b2cb44924df6d09faa80a3c0",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "34dcad8bf11937f06e217a1329b678bc68afb13e46685496d4770e4c4c112d9a",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "93eea273aa7d171ae101f975b6a4d8373f5062a1ea4ea854117cd2c853684f11",
    ),
    // OpenCode plugin & skills changed between v3.6.0 and v3.7.0 (default + oss-contributor)
    (
        ".opencode/plugins/cortex-os.ts",
        "7dfa90309a725b07d34b62c3655c22bd991437aefea350e2cb2ac74a2df8edfa",
    ),
    (
        ".opencode/plugins/cortex-os.ts",
        "f208caf9d09df69e65859d9faba03e00e334e0413100689b40990e446c6babb2",
    ),
    (
        ".opencode/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".opencode/skills/cortex-diagnostics/SKILL.md",
        "ec7f9823650a276418144c9a269ad9d70e676335b2cb44924df6d09faa80a3c0",
    ),
    // Pi extension & skills changed between v3.6.0 and v3.7.0 (default + oss-contributor)
    (
        ".pi/extensions/cortex-os.ts",
        "582f684e88adcf72908a65b0a52fbcb62324fd30823d39db38c93c5201b215e1",
    ),
    (
        ".pi/extensions/cortex-os.ts",
        "57061b5764f88753c87c111a7069e6b61077e1eaa85e6cc1fa2a1d3f75c58ab2",
    ),
    (
        ".pi/skills/cortex-workflow/SKILL.md",
        "92c9c916649e0f26f9b0e860cbbc003d7a8d45a29a828cbcee91fb039db73c06",
    ),
    (
        ".pi/skills/cortex-diagnostics/SKILL.md",
        "ec7f9823650a276418144c9a269ad9d70e676335b2cb44924df6d09faa80a3c0",
    ),
    // Gemini Legacy rules changed in v3.7.0 (socratic + lean)
    (
        ".gemini/GEMINI.md",
        "bdc3f3c8ea3301c6e4ac52d38bec3b8efbc6a479b15d347e37aa47134189a011",
    ),
    (
        ".gemini/GEMINI.md",
        "d5c54e7eb4ebd99e4e85fa35773cc9908e9863b8cba28510032a0e0963966cb8",
    ),
];

/// Static SHA-256 table of verbatim `v3.7.0` shipped workspace templates (verified against tag
/// `v3.7.0`) so `v3.7.0 -> v3.7.1` `cortex upgrade` cleanly classifies unmodified `v3.7.0`
/// templates (such as `plugin.json` version `"3.7.0"` -> `"3.7.1"`) as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V370_HASHES: &[(&str, &str)] = &[(
    ".agents/plugins/cortex-os/plugin.json",
    "e983ec0ae8d2d49dcd2e6a62d057927b7e7da60ab1af511110f88b354ed3f1c2",
)];

/// Static SHA-256 table of verbatim `v3.7.1` shipped templates that changed under `ADR-0004`
/// (`DF-05`/`DF-06`/`DF-07` + `DOC-13`) and `v3.8.0` (`DF-04` read-vs-write rule templates +
/// `cortex-ci.yml`) so existing `v3.7.1` workspaces classify unmodified templates cleanly as
/// `SAFE_TEMPLATE_UPDATE` under `cortex upgrade`.
pub const HISTORICAL_V371_HASHES: &[(&str, &str)] = &[
    (
        ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
        "23092b128478eba2163ba56ac18238220a77d50abc996efa692d4d82dd86519d",
    ),
    (
        ".claude/skills/cortex-adr-and-decisions/SKILL.md",
        "23092b128478eba2163ba56ac18238220a77d50abc996efa692d4d82dd86519d",
    ),
    (
        ".opencode/skills/cortex-adr-and-decisions/SKILL.md",
        "23092b128478eba2163ba56ac18238220a77d50abc996efa692d4d82dd86519d",
    ),
    (
        ".pi/skills/cortex-adr-and-decisions/SKILL.md",
        "23092b128478eba2163ba56ac18238220a77d50abc996efa692d4d82dd86519d",
    ),
    (
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        "87d1f56e30238f770d7e5cd2be7239c59237bd46f07d62afd3c0908ec03733be",
    ),
    (
        ".claude/skills/cortex-diagnostics/SKILL.md",
        "87d1f56e30238f770d7e5cd2be7239c59237bd46f07d62afd3c0908ec03733be",
    ),
    (
        ".opencode/skills/cortex-diagnostics/SKILL.md",
        "87d1f56e30238f770d7e5cd2be7239c59237bd46f07d62afd3c0908ec03733be",
    ),
    (
        ".pi/skills/cortex-diagnostics/SKILL.md",
        "87d1f56e30238f770d7e5cd2be7239c59237bd46f07d62afd3c0908ec03733be",
    ),
    (
        ".github/workflows/cortex-ci.yml",
        "df4a061eb7ac0ad5fe4c9521455710dbf5e3e0de2cc5e5d6d930c5242d69ce7a",
    ),
    // v3.7.1 harness rule templates superseded by v3.8.0 `DF-04` read-vs-write wording (socratic + lean)
    (
        "AGENTS.md",
        "158b4e15041d190998f2c1be3c8408b9e69d9db928acf8c201766a3235eb1c1b",
    ),
    (
        "AGENTS.md",
        "b5ebdb8a90f4f2153cfe4bae122430c4f1513e98abe2c6ef1850dcfbd09d35a1",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "58294afbc376547f7baa69dac1acbcb6dcf228a50675ff9a713417d59ebb8005",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "dd551d68ff496e34a9cd4ffea9e3b465387d346a9e757c81b429d7722dfbd95c",
    ),
    (
        ".claude/CLAUDE.md",
        "26b99fc13541cf69f6e5d92f4abd33af06382604a0492209a6d896ea779d001f",
    ),
    (
        ".claude/CLAUDE.md",
        "28d73add3d7f0eb419ae8cc0e408ad76569ef09c4ac6ee2d378f70fd542501d5",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "8dbc67fd236b53a2999c04eeea7b5ab11b8e3379853b9d744c7c8cde945354c5",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "ad3bc21f9c4115873b4535ac09cc6ccc637caab4f02ed3d44f7331ee19e3f9fc",
    ),
    (
        ".gemini/GEMINI.md",
        "58b42f63807c5344b500ee6dda3f7ef6ea927a6630ed57d1e7a6546a06a3862c",
    ),
    (
        ".gemini/GEMINI.md",
        "4d1872c7ecc3e3db6a943d6c7c9b479df3496107fa444fda83f80ef3c04e2bdf",
    ),
];

/// Static SHA-256 table of verbatim `v3.8.0` shipped templates that changed in `v3.8.1`
/// (`skills_templates.rs:128` aligning `toolchains.lock.json` and `profiles/**` with
/// `grants/tiers.rs` `TIER1_CORTEX_INVARIANT`) so `v3.8.0 -> v3.8.1` `cortex upgrade` / `DOC-10`
/// classifies unmodified `v3.8.0` `cortex-workflow/SKILL.md` files as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V380_HASHES: &[(&str, &str)] = &[
    (
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        "2f003cbcd26ead3bc1057f8d76fab3acb9af74647f35dfe6765343edad5ca75d",
    ),
    (
        ".claude/skills/cortex-workflow/SKILL.md",
        "2f003cbcd26ead3bc1057f8d76fab3acb9af74647f35dfe6765343edad5ca75d",
    ),
    (
        ".cursor/skills/cortex-workflow/SKILL.md",
        "2f003cbcd26ead3bc1057f8d76fab3acb9af74647f35dfe6765343edad5ca75d",
    ),
    (
        ".opencode/skills/cortex-workflow/SKILL.md",
        "2f003cbcd26ead3bc1057f8d76fab3acb9af74647f35dfe6765343edad5ca75d",
    ),
    (
        ".pi/skills/cortex-workflow/SKILL.md",
        "2f003cbcd26ead3bc1057f8d76fab3acb9af74647f35dfe6765343edad5ca75d",
    ),
];

/// Static SHA-256 table of verbatim `v3.8.1` shipped templates that changed in `v3.9.0`
/// (`ADR-0009` elevating MCP `cortex_teach_rule` as primary 6/6-harness rule capture with optional
/// `supersedes_uid`/`polarity_hint`, documenting passive `Stop`-hook harvesting as a secondary
/// safety net requiring real `multilingual-e5-small`, plus `plugin.json` `"3.8.1"` -> `"3.9.0"`)
/// so `v3.8.1 -> v3.9.0` `cortex upgrade` / `DOC-10` classifies unmodified `v3.8.1` workspaces
/// cleanly as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V381_HASHES: &[(&str, &str)] = &[
    // v3.8.1 `cortex-workflow/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        "529b9cc26cbc4fa6f2b6b9c91c84682daf5277534daf9387a5231810e38b7cd0",
    ),
    (
        ".claude/skills/cortex-workflow/SKILL.md",
        "529b9cc26cbc4fa6f2b6b9c91c84682daf5277534daf9387a5231810e38b7cd0",
    ),
    (
        ".cursor/skills/cortex-workflow/SKILL.md",
        "529b9cc26cbc4fa6f2b6b9c91c84682daf5277534daf9387a5231810e38b7cd0",
    ),
    (
        ".opencode/skills/cortex-workflow/SKILL.md",
        "529b9cc26cbc4fa6f2b6b9c91c84682daf5277534daf9387a5231810e38b7cd0",
    ),
    (
        ".pi/skills/cortex-workflow/SKILL.md",
        "529b9cc26cbc4fa6f2b6b9c91c84682daf5277534daf9387a5231810e38b7cd0",
    ),
    // v3.8.1 always-loaded harness rule templates (socratic + lean profiles across all 6 harnesses)
    (
        "AGENTS.md",
        "6c388023f9d340ab9e4ad425a075e288a40b6a305e3f3f1b82c69b67bc4d4ae6",
    ),
    (
        "AGENTS.md",
        "92d6fbca957170345c73bbd0082958fa3619fca4c841e5f88f981059b66c98cf",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "cb38b03d1fd7a36d221e189568c733e72ecc10c676549b58855fb6d15483e4ae",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "2aab88f7aa014c5c7b00e57ea39053152e010afdfb6fb61074a9be8ece05460a",
    ),
    (
        ".claude/CLAUDE.md",
        "d249bb7776834054415d544d8972ad1604ca4cfd471c5214edf3e0f1f6822c5c",
    ),
    (
        ".claude/CLAUDE.md",
        "9b39072ea651fa6ef502180fe757a1a56ba2a341c8e03808f4b0aa2e8a6f212e",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "55f0e8d1e1fbd1e79006827089429a4c35a780cccfb5042a63d77b45820e52e2",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "f13ae55c3c7b58810ebcafdd59629bd216d6d563f4018e7169495ebedbf2259c",
    ),
    (
        ".gemini/GEMINI.md",
        "9cb769641e851d6f5b6173c51b4fb68ef0bb20343fa701efed4b6ed6c1ed86bb",
    ),
    (
        ".gemini/GEMINI.md",
        "6851eed97af60404489ba76b54d65099906716e6f1325b6acc9233099b72c199",
    ),
    // v3.8.1 Antigravity plugin manifest (`"version": "3.8.1"`)
    (
        ".agents/plugins/cortex-os/plugin.json",
        "ecd2007e9eb5534bf4a4e0a34db150a415ca9dbbbd3aa3279b53731d10aa1348",
    ),
];

/// Static SHA-256 table of verbatim `v3.9.0` shipped templates that changed in `v3.9.1`
/// (`ADR-0010`: exact CORTEX path SSOT replacing blanket `profiles/**`/`scripts/**`/`toolchains/**`,
/// Tier-1 vs. Tier-2A rule split, sealed-ADR immutability & amendment hygiene, `--no-renames` CI
/// tamper pre-gate, and narrow sandbox lockdowns) so `v3.9.0 -> v3.9.1` `cortex upgrade` / `DOC-10`
/// classifies unmodified `v3.9.0` workspaces cleanly as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V390_HASHES: &[(&str, &str)] = &[
    // v3.9.0 always-loaded harness rule templates (socratic + lean across all 6 harnesses)
    (
        "AGENTS.md",
        "6b60360238ed5e38092ad7877d025c3c89e765acc518f2f5641f1861c7100df8",
    ),
    (
        "AGENTS.md",
        "2039bd70b710b33b73c6f40290ade825a3f7ce280ec507071dce67e57929a005",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "5f4c7ff7f7b12ec5dced1823e4f04facc9f39e6493a5a14838243cf63ce2288b",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "e9598f2246805cde22ad4f4d390b6cd10d6f404c5d2289cab363a8f34231ebf9",
    ),
    (
        ".claude/CLAUDE.md",
        "4970c1b72ec51a08f8adb719c261afddf636c1f60558b3a45af05de74d345d3e",
    ),
    (
        ".claude/CLAUDE.md",
        "e0288ab2601baaea02d4a416ac352f5fd44ace0e06bc7205ba4264bba52d097c",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "8564449d54b67dbbb667dc6accb1443e98ef2dbeb8641d18a4f6e5faf3754313",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "ee61f225680f9cdfc13bf14ad7cf81c5b4367ce3c9eb7b3aeaef1da07bf9c363",
    ),
    (
        ".gemini/GEMINI.md",
        "6cf3634387194a8b511cd9fe4eb8de066d9a71efc33700be203041616f7b885f",
    ),
    (
        ".gemini/GEMINI.md",
        "9cd92df396108d037513684df8b0fe5c64116e14dc43c2ff5356be3c10f9f86f",
    ),
    // v3.9.0 Cursor path-scoped ADR & route-guard rule
    (
        ".cursor/rules/cortex-adr.mdc",
        "84605679a4f34c58ce13c91a1fdd3a7f9cabd96657af0e302c6f7c829c76222f",
    ),
    // v3.9.0 `cortex-workflow/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        "237190b3b8cdc8207268e48b4988f69b72093e3a579e28ae02542efcf83fbe19",
    ),
    (
        ".claude/skills/cortex-workflow/SKILL.md",
        "237190b3b8cdc8207268e48b4988f69b72093e3a579e28ae02542efcf83fbe19",
    ),
    (
        ".cursor/skills/cortex-workflow/SKILL.md",
        "237190b3b8cdc8207268e48b4988f69b72093e3a579e28ae02542efcf83fbe19",
    ),
    (
        ".opencode/skills/cortex-workflow/SKILL.md",
        "237190b3b8cdc8207268e48b4988f69b72093e3a579e28ae02542efcf83fbe19",
    ),
    (
        ".pi/skills/cortex-workflow/SKILL.md",
        "237190b3b8cdc8207268e48b4988f69b72093e3a579e28ae02542efcf83fbe19",
    ),
    // v3.9.0 `cortex-adr-and-decisions/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
        "142db451fb010a7714118767622f6e6f0690c9aa694ade30bf93a750ac166f26",
    ),
    (
        ".claude/skills/cortex-adr-and-decisions/SKILL.md",
        "142db451fb010a7714118767622f6e6f0690c9aa694ade30bf93a750ac166f26",
    ),
    (
        ".cursor/skills/cortex-adr-and-decisions/SKILL.md",
        "142db451fb010a7714118767622f6e6f0690c9aa694ade30bf93a750ac166f26",
    ),
    (
        ".opencode/skills/cortex-adr-and-decisions/SKILL.md",
        "142db451fb010a7714118767622f6e6f0690c9aa694ade30bf93a750ac166f26",
    ),
    (
        ".pi/skills/cortex-adr-and-decisions/SKILL.md",
        "142db451fb010a7714118767622f6e6f0690c9aa694ade30bf93a750ac166f26",
    ),
    // v3.9.0 Antigravity plugin manifest (`"version": "3.9.0"`)
    (
        ".agents/plugins/cortex-os/plugin.json",
        "0e24b782a7a4e518417c19b6d0098edf522e7611dc04df652911496566ea1b08",
    ),
    // v3.9.0 embedded CI workflow & sandbox profiles
    (
        ".github/workflows/cortex-ci.yml",
        "1579e5690b371342340a598b4f8507eefe45ac10deb7a78c1f0071a363c69e24",
    ),
    (
        "profiles/.srt-settings.json",
        "2398271008ba2ffeeb45871894a6aa5ead774e45e9d8269dc08cbb3b0190e089",
    ),
    (
        ".container-use/environment.json",
        "c0695ee1e461e75a0cb4e9bfbc82a2f06ee6d75ced6cc8bbf38c0093837a64bc",
    ),
];

/// Static SHA-256 table of verbatim `v3.9.1` shipped templates that changed in `v3.10.0`
/// (`ADR-0011`: user-configurable `policy.lock.json` v1.2 path tiers & `cortex policy` CLI,
/// bounded `git switch -c <branch>` under Tier-2A local Git, narrowed `cortex-ci.yml` bash
/// pre-gate delegating non-`cortex-ci.yml` workflows to policy-aware `cortex ci-check`,
/// `cortex upgrade --restart-service`, `CORTEX_EMBEDDER`, plus `plugin.json` `"3.9.1"` ->
/// `"3.10.0"`) so `v3.9.1 -> v3.10.0` `cortex upgrade` / `DOC-10` classifies unmodified `v3.9.1`
/// workspaces cleanly as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V391_HASHES: &[(&str, &str)] = &[
    // v3.9.1 always-loaded harness rule templates (socratic + lean across all 6 harnesses)
    (
        "AGENTS.md",
        "393f5d71718caca8b8c820a04c203de272f4488d16e9118a41045fc44a7f9d30",
    ),
    (
        "AGENTS.md",
        "3526ba7d21cf82c101ee9cf9932fadfeaaad8cacd6c619951bd3ecd63ba2d5c9",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "bf683f0fd93b5d2def3c133dee0753d73538eedf3bd4d180b0d029c6fb93ce77",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "fc515d916bb6401341c80089707f8469449be3825221952b701ee7dd264fbbc8",
    ),
    (
        ".claude/CLAUDE.md",
        "9589f15808c944a2f4f77959602a8482ddc725091db06f9fb32da8dddc707284",
    ),
    (
        ".claude/CLAUDE.md",
        "179fd1b1e49a27357925999316ef20c70e6f89d9baf7489ef922174b8752a011",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "e3f53272cbf49dc35f92e75c18cd6b288ff0cffae1851e4ee3df80131812f7b0",
    ),
    (
        ".cursor/rules/cortex-os.mdc",
        "82bd38c51d1fb3199bb64112683b849493d9c224570a19f8bf594fec047b96ae",
    ),
    (
        ".gemini/GEMINI.md",
        "9800cf195896048a7e0b920fa53ee96daa221af5e8e1af5857f9a6605d5a51c9",
    ),
    (
        ".gemini/GEMINI.md",
        "a460a43097c0fb91d0ed7c4f69ace192af84991f67bfb7f37af9ce48e490de52",
    ),
    // v3.9.1 `cortex-workflow/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        "6493dfe322f8b78b5f8145781c2464dae7d78637e328db5157d4a440a4412bcf",
    ),
    (
        ".claude/skills/cortex-workflow/SKILL.md",
        "6493dfe322f8b78b5f8145781c2464dae7d78637e328db5157d4a440a4412bcf",
    ),
    (
        ".cursor/skills/cortex-workflow/SKILL.md",
        "6493dfe322f8b78b5f8145781c2464dae7d78637e328db5157d4a440a4412bcf",
    ),
    (
        ".opencode/skills/cortex-workflow/SKILL.md",
        "6493dfe322f8b78b5f8145781c2464dae7d78637e328db5157d4a440a4412bcf",
    ),
    (
        ".pi/skills/cortex-workflow/SKILL.md",
        "6493dfe322f8b78b5f8145781c2464dae7d78637e328db5157d4a440a4412bcf",
    ),
    // v3.9.1 `cortex-diagnostics/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        "91820e65f1253e56849599c5f7b635936af96b543ba55f5fc9222e4e0544541e",
    ),
    (
        ".claude/skills/cortex-diagnostics/SKILL.md",
        "91820e65f1253e56849599c5f7b635936af96b543ba55f5fc9222e4e0544541e",
    ),
    (
        ".cursor/skills/cortex-diagnostics/SKILL.md",
        "91820e65f1253e56849599c5f7b635936af96b543ba55f5fc9222e4e0544541e",
    ),
    (
        ".opencode/skills/cortex-diagnostics/SKILL.md",
        "91820e65f1253e56849599c5f7b635936af96b543ba55f5fc9222e4e0544541e",
    ),
    (
        ".pi/skills/cortex-diagnostics/SKILL.md",
        "91820e65f1253e56849599c5f7b635936af96b543ba55f5fc9222e4e0544541e",
    ),
    // v3.9.1 Antigravity plugin manifest (`"version": "3.9.1"`)
    (
        ".agents/plugins/cortex-os/plugin.json",
        "05e6b08f26630683f39ef8224f6600e4855c3ec6bdb476c5345bff6bb857bb40",
    ),
    // v3.9.1 embedded CI workflow
    (
        ".github/workflows/cortex-ci.yml",
        "ef1f6d064ca5c3ceb811257d0d99ac308f50aa9110a16e3137c53c5ae95be148",
    ),
];

/// Static SHA-256 table of verbatim `v3.10.0` shipped templates that changed under `ADR-0012`
/// (SCIP sandbox profiles removing `.cortex/toolchains` in favor of ecosystem RO paths,
/// `cortex-adr-and-decisions/SKILL.md` single-step `--db` seal guidance, and Antigravity
/// `plugin.json` `"version": "3.10.0"`) so `v3.10.0 -> current` `cortex upgrade` / `DOC-10`
/// classifies unmodified `v3.10.0` workspaces cleanly as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V3100_HASHES: &[(&str, &str)] = &[
    // v3.10.0 SCIP OS sandbox profiles
    (
        "profiles/scip-macos-seatbelt.sb",
        "d6f46102390ea3c41f7ea6b8c2fb8ccd46d79723b22d71671c0152a804fc79f8",
    ),
    (
        "scripts/cortex-scip-linux-sandbox.sh",
        "4c6ccae6ba3e1fb2c0b801dd4027a4e391693a30a56626ec33c406166c207534",
    ),
    // v3.10.0 `cortex-adr-and-decisions/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    (
        ".claude/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    (
        ".cursor/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    (
        ".opencode/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    (
        ".pi/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    // v3.10.0 Antigravity plugin manifest (`"version": "3.10.0"`)
    (
        ".agents/plugins/cortex-os/plugin.json",
        "97013cbdfa72a6fb218ef283188b1b21d250ac2c6b1b3849185251e7c44f375a",
    ),
];

/// Static SHA-256 table of verbatim `v3.10.1` shipped templates that changed under `ADR-0012`
/// (SCIP sandbox profiles removing `.cortex/toolchains` in favor of ecosystem RO paths,
/// `cortex-adr-and-decisions/SKILL.md` single-step `--db` seal guidance, and Antigravity
/// `plugin.json` `"version": "3.10.1"`) so `v3.10.1 -> current` `cortex upgrade` / `DOC-10`
/// classifies unmodified `v3.10.1` workspaces cleanly as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V3101_HASHES: &[(&str, &str)] = &[
    // v3.10.1 SCIP OS sandbox profiles
    (
        "profiles/scip-macos-seatbelt.sb",
        "d6f46102390ea3c41f7ea6b8c2fb8ccd46d79723b22d71671c0152a804fc79f8",
    ),
    (
        "scripts/cortex-scip-linux-sandbox.sh",
        "4c6ccae6ba3e1fb2c0b801dd4027a4e391693a30a56626ec33c406166c207534",
    ),
    // v3.10.1 `cortex-adr-and-decisions/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    (
        ".claude/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    (
        ".cursor/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    (
        ".opencode/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    (
        ".pi/skills/cortex-adr-and-decisions/SKILL.md",
        "6143057a17e269562a7be6544e430fd37c21fd917f350e76825a4b4c454bdeda",
    ),
    // v3.10.1 Antigravity plugin manifest (`"version": "3.10.1"`)
    (
        ".agents/plugins/cortex-os/plugin.json",
        "1be35fcdb2458d45e466a01edca15e7615098da82d672fc67e5429796d64bd4c",
    ),
];

/// Static SHA-256 table of verbatim `v3.11.0` shipped templates (pre-Node 24 / GHCR / default-branch
/// `push` `cortex-ci.yml` updates plus `v3.11.0` SCIP sandbox profiles, ADR skills, and Antigravity
/// `plugin.json` `"version": "3.11.0"`) so `v3.11.0 -> current` `cortex upgrade` / `DOC-10`
/// classifies unmodified `v3.11.0` workspaces cleanly as `SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V3110_HASHES: &[(&str, &str)] = &[
    // v3.11.0 embedded CI workflow (shared verbatim by v3.10.0, v3.10.1, and v3.11.0)
    (
        ".github/workflows/cortex-ci.yml",
        "3ff7fd8c42a9753b12a578b6791e6385bc371ae018d9e8bf3b885dbb860ef9c6",
    ),
    // v3.11.0 SCIP OS sandbox profiles
    (
        "profiles/scip-macos-seatbelt.sb",
        "e05eea24858f12778cb74579b74ecda33a867d2b2c7df4ce95200a91a00542aa",
    ),
    (
        "scripts/cortex-scip-linux-sandbox.sh",
        "41dd0728c4f8b71277d7fa5df1324f4b06557ed29cef6b6dd33f3bc77a47fa95",
    ),
    // v3.11.0 `cortex-adr-and-decisions/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-adr-and-decisions/SKILL.md",
        "775112bdf428b0fdec60671bc96afecc730215e59286408baa0e5941cc630527",
    ),
    (
        ".claude/skills/cortex-adr-and-decisions/SKILL.md",
        "775112bdf428b0fdec60671bc96afecc730215e59286408baa0e5941cc630527",
    ),
    (
        ".cursor/skills/cortex-adr-and-decisions/SKILL.md",
        "775112bdf428b0fdec60671bc96afecc730215e59286408baa0e5941cc630527",
    ),
    (
        ".opencode/skills/cortex-adr-and-decisions/SKILL.md",
        "775112bdf428b0fdec60671bc96afecc730215e59286408baa0e5941cc630527",
    ),
    (
        ".pi/skills/cortex-adr-and-decisions/SKILL.md",
        "775112bdf428b0fdec60671bc96afecc730215e59286408baa0e5941cc630527",
    ),
    // v3.11.0 Antigravity plugin manifest (`"version": "3.11.0"`)
    (
        ".agents/plugins/cortex-os/plugin.json",
        "64adef2706ed8e86931ff8092edb6127b7e310844c22f84a09e26e53b83d5000",
    ),
];

/// Static SHA-256 table of verbatim `v3.11.2` shipped progressive-disclosure skill templates
/// (`cortex-diagnostics/SKILL.md` and `cortex-workflow/SKILL.md` across all 5 skill-bundle
/// harnesses, pre-Track 1/Track 2 SCIP troubleshooting and egress-sensitivity updates) so
/// `v3.11.2 -> current` `cortex upgrade` / `DOC-10` classifies unmodified workspaces cleanly as
/// `SAFE_TEMPLATE_UPDATE` (`0 CONFLICT_NEEDS_MERGE`).
pub const HISTORICAL_V3112_HASHES: &[(&str, &str)] = &[
    // v3.11.2 `cortex-diagnostics/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-diagnostics/SKILL.md",
        "1bd4cd8d1b774e6e8c5423081055b28157fcdc673fa3b45e2f6bb238fbb9e700",
    ),
    (
        ".claude/skills/cortex-diagnostics/SKILL.md",
        "1bd4cd8d1b774e6e8c5423081055b28157fcdc673fa3b45e2f6bb238fbb9e700",
    ),
    (
        ".cursor/skills/cortex-diagnostics/SKILL.md",
        "1bd4cd8d1b774e6e8c5423081055b28157fcdc673fa3b45e2f6bb238fbb9e700",
    ),
    (
        ".opencode/skills/cortex-diagnostics/SKILL.md",
        "1bd4cd8d1b774e6e8c5423081055b28157fcdc673fa3b45e2f6bb238fbb9e700",
    ),
    (
        ".pi/skills/cortex-diagnostics/SKILL.md",
        "1bd4cd8d1b774e6e8c5423081055b28157fcdc673fa3b45e2f6bb238fbb9e700",
    ),
    // v3.11.2 `cortex-workflow/SKILL.md` across all 5 skill-bundle harnesses
    (
        ".agents/plugins/cortex-os/skills/cortex-workflow/SKILL.md",
        "e8bb27959615852b1ffab6fc34e1756795dccb1220812922060c7c1583d8e9ce",
    ),
    (
        ".claude/skills/cortex-workflow/SKILL.md",
        "e8bb27959615852b1ffab6fc34e1756795dccb1220812922060c7c1583d8e9ce",
    ),
    (
        ".cursor/skills/cortex-workflow/SKILL.md",
        "e8bb27959615852b1ffab6fc34e1756795dccb1220812922060c7c1583d8e9ce",
    ),
    (
        ".opencode/skills/cortex-workflow/SKILL.md",
        "e8bb27959615852b1ffab6fc34e1756795dccb1220812922060c7c1583d8e9ce",
    ),
    (
        ".pi/skills/cortex-workflow/SKILL.md",
        "e8bb27959615852b1ffab6fc34e1756795dccb1220812922060c7c1583d8e9ce",
    ),
];

/// Static SHA-256 table of verbatim `v3.12.0` shipped templates that changed under `ADR-0014`
/// and `ADR-0016` (Antigravity `hooks.json` expanded `PreToolUse` matchers, Antigravity
/// `rules/AGENTS.md` `.system_generated/tasks/*.log` runtime note, `plugin.json` `"version": "3.12.0"`,
/// plus OpenCode & Pi TypeScript single-file fast-path + `Stop` transcript plumbing across default,
/// `--oss-contributor`, and `--profile lean` variants) so `v3.12.0 -> current` `cortex upgrade` /
/// `DOC-10` classifies unmodified `v3.12.0` workspaces cleanly as `100% SAFE_TEMPLATE_UPDATE`.
pub const HISTORICAL_V312_HASHES: &[(&str, &str)] = &[
    // v3.12.0 Antigravity hooks.json (default + --oss-contributor)
    (
        ".agents/plugins/cortex-os/hooks.json",
        "e97aa3f8e8ab00d2309a6d50ebfce829b0564092b000f308c5a690940a16ece0",
    ),
    (
        ".agents/plugins/cortex-os/hooks.json",
        "a9341beb7138210e261ea8eb1e3534b5005a0741aebb7fe77966265eb676c271",
    ),
    // v3.12.0 Antigravity rules/AGENTS.md (socratic + --profile lean)
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "a382deff1e48d223ba91765534fb5b29577ee30ac314808e96667f89714d6cec",
    ),
    (
        ".agents/plugins/cortex-os/rules/AGENTS.md",
        "14db2f96df7b7942749b16b992b313484d6de6ee7a169d5043a15cbc65374923",
    ),
    // v3.12.0 Antigravity plugin manifest (`"version": "3.12.0"`)
    (
        ".agents/plugins/cortex-os/plugin.json",
        "9b17cbec57067acb45d6c65cde66a6ba089becf1672227868f2850340538f1f6",
    ),
    // v3.12.0 OpenCode plugin (default + --oss-contributor)
    (
        ".opencode/plugins/cortex-os.ts",
        "463b823cea1a7f66e7b83d09f4f84f0e8b4fea75d7468d5bda3f8793ab3e1891",
    ),
    (
        ".opencode/plugins/cortex-os.ts",
        "9283f86c4d7bfbd3d598d276cd01f5a65e37f337338628b6332667a29370ef6c",
    ),
    // v3.12.0 Pi extension (default + --oss-contributor)
    (
        ".pi/extensions/cortex-os.ts",
        "7644cbd8eb2617933d74609e5111777f04f935cd62edb5fa14f693b15eb6887e",
    ),
    (
        ".pi/extensions/cortex-os.ts",
        "320e549232e2f8f88e689fd62278abc1edc6706389d337e39431b2fa460b856c",
    ),
];
