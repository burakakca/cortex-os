//! Embedded historical (`3.5.0`, `3.6.0`, `3.7.0`, `3.7.1`, `3.8.0`, `3.8.1`) template SHA-256
//! tables for non-destructive `cortex upgrade` `SAFE_TEMPLATE_UPDATE` classification (`ADR-0001`).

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
