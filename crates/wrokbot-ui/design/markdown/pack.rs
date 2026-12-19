//! Syntax pack definition and builder for OpenMyBot Markdown code block highlighting.
//!
//! Enforces the 24 required programming languages specified in GUI Design Specification §6.4:
//! bash, sh, powershell, rust, toml, json, yaml, sql, ts, tsx, js, jsx, html, css, md, py, go,
//! java, kotlin, swift, c, cpp, diff, dockerfile.

use std::fs;
use std::path::Path;
use syntect::dumps::dump_to_uncompressed_file;
use syntect::parsing::{ParseState, SyntaxDefinition, SyntaxSet, SyntaxSetBuilder};

/// The 24 target languages and their canonical extensions / tokens.
pub const TARGET_LANGUAGES: [(&str, &str); 24] = [
    ("bash", "sh"),
    ("sh", "sh"),
    ("powershell", "ps1"),
    ("rust", "rs"),
    ("toml", "toml"),
    ("json", "json"),
    ("yaml", "yaml"),
    ("sql", "sql"),
    ("ts", "ts"),
    ("tsx", "tsx"),
    ("js", "js"),
    ("jsx", "jsx"),
    ("html", "html"),
    ("css", "css"),
    ("md", "md"),
    ("py", "py"),
    ("go", "go"),
    ("java", "java"),
    ("kotlin", "kt"),
    ("swift", "swift"),
    ("c", "c"),
    ("cpp", "cpp"),
    ("diff", "diff"),
    ("dockerfile", "Dockerfile"),
];

/// Closed subset of syntect default syntaxes retained in the offline pack:
/// `Plain Text` (#0) + 15 default target languages + 8 transitive dependency sub-syntaxes.
const RETAINED_DEFAULT_SYNTAXES: [&str; 24] = [
    "Plain Text",
    "C++",
    "C",
    "CSS",
    "Diff",
    "Go",
    "HTML",
    "Java",
    "JavaDoc",
    "Java Properties",
    "JSON",
    "JavaScript",
    "Regular Expressions (Javascript)",
    "Markdown",
    "Python",
    "Regular Expressions (Python)",
    "Regular Expression",
    "Rust",
    "SQL",
    "Bourne Again Shell (bash)",
    "Shell-Unix-Generic",
    "commands-builtin-shell-bash",
    "XML",
    "YAML",
];

/// The 8 custom `.sublime-syntax` definitions bundled from `design/markdown/syntaxes/`.
const CUSTOM_SYNTAX_FILES: [&str; 8] = [
    "dockerfile.sublime-syntax",
    "kotlin.sublime-syntax",
    "powershell.sublime-syntax",
    "toml.sublime-syntax",
    "swift.sublime-syntax",
    "typescript.sublime-syntax",
    "tsx.sublime-syntax",
    "jsx.sublime-syntax",
];

/// Expected total syntax count in the pruned pack (`24` retained defaults + `8` custom syntaxes).
pub const EXPECTED_SYNTAX_COUNT: usize =
    RETAINED_DEFAULT_SYNTAXES.len() + CUSTOM_SYNTAX_FILES.len();

/// Rewrites pre-linked `ContextId` nodes (`{"syntax_index": old, "context_index": c}`) inside a
/// serialized `SyntaxDefinition`. References to retained syntaxes are shifted to their compacted
/// `new_idx`; references to pruned syntaxes (for example optional Markdown fenced blocks such as
/// PHP/Ruby/LaTeX) fall back to `(0, 0)` (`Plain Text#main`).
fn remap_context_ids(
    value: &mut serde_json::Value,
    old_to_new: &[Option<usize>],
    plain_text_main_idx: usize,
    syntax_name: &str,
) -> Result<(), String> {
    match value {
        serde_json::Value::Object(map) => {
            if map.len() == 2
                && map.contains_key("syntax_index")
                && map.contains_key("context_index")
            {
                let old_idx = map
                    .get("syntax_index")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or_else(|| format!("non-integer syntax_index in {syntax_name}"))?
                    as usize;
                let mapped = *old_to_new.get(old_idx).ok_or_else(|| {
                    format!("out-of-range syntax_index {old_idx} in {syntax_name}")
                })?;
                if let Some(new_idx) = mapped {
                    map.insert("syntax_index".to_owned(), serde_json::json!(new_idx));
                } else {
                    if syntax_name != "Markdown" {
                        return Err(format!(
                            "non-Markdown retained syntax '{syntax_name}' references pruned default syntax index {old_idx}"
                        ));
                    }
                    map.insert("syntax_index".to_owned(), serde_json::json!(0_usize));
                    map.insert(
                        "context_index".to_owned(),
                        serde_json::json!(plain_text_main_idx),
                    );
                }
                return Ok(());
            }
            for child in map.values_mut() {
                remap_context_ids(child, old_to_new, plain_text_main_idx, syntax_name)?;
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                remap_context_ids(item, old_to_new, plain_text_main_idx, syntax_name)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Builds a pruned `SyntaxSet` retaining only `Plain Text`, the 15 default target languages,
/// their 8 transitive dependency syntaxes, and the 8 custom `.sublime-syntax` definitions.
pub fn build_openmybot_syntax_set(syntax_dir: &Path) -> Result<SyntaxSet, String> {
    let defaults_builder = SyntaxSet::load_defaults_newlines().into_builder();
    let defaults = defaults_builder.syntaxes();

    let plain_text = defaults
        .first()
        .ok_or_else(|| "syntect defaults are empty".to_owned())?;
    if plain_text.name != "Plain Text" {
        return Err(format!(
            "expected 'Plain Text' at syntax index 0, found '{}'",
            plain_text.name
        ));
    }
    let mut plain_keys: Vec<&str> = plain_text.contexts.keys().map(String::as_str).collect();
    plain_keys.sort_unstable();
    let plain_text_main_idx = plain_keys
        .iter()
        .position(|&name| name == "main")
        .ok_or_else(|| format!("Plain Text missing 'main' context (found: {plain_keys:?})"))?;

    let mut old_to_new = vec![None; defaults.len()];
    let mut kept_indices = Vec::with_capacity(RETAINED_DEFAULT_SYNTAXES.len());
    for (old_idx, syntax) in defaults.iter().enumerate() {
        if RETAINED_DEFAULT_SYNTAXES.contains(&syntax.name.as_str()) {
            let new_idx = kept_indices.len();
            old_to_new[old_idx] = Some(new_idx);
            kept_indices.push(old_idx);
        }
    }
    if kept_indices.len() != RETAINED_DEFAULT_SYNTAXES.len() || old_to_new[0] != Some(0) {
        return Err(format!(
            "retained default syntax count mismatch: expected {}, found {}",
            RETAINED_DEFAULT_SYNTAXES.len(),
            kept_indices.len()
        ));
    }

    let mut builder = SyntaxSetBuilder::new();
    for old_idx in kept_indices {
        let syntax = &defaults[old_idx];
        let mut json = serde_json::to_value(syntax)
            .map_err(|e| format!("failed to serialize '{}': {e}", syntax.name))?;
        remap_context_ids(&mut json, &old_to_new, plain_text_main_idx, &syntax.name)?;
        let remapped: SyntaxDefinition = serde_json::from_value(json)
            .map_err(|e| format!("failed to deserialize '{}': {e}", syntax.name))?;
        builder.add(remapped);
    }

    for entry in CUSTOM_SYNTAX_FILES {
        let path = syntax_dir.join(entry);
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let syntax = SyntaxDefinition::load_from_str(&content, true, None)
            .map_err(|e| format!("failed to parse {}: {:?}", path.display(), e))?;
        builder.add(syntax);
    }

    let set = builder.build();
    if set.syntaxes().len() != EXPECTED_SYNTAX_COUNT {
        return Err(format!(
            "expected {EXPECTED_SYNTAX_COUNT} syntaxes, built {}",
            set.syntaxes().len()
        ));
    }
    if set.find_syntax_plain_text().name != "Plain Text" {
        return Err("Plain Text syntax missing after build".to_owned());
    }
    for (lang, token) in TARGET_LANGUAGES {
        let resolved = set
            .find_syntax_by_token(token)
            .or_else(|| set.find_syntax_by_extension(token))
            .ok_or_else(|| format!("missing target language {lang} ({token})"))?;
        if resolved.name == "Plain Text" {
            return Err(format!("target language {lang} resolved to Plain Text"));
        }
    }
    for syntax in set.syntaxes() {
        let mut state = ParseState::new(syntax);
        state
            .parse_line("\n", &set)
            .map_err(|e| format!("smoke parse failed for '{}': {e:?}", syntax.name))?;
    }

    Ok(set)
}

/// Dumps the pruned 24-language syntax set to the given packdump path.
pub fn dump_openmybot_syntax_pack(syntax_dir: &Path, out_path: &Path) -> Result<(), String> {
    let set = build_openmybot_syntax_set(syntax_dir)?;
    dump_to_uncompressed_file(&set, out_path).map_err(|e| format!("failed to write packdump: {e}"))
}
