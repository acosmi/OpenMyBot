//! Rebuild the pinned, offline syntax pack after reviewing asset provenance.
#[path = "../design/markdown/pack.rs"]
mod pack;
fn main() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("design/markdown");
    let set = pack::build_openmybot_syntax_set(&root.join("syntaxes"))
        .expect("reviewed syntax definitions");
    assert_eq!(set.syntaxes().len(), pack::EXPECTED_SYNTAX_COUNT);
    assert_eq!(set.find_syntax_plain_text().name, "Plain Text");
    for (lang, token) in pack::TARGET_LANGUAGES {
        let syntax = set
            .find_syntax_by_token(token)
            .or_else(|| set.find_syntax_by_extension(token))
            .unwrap_or_else(|| panic!("missing target language {lang} ({token})"));
        assert_ne!(
            syntax.name, "Plain Text",
            "target language {lang} resolved to Plain Text"
        );
    }
    pack::dump_openmybot_syntax_pack(
        &root.join("syntaxes"),
        &root.join("openmybot_syntaxes.packdump"),
    )
    .expect("syntax pack");
}
