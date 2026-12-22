//! `llms.txt` ships in the package and tells a reader which version to depend on. Its
//! examples run as doctests (see the end of `src/lib.rs`); this checks the version line.

#[test]
fn llms_guide_names_this_minor_version() {
    let want = format!(
        "version = \"{}.{}\"",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR")
    );
    assert!(
        include_str!("../llms.txt").contains(&want),
        "update llms.txt to {want}"
    );
}
