//! The README's Rust code, checked against the example app.

/// CI builds the example app, so the code the README tells developers to copy compiles. At a
/// glance sums the calls up from several places, so the check starts at Contents.
#[test]
fn the_readme_code_is_the_example_apps() {
    let example: Vec<&str> = include_str!("../examples/apple-login/main.rs")
        .lines()
        .map(str::trim)
        .collect();

    let (_, guide) = include_str!("../README.md")
        .split_once("\n## Contents")
        .expect("the README has a Contents section after At a glance");

    for block in guide.split("```rust\n").skip(1) {
        let block = block.split_once("```").expect("the block ends").0;
        let lines: Vec<&str> = block.lines().map(str::trim).collect();
        assert!(
            example.windows(lines.len()).any(|window| window == lines),
            "examples/apple-login/main.rs lacks this README code:\n{block}"
        );
    }
}
