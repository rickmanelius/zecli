use serde_json::Value;

#[test]
fn release_workflow_covers_all_five_targets_checksums_provenance_and_crates_io() {
    let workflow = std::fs::read_to_string(".github/workflows/release.yml")
        .expect(".github/workflows/release.yml exists");
    for required in [
        "aarch64-apple-darwin",
        "x86_64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-pc-windows-msvc",
        "SHA256SUMS.txt",
        "attest-build-provenance",
        "cargo publish",
    ] {
        assert!(
            workflow.contains(required),
            "release.yml missing required entry '{required}'"
        );
    }

    // Issue #15 regression guard: Windows release build must not force `shell: bash`
    // (which places MSYS2 Perl ahead of Strawberry Perl and breaks vendored openssl-src).
    assert!(
        workflow.contains("Strawberry\\perl\\bin"),
        "release.yml should guard Strawberry Perl PATH on Windows"
    );
    let build_section = workflow
        .split("- name: Build release binary")
        .nth(1)
        .expect("Build release binary step exists");
    let build_step = build_section
        .split("- name:")
        .next()
        .unwrap_or(build_section);
    assert!(
        !build_step.contains("shell: bash"),
        "Build release binary step must not set `shell: bash` (breaks Windows openssl-src Perl)"
    );

    // Issue #19 regression guard: publish-release runs without checkout, so it must pass
    // `--repo "${GITHUB_REPOSITORY}"` and support idempotent `--clobber` uploads.
    let publish_section = workflow
        .split("publish-release:")
        .nth(1)
        .expect("publish-release job exists");
    assert!(
        publish_section.contains("--repo \"${GITHUB_REPOSITORY}\""),
        "publish-release must pass --repo \"${{GITHUB_REPOSITORY}}\" to gh release"
    );
    assert!(
        publish_section.contains("--clobber"),
        "publish-release should support idempotent asset upload with --clobber"
    );

    // Issue #18 contract check: CI separates fmt, default check-and-test, and check-embedded-tor
    // into parallel jobs.
    let ci = std::fs::read_to_string(".github/workflows/ci.yml").expect("ci.yml exists");
    for required_job in ["fmt:", "check-and-test:", "check-embedded-tor:"] {
        assert!(
            ci.contains(required_job),
            "ci.yml missing parallel job '{required_job}'"
        );
    }
}

#[test]
fn package_manager_manifests_are_well_formed_and_consistent() {
    // Scoop manifest must be valid JSON pointing to the Windows x86_64 release zip
    let scoop_raw =
        std::fs::read_to_string("packaging/scoop/zecli.json").expect("scoop manifest exists");
    let scoop: Value = serde_json::from_str(&scoop_raw).expect("scoop manifest is valid JSON");
    assert_eq!(scoop["bin"], "zecli.exe");
    assert_eq!(scoop["license"], "MIT");
    assert!(
        scoop["architecture"]["64bit"]["url"]
            .as_str()
            .unwrap_or("")
            .contains("x86_64-pc-windows-msvc.zip")
    );
    assert!(
        scoop["autoupdate"]["architecture"]["64bit"]["hash"]["url"]
            .as_str()
            .unwrap_or("")
            .contains("SHA256SUMS.txt")
    );

    // Homebrew formula must declare macOS arm/intel and Linux arm/intel binaries
    let brew =
        std::fs::read_to_string("packaging/homebrew/zecli.rb").expect("homebrew formula exists");
    for token in [
        "class Zecli < Formula",
        "aarch64-apple-darwin.tar.gz",
        "x86_64-apple-darwin.tar.gz",
        "aarch64-unknown-linux-gnu.tar.gz",
        "x86_64-unknown-linux-gnu.tar.gz",
        "bin.install \"zecli\"",
        "test do",
    ] {
        assert!(brew.contains(token), "Homebrew formula missing '{token}'");
    }

    // Winget multi-file manifests must share PackageIdentifier and schema 1.6.0
    for path in [
        "packaging/winget/rickmanelius.zecli.yaml",
        "packaging/winget/rickmanelius.zecli.installer.yaml",
        "packaging/winget/rickmanelius.zecli.locale.en-US.yaml",
    ] {
        let content = std::fs::read_to_string(path).expect("winget manifest exists");
        assert!(content.contains("PackageIdentifier: rickmanelius.zecli"));
        assert!(content.contains("ManifestVersion: 1.6.0"));
    }
    let installer = std::fs::read_to_string("packaging/winget/rickmanelius.zecli.installer.yaml")
        .expect("winget installer exists");
    assert!(installer.contains("zecli.exe"));
    assert!(installer.contains("x86_64-pc-windows-msvc.zip"));
}

#[test]
fn readme_documents_backup_exclusion_guidance_for_macos_windows_and_linux() {
    let readme = std::fs::read_to_string("README.md").expect("README.md exists");
    assert!(readme.contains("Time Machine"));
    assert!(readme.contains("NTFS DACL"));
    assert!(readme.contains("OneDrive"));
    assert!(readme.contains("restic"));
    assert!(readme.contains("Borg"));
}

#[test]
fn agents_md_and_readme_document_build_prerequisites_bootstrapping_and_zaino_zebra() {
    let agents = std::fs::read_to_string("AGENTS.md").expect("AGENTS.md exists");
    for token in [
        "libdbus-1-dev",
        "Strawberry Perl",
        "cargo fmt --all -- --check",
        "cargo clippy --all-targets -- -D warnings",
        "cargo test --all-targets",
        "--features embedded-tor",
        "src/sync/",
    ] {
        assert!(agents.contains(token), "AGENTS.md missing '{token}'");
    }

    let readme = std::fs::read_to_string("README.md").expect("README.md exists");
    for token in [
        "libdbus-1-dev",
        "Strawberry Perl",
        "cargo build --release --locked",
        "First-Run Bootstrap",
        "Zaino",
        "Zebra",
        "backend probe",
    ] {
        assert!(readme.contains(token), "README.md missing '{token}'");
    }
}
