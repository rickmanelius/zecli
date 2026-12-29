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
