// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Core's published binary (`BUSBAR_BIN` at `.busbar-ref`, never rebuilt) admits this plugin. The
//! cdylib is packed with core's published packer, dropped in a real `plugins.dir`, and core's own
//! `busbar --list-plugins` examines it: archive, manifest, library digest, ABI and trust gate all run
//! in the real host. A tampered archive must be refused by the same command, so the pass is not a
//! no-op. No MySQL is needed. The full boot against a live MySQL belongs to the QA suite
//! (GetBusbar/busbar #217).
pub mod common;
use common::{plugin_path, real_binaries, E2E_RELEASE_PRIVKEY};
use std::path::{Path, PathBuf};
use std::process::Command;

const ARCHIVE: &str = "store-mysql.tar.gz";

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Scratch {
    let dir = std::env::temp_dir().join(format!(
        "busbar-mysql-load-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(dir.join("plugins")).unwrap();
    Scratch(dir)
}

fn pack(plugins: &Path) -> PathBuf {
    let (_, pack_bin) = real_binaries();
    let out = plugins.join(ARCHIVE);
    let status = Command::new(pack_bin)
        .args([
            "pack",
            "--lib",
            plugin_path().to_str().unwrap(),
            "--name",
            "busbar-store-mysql",
            "--alias",
            "mysql",
            "--kind",
            "store",
            "--version",
            env!("CARGO_PKG_VERSION"),
            "--publisher",
            "busbar",
            "--description",
            "load test",
            "--license",
            "Apache-2.0",
            "--out",
        ])
        .arg(&out)
        .env("BUSBAR_SIGN_KEY", E2E_RELEASE_PRIVKEY)
        .status()
        .expect("run busbar-plugin-pack");
    assert!(status.success(), "packing the plugin must succeed");
    out
}

/// `busbar --list-plugins` over a minimal config: the whole output and this archive's row.
fn list(work: &Path, plugins: &Path) -> (String, Vec<String>) {
    std::fs::write(work.join("providers.yaml"), "{}\n").unwrap();
    let config = work.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "store: {{ module: memory }}\nplugins:\n  enabled: true\n  dir: {}\n  trust:\n    allow_unsigned: true\n",
            plugins.display()
        ),
    )
    .unwrap();
    let (busbar_bin, _) = real_binaries();
    let output = Command::new(busbar_bin)
        .arg("--list-plugins")
        .env("BUSBAR_CONFIG", &config)
        .env("BUSBAR_STATE_FILE", "")
        .output()
        .expect("run busbar --list-plugins");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "busbar --list-plugins: {said}");
    assert!(
        said.contains("(plugins.enabled: true)"),
        "core read this config, not its default plugins block: {said}"
    );
    let row = said
        .lines()
        .find(|line| line.contains(ARCHIVE))
        .unwrap_or_else(|| panic!("the archive is listed: {said}"))
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    (said, row)
}

#[test]
fn core_admits_the_dropped_in_plugin() {
    let work = scratch();
    let plugins = work.0.join("plugins");
    pack(&plugins);
    let (said, row) = list(&work.0, &plugins);
    for column in ["busbar-store-mysql", "mysql", "store", "ready"] {
        assert!(
            row.iter().any(|c| c == column),
            "core admits the mysql store ({column}): {row:?}\n{said}"
        );
    }
}

#[test]
fn core_refuses_a_tampered_archive() {
    let work = scratch();
    let plugins = work.0.join("plugins");
    let archive = pack(&plugins);
    let mut bytes = std::fs::read(&archive).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 0xff;
    std::fs::write(&archive, bytes).unwrap();
    let (said, row) = list(&work.0, &plugins);
    assert!(
        !row.iter().any(|c| c == "ready"),
        "core must refuse an archive changed after packing: {row:?}\n{said}"
    );
}
