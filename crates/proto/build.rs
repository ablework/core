use std::env;
use std::error::Error;
use std::fs;
use std::io::{self, Write as _};
use std::path::PathBuf;

use prost::Message as _;

fn main() -> Result<(), Box<dyn Error>> {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "cargo:rerun-if-changed=proto/vault/v1/vault.proto")?;
    writeln!(stdout, "cargo:rerun-if-changed=proto/graph/v1/graph.proto")?;
    writeln!(
        stdout,
        "cargo:rerun-if-changed=proto/domain/v1/domain.proto"
    )?;
    drop(stdout);

    let vault_fds = protox::compile(["proto/vault/v1/vault.proto"], ["proto"])?;
    let graph_fds = protox::compile(["proto/graph/v1/graph.proto"], ["proto"])?;
    let domain_fds = protox::compile(["proto/domain/v1/domain.proto"], ["proto"])?;

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(
        out_dir.join("vault_descriptor.bin"),
        vault_fds.encode_to_vec(),
    )?;
    fs::write(
        out_dir.join("graph_descriptor.bin"),
        graph_fds.encode_to_vec(),
    )?;
    fs::write(
        out_dir.join("domain_descriptor.bin"),
        domain_fds.encode_to_vec(),
    )?;

    let mut files = vault_fds.file;
    files.extend(graph_fds.file);
    files.extend(domain_fds.file);
    tonic_prost_build::configure()
        .compile_fds(tonic_prost_build::FileDescriptorSet { file: files })?;
    Ok(())
}
