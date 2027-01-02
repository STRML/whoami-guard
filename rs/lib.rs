pub mod allow;
pub mod codex;
pub mod control;
pub mod eval_rpc;
pub mod fuzzy;
pub mod hook;
pub mod ownhost;
pub mod scan;
pub mod shell;
pub mod shim;
pub mod util;

pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
