//! HuntFacts: a read-only check of one Windows box for the misconfigurations and leftovers an
//! attacker would use. See PLAN.md for the phases; this is phase 0, the foundation.

pub mod allow;
pub mod attack;
pub mod baseline;
pub mod cli;
pub mod browser;
pub mod clock;
pub mod creds;
pub mod defence;
pub mod downloads;
pub mod drivers;
pub mod env;
pub mod escalate;
pub mod events;
pub mod exes;
pub mod fleet;
pub mod harden;
pub mod human;
pub mod identity;
pub mod ioc;
pub mod joined;
pub mod json;
pub mod lateral;
pub mod model;
pub mod perm;
pub mod persist;
pub mod procs;
pub mod run;
pub mod score;
pub mod sections;
pub mod selftest;
pub mod software;
pub mod timeline;
pub mod vulndrivers;
pub mod walk;
#[cfg(windows)]
pub mod win;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
