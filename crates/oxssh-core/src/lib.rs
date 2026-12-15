//! Core shared types, protocol constants, errors, stream priorities, paths, and
//! lock-free actor primitives used across every OxSSH crate.

pub mod actor;
pub mod error;
pub mod limits;
pub mod paths;
pub mod types;

pub use actor::{ActorClosed, Request};
pub use error::{OxError, Result};
pub use limits::*;
pub use types::*;
