use std::ffi::{CStr, CString, OsStr};
use std::fs::{DirBuilder, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::ptr;

use oxssh_core::{OxError, Result};

use super::UserIdentity;

mod lookup_supplementary_gids;
pub(super) use lookup_supplementary_gids::*;
mod drop_privileges_pre_exec;
pub(crate) use drop_privileges_pre_exec::*;
mod create_private_dir;
pub(crate) use create_private_dir::*;
