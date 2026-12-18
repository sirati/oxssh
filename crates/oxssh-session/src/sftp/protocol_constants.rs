pub const SFTP_PROTOCOL_VERSION: u32 = 3;

pub const SSH_FXP_INIT: u8 = 1;
pub const SSH_FXP_VERSION: u8 = 2;
pub const SSH_FXP_OPEN: u8 = 3;
pub const SSH_FXP_CLOSE: u8 = 4;
pub const SSH_FXP_READ: u8 = 5;
pub const SSH_FXP_WRITE: u8 = 6;
pub const SSH_FXP_LSTAT: u8 = 7;
pub const SSH_FXP_FSTAT: u8 = 8;
pub const SSH_FXP_SETSTAT: u8 = 9;
pub const SSH_FXP_FSETSTAT: u8 = 10;
pub const SSH_FXP_OPENDIR: u8 = 11;
pub const SSH_FXP_READDIR: u8 = 12;
pub const SSH_FXP_REMOVE: u8 = 13;
pub const SSH_FXP_MKDIR: u8 = 14;
pub const SSH_FXP_RMDIR: u8 = 15;
pub const SSH_FXP_REALPATH: u8 = 16;
pub const SSH_FXP_STAT: u8 = 17;
pub const SSH_FXP_RENAME: u8 = 18;
pub const SSH_FXP_READLINK: u8 = 19;
pub const SSH_FXP_SYMLINK: u8 = 20;

pub const SSH_FXP_STATUS: u8 = 101;
pub const SSH_FXP_HANDLE: u8 = 102;
pub const SSH_FXP_DATA: u8 = 103;
pub const SSH_FXP_NAME: u8 = 104;
pub const SSH_FXP_ATTRS: u8 = 105;

pub const SSH_FXP_EXTENDED: u8 = 200;
pub const SSH_FXP_EXTENDED_REPLY: u8 = 201;

// Status codes
pub const SSH_FX_OK: u32 = 0;
pub const SSH_FX_EOF: u32 = 1;
pub const SSH_FX_NO_SUCH_FILE: u32 = 2;
pub const SSH_FX_PERMISSION_DENIED: u32 = 3;
pub const SSH_FX_FAILURE: u32 = 4;
pub const SSH_FX_BAD_MESSAGE: u32 = 5;
pub const SSH_FX_NO_CONNECTION: u32 = 6;
pub const SSH_FX_CONNECTION_LOST: u32 = 7;
pub const SSH_FX_OP_UNSUPPORTED: u32 = 8;

// Open flags
pub const SSH_FXF_READ: u32 = 0x0000_0001;
pub const SSH_FXF_WRITE: u32 = 0x0000_0002;
pub const SSH_FXF_APPEND: u32 = 0x0000_0004;
pub const SSH_FXF_CREAT: u32 = 0x0000_0008;
pub const SSH_FXF_TRUNC: u32 = 0x0000_0010;
pub const SSH_FXF_EXCL: u32 = 0x0000_0020;

// File attribute flags
pub const SSH_FILEXFER_ATTR_SIZE: u32 = 0x0000_0001;
pub const SSH_FILEXFER_ATTR_UIDGID: u32 = 0x0000_0002;
pub const SSH_FILEXFER_ATTR_PERMISSIONS: u32 = 0x0000_0004;
pub const SSH_FILEXFER_ATTR_ACMODTIME: u32 = 0x0000_0008;
pub const SSH_FILEXFER_ATTR_EXTENDED: u32 = 0x8000_0000;

/// Default maximum open file + directory handles per SFTP session.
pub const DEFAULT_MAX_OPEN_HANDLES: usize = 256;

/// Maximum bytes returned in a single `SSH_FXP_READ` response (1 MiB).
pub const MAX_SFTP_READ_LEN: usize = 1024 * 1024;

/// Default maximum bytes returned in a single `SSH_FXP_READ` response (1 MiB).
pub const DEFAULT_MAX_READ_LEN: usize = MAX_SFTP_READ_LEN;

/// Maximum number of concurrent pipelined `SSH_FXP_READ` / `SSH_FXP_WRITE` operations per session.
pub const MAX_PIPELINED_OPS: usize = 32;

/// SFTP v3 extension name for OpenSSH atomic overwrite rename.
pub const SFTP_EXT_POSIX_RENAME: &str = "posix-rename@openssh.com";

/// SFTP v3 extension name for OpenSSH file sync.
pub const SFTP_EXT_FSYNC: &str = "fsync@openssh.com";

/// SFTP v3 extension name for OxSSH bulk sidecar handle leasing.
pub const SFTP_EXT_OXSSH_BULK: &str = "oxssh-bulk@oxssh.dev";

/// Open a file and try to acquire a unidirectional lease in one request.
pub(in super::super) const OPEN_V3: &str = "oxssh-open-lease@oxssh.dev";

/// Sub-operation byte for `oxssh-bulk@oxssh.dev`: acquire an exclusive bulk lease.
pub const SFTP_BULK_OP_ACQUIRE: u8 = 1;

/// Sub-operation byte for `oxssh-bulk@oxssh.dev`: release an active bulk lease.
pub const SFTP_BULK_OP_RELEASE: u8 = 2;

/// Fixed byte length of a bulk transfer lease token.
pub const SFTP_BULK_TOKEN_LEN: usize = 16;
