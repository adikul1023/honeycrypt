pub mod archive;
pub mod compress;
pub mod crypto;
pub mod error;
pub mod format;
pub mod password;
pub mod service;

pub use archive::unique_nonexistent_path;
pub use crypto::{wipe_source_files_checked, WipeSummary};
pub use error::{HoneyCryptError, Result};
pub use format::{
    V4_CARRIER_TABLE_LEN, V4_DEFAULT_CHUNK_SIZE, V4_DEFAULT_MAX_STREAM_BYTES, V4_HEADER_LEN,
    V4_MAX_INMEM_BYTES, V4_MAX_NAME_LEN, V4_MAX_PLAIN_BYTES, V4_MAX_SLOTS,
};
pub use password::{calculate_strength, StrengthLevel};
pub use service::{
    decrypt_v4_file, encrypt_v4_container, encrypt_v4_standard, DecryptOptions, DecryptOutcome,
    EncryptOptions, EncryptResult, PayloadInput, PayloadSpec, SlotMetadata, SlotStats,
};
