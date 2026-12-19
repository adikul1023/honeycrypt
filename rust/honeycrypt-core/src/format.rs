use crate::error::{HoneyCryptError, Result};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const V4_MAX_SLOTS: usize = 8;
pub const V4_SALT_LEN: usize = 32;
pub const V4_NONCE_LEN: usize = 12;
pub const V4_TAG_LEN: usize = 16;
pub const V4_MAX_NAME_LEN: usize = 128;

pub const V4_SLOT_PLAIN_LEN: usize = 204;
pub const V4_SLOT_ENC_LEN: usize = V4_NONCE_LEN + V4_SLOT_PLAIN_LEN + V4_TAG_LEN; // 232
pub const V4_HEADER_LEN: usize = V4_SALT_LEN + (V4_MAX_SLOTS * V4_SLOT_ENC_LEN); // 1888

pub const V4_MAX_PLAIN_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB
pub const V4_DEFAULT_MAX_STREAM_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const V4_MAX_INMEM_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
pub const V4_MAX_FILE_BYTES: u64 = 16 * 1024 * 1024 * 1024; // 16 GiB

pub const V4_SLOT_MAGIC: [u8; 4] = *b"HC4S";
pub const V4_SLOT_TYPE_PAYLOAD: u8 = 0x01;
pub const V4_SLOT_TYPE_SELFDESTRUCT: u8 = 0x02;

pub const V4_FLAG_COMPRESSED: u8 = 0x01;
pub const V4_FLAG_ARCHIVE: u8 = 0x02;

pub const V4_DEFAULT_CHUNK_SIZE: u32 = 65536;
pub const V4_CHUNK_AAD_PREFIX: &[u8; 11] = b"HCRYPT4-CHK";

pub const V4_CARRIER_MAGIC: [u8; 8] = *b"HC4CARR!";
pub const V4_CARRIER_PLAIN_LEN: usize = 16; // u64 offset + 8s magic
pub const V4_CARRIER_ENC_LEN: usize = V4_NONCE_LEN + V4_CARRIER_PLAIN_LEN + V4_TAG_LEN; // 44
pub const V4_CARRIER_SALT_LEN: usize = 16;
pub const V4_CARRIER_TABLE_LEN: usize = (V4_MAX_SLOTS * V4_CARRIER_ENC_LEN) + V4_CARRIER_SALT_LEN; // 368

pub const ARGON2_TIME_COST: u32 = 3;
pub const ARGON2_MEMORY_COST: u32 = 65536; // 64 MiB in KiB
pub const ARGON2_PARALLELISM: u32 = 4;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct PlainSlotHeader {
    pub magic: [u8; 4],
    pub slot_type: u8,
    pub flags: u8,
    pub payload_key: [u8; 32],
    pub data_offset: u64,
    pub cipher_len: u64,
    pub stored_stream_len: u64,
    pub chunk_size: u32,
    pub orig_plain_len: u64,
    pub name_len: u16,
    pub name_bytes: [u8; V4_MAX_NAME_LEN],
}

impl PlainSlotHeader {
    /// Serialize into exact `>4sBB32sQQQIQH128s` 204-byte big-endian layout matching `stable1.2.py`.
    pub fn to_bytes(&self) -> [u8; V4_SLOT_PLAIN_LEN] {
        let mut out = [0u8; V4_SLOT_PLAIN_LEN];
        out[0..4].copy_from_slice(&self.magic);
        out[4] = self.slot_type;
        out[5] = self.flags;
        out[6..38].copy_from_slice(&self.payload_key);
        out[38..46].copy_from_slice(&self.data_offset.to_be_bytes());
        out[46..54].copy_from_slice(&self.cipher_len.to_be_bytes());
        out[54..62].copy_from_slice(&self.stored_stream_len.to_be_bytes());
        out[62..66].copy_from_slice(&self.chunk_size.to_be_bytes());
        out[66..74].copy_from_slice(&self.orig_plain_len.to_be_bytes());
        out[74..76].copy_from_slice(&self.name_len.to_be_bytes());
        out[76..204].copy_from_slice(&self.name_bytes);
        out
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() != V4_SLOT_PLAIN_LEN {
            return Err(HoneyCryptError::Integrity(
                "Invalid decrypted slot header size".into(),
            ));
        }
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&buf[0..4]);
        let slot_type = buf[4];
        let flags = buf[5];
        let mut payload_key = [0u8; 32];
        payload_key.copy_from_slice(&buf[6..38]);
        let data_offset = u64::from_be_bytes(buf[38..46].try_into().unwrap());
        let cipher_len = u64::from_be_bytes(buf[46..54].try_into().unwrap());
        let stored_stream_len = u64::from_be_bytes(buf[54..62].try_into().unwrap());
        let chunk_size = u32::from_be_bytes(buf[62..66].try_into().unwrap());
        let orig_plain_len = u64::from_be_bytes(buf[66..74].try_into().unwrap());
        let name_len = u16::from_be_bytes(buf[74..76].try_into().unwrap());
        let mut name_bytes = [0u8; V4_MAX_NAME_LEN];
        name_bytes.copy_from_slice(&buf[76..204]);

        Ok(Self {
            magic,
            slot_type,
            flags,
            payload_key,
            data_offset,
            cipher_len,
            stored_stream_len,
            chunk_size,
            orig_plain_len,
            name_len,
            name_bytes,
        })
    }
}

pub fn pack_chunk_aad(chunk_idx: u64, is_last: bool) -> [u8; 20] {
    let mut aad = [0u8; 20];
    aad[0..11].copy_from_slice(V4_CHUNK_AAD_PREFIX);
    aad[11..19].copy_from_slice(&chunk_idx.to_be_bytes());
    aad[19] = if is_last { 1 } else { 0 };
    aad
}

pub fn pack_carrier_plain(container_offset: u64) -> [u8; V4_CARRIER_PLAIN_LEN] {
    let mut out = [0u8; V4_CARRIER_PLAIN_LEN];
    out[0..8].copy_from_slice(&container_offset.to_be_bytes());
    out[8..16].copy_from_slice(&V4_CARRIER_MAGIC);
    out
}

pub fn unpack_carrier_plain(buf: &[u8]) -> Option<u64> {
    if buf.len() != V4_CARRIER_PLAIN_LEN {
        return None;
    }
    let offset = u64::from_be_bytes(buf[0..8].try_into().ok()?);
    if buf[8..16] != V4_CARRIER_MAGIC {
        return None;
    }
    Some(offset)
}

pub fn calc_cipher_len(plain_len: u64, chunk_size: u32) -> Result<u64> {
    if chunk_size == 0 {
        return Err(HoneyCryptError::InvalidArgument("chunk_size cannot be 0".into()));
    }
    let overhead = (V4_NONCE_LEN + V4_TAG_LEN) as u64;
    if plain_len == 0 {
        return Ok(overhead);
    }
    let cs = chunk_size as u64;
    let num_chunks = plain_len
        .checked_add(cs - 1)
        .ok_or_else(|| HoneyCryptError::SizeLimit("Plaintext length overflow".into()))?
        / cs;
    let total_overhead = num_chunks
        .checked_mul(overhead)
        .ok_or_else(|| HoneyCryptError::SizeLimit("Ciphertext overhead overflow".into()))?;
    plain_len
        .checked_add(total_overhead)
        .ok_or_else(|| HoneyCryptError::SizeLimit("Ciphertext length overflow".into()))
}
