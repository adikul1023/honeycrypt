use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::ZlibEncoder;
use flate2::{Compression, Decompress, FlushDecompress, Status};
use tempfile::NamedTempFile;

use crate::crypto::secure_delete_file;
use crate::error::{HoneyCryptError, Result};

pub struct StreamCompressResult {
    pub stream_path: PathBuf,
    pub was_compressed: bool,
    pub original_size: u64,
    pub final_size: u64,
    pub temp_files: Vec<PathBuf>,
}

pub fn compress_if_beneficial_bytes(data: &[u8]) -> Result<(Vec<u8>, bool)> {
    let original_size = data.len();
    if original_size == 0 {
        return Ok((Vec::new(), false));
    }

    let mut encoder = ZlibEncoder::new(data, Compression::new(9));
    let mut compressed = Vec::new();
    encoder.read_to_end(&mut compressed)?;

    if (compressed.len() as f64) < (original_size as f64) * 0.95 {
        Ok((compressed, true))
    } else {
        Ok((data.to_vec(), false))
    }
}

pub fn stream_compress_if_beneficial(src_path: &Path, temp_dir: &Path) -> Result<StreamCompressResult> {
    let original_size = std::fs::metadata(src_path)?.len();
    if original_size == 0 {
        return Ok(StreamCompressResult {
            stream_path: src_path.to_path_buf(),
            was_compressed: false,
            original_size: 0,
            final_size: 0,
            temp_files: Vec::new(),
        });
    }

    let named = tempfile::Builder::new()
        .prefix("hc_cmp_")
        .tempfile_in(temp_dir)?;
    let (comp_file, comp_path) = named.keep().map_err(|e| HoneyCryptError::Io(e.error))?;

    let comp_res: io::Result<u64> = (|| {
        let mut fin = File::open(src_path)?;
        let mut encoder = flate2::write::ZlibEncoder::new(comp_file, Compression::new(6));
        let mut buf = [0u8; 65536];
        loop {
            let n = fin.read(&mut buf)?;
            if n == 0 {
                break;
            }
            encoder.write_all(&buf[..n])?;
        }
        let mut fout = encoder.finish()?;
        fout.flush()?;
        Ok(fout.metadata()?.len())
    })();

    let comp_size = match comp_res {
        Ok(sz) => sz,
        Err(e) => {
            let _ = secure_delete_file(&comp_path, 1);
            return Err(HoneyCryptError::Io(e));
        }
    };

    if (comp_size as f64) < (original_size as f64) * 0.95 {
        Ok(StreamCompressResult {
            stream_path: comp_path.clone(),
            was_compressed: true,
            original_size,
            final_size: comp_size,
            temp_files: vec![comp_path],
        })
    } else {
        let _ = secure_delete_file(&comp_path, 1);
        Ok(StreamCompressResult {
            stream_path: src_path.to_path_buf(),
            was_compressed: false,
            original_size,
            final_size: original_size,
            temp_files: Vec::new(),
        })
    }
}

pub struct BoundedZlibDecompressor {
    inner: Decompress,
    expected_plain_len: u64,
    total_written: u64,
    stream_ended: bool,
}

impl BoundedZlibDecompressor {
    pub fn new(expected_plain_len: u64) -> Self {
        Self {
            inner: Decompress::new(true),
            expected_plain_len,
            total_written: 0,
            stream_ended: false,
        }
    }

    pub fn feed_chunk(&mut self, chunk: &[u8], out: &mut dyn Write) -> Result<()> {
        let mut pos = 0usize;
        while pos < chunk.len() {
            if self.stream_ended {
                return Err(HoneyCryptError::Integrity(
                    "Truncated or trailing data in compressed stream".into(),
                ));
            }
            let remaining_allowed = self.expected_plain_len.saturating_sub(self.total_written);
            if remaining_allowed == 0 {
                let mut one = [0u8; 1];
                let before_in = self.inner.total_in();
                let before_out = self.inner.total_out();
                let status = self
                    .inner
                    .decompress(&chunk[pos..], &mut one, FlushDecompress::None)
                    .map_err(|e| HoneyCryptError::Integrity(format!("Decompression error: {e}")))?;
                let consumed = (self.inner.total_in() - before_in) as usize;
                let produced = (self.inner.total_out() - before_out) as usize;
                if produced > 0 {
                    return Err(HoneyCryptError::SizeLimit(
                        "Decompressed output exceeds authenticated plaintext length".into(),
                    ));
                }
                pos += consumed;
                match status {
                    Status::StreamEnd => {
                        self.stream_ended = true;
                    }
                    Status::Ok | Status::BufError => {
                        if consumed == 0 {
                            return Err(HoneyCryptError::SizeLimit(
                                "Decompressed output exceeds authenticated plaintext length".into(),
                            ));
                        }
                    }
                }
            } else {
                let cap = remaining_allowed.min(65536) as usize;
                let mut buf = vec![0u8; cap];
                let before_in = self.inner.total_in();
                let before_out = self.inner.total_out();
                let status = self
                    .inner
                    .decompress(&chunk[pos..], &mut buf, FlushDecompress::None)
                    .map_err(|e| HoneyCryptError::Integrity(format!("Decompression error: {e}")))?;
                let consumed = (self.inner.total_in() - before_in) as usize;
                let produced = (self.inner.total_out() - before_out) as usize;
                if produced > 0 {
                    self.total_written += produced as u64;
                    out.write_all(&buf[..produced])?;
                }
                pos += consumed;
                match status {
                    Status::StreamEnd => {
                        self.stream_ended = true;
                    }
                    Status::Ok => {}
                    Status::BufError => {
                        if consumed == 0 && produced == 0 {
                            break;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    pub fn finish(mut self, out: &mut dyn Write) -> Result<u64> {
        if !self.stream_ended {
            loop {
                let remaining_allowed = self.expected_plain_len.saturating_sub(self.total_written);
                let cap = if remaining_allowed == 0 {
                    1
                } else {
                    remaining_allowed.min(65536) as usize
                };
                let mut buf = vec![0u8; cap];
                let before_out = self.inner.total_out();
                let status = self
                    .inner
                    .decompress(&[], &mut buf, FlushDecompress::Finish)
                    .map_err(|e| HoneyCryptError::Integrity(format!("Decompression flush error: {e}")))?;
                let produced = (self.inner.total_out() - before_out) as usize;
                if remaining_allowed == 0 && produced > 0 {
                    return Err(HoneyCryptError::SizeLimit(
                        "Decompressed output exceeds authenticated plaintext length".into(),
                    ));
                }
                if produced > 0 {
                    self.total_written += produced as u64;
                    out.write_all(&buf[..produced])?;
                }
                match status {
                    Status::StreamEnd => {
                        self.stream_ended = true;
                        break;
                    }
                    Status::Ok => continue,
                    Status::BufError => {
                        if produced == 0 {
                            break;
                        }
                    }
                }
            }
        }

        if !self.stream_ended {
            return Err(HoneyCryptError::Integrity(
                "Truncated or trailing data in compressed stream".into(),
            ));
        }
        if self.total_written != self.expected_plain_len {
            return Err(HoneyCryptError::Integrity(
                "Decrypted plaintext length does not match authenticated header".into(),
            ));
        }
        Ok(self.total_written)
    }
}

#[allow(dead_code)]
fn _keep_tempfile_import(_: NamedTempFile) {}
