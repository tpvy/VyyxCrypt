use std::io::{ErrorKind, Read};
#[cfg(target_arch = "wasm32")]
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::Duration;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Instant;

pub const DEFAULT_TIMEOUT_MS: u64 = 200;

pub const MAX_TIMEOUT_MS: u64 = 5_000;

pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;

pub const MAX_OUTPUT_BYTES_CEILING: usize = 16 * 1024 * 1024;

pub const DEFAULT_MAX_DEPTH: usize = 5;

pub const MAX_DEPTH_CEILING: usize = 10;

pub const DEFAULT_MAX_EXPANSION_RATIO: f32 = 100.0;
pub const MAX_EXPANSION_RATIO_CEILING: f32 = 100.0;

#[cfg(target_arch = "wasm32")]
const WASM_TICKS_PER_MS: u64 = 256;

#[derive(Debug, Clone)]
pub struct Budget {
    pub timeout_ms: u64,
    pub max_output_bytes: usize,
    pub max_depth: usize,
    pub max_expansion_ratio: f32,
    #[cfg(not(target_arch = "wasm32"))]
    start_time: Instant,
    #[cfg(target_arch = "wasm32")]
    ticks: Arc<AtomicU64>,
}

impl Budget {

    pub fn new(timeout_ms: u64, max_output_bytes: usize, max_depth: usize) -> Self {
        Self {
            timeout_ms: timeout_ms.min(MAX_TIMEOUT_MS),
            max_output_bytes: max_output_bytes.min(MAX_OUTPUT_BYTES_CEILING),
            max_depth: max_depth.min(MAX_DEPTH_CEILING),
            max_expansion_ratio: DEFAULT_MAX_EXPANSION_RATIO,
            #[cfg(not(target_arch = "wasm32"))]
            start_time: Instant::now(),
            #[cfg(target_arch = "wasm32")]
            ticks: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_max_expansion_ratio(mut self, ratio: f32) -> Self {
        self.max_expansion_ratio = if ratio.is_finite() && ratio > 0.0 {
            ratio.min(MAX_EXPANSION_RATIO_CEILING)
        } else {
            DEFAULT_MAX_EXPANSION_RATIO
        };
        self
    }

    pub fn default_budget() -> Self {
        Self::new(
            DEFAULT_TIMEOUT_MS,
            DEFAULT_MAX_OUTPUT_BYTES,
            DEFAULT_MAX_DEPTH,
        )
    }

    pub fn elapsed(&self) -> Duration {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.start_time.elapsed()
        }
        #[cfg(target_arch = "wasm32")]
        {
            let count = self.ticks.fetch_add(1, Ordering::Relaxed);
            Duration::from_millis(count / WASM_TICKS_PER_MS)
        }
    }

    pub fn is_expired(&self) -> bool {
        self.elapsed().as_millis() >= self.timeout_ms as u128
    }

    pub fn check_timeout(&self) -> Result<(), String> {
        if self.is_expired() {
            Err(format!(
                "Budget timeout exceeded: {:?} >= {}ms",
                self.elapsed(),
                self.timeout_ms
            ))
        } else {
            Ok(())
        }
    }

    pub fn check_output_limit(&self, current_bytes: usize) -> Result<(), String> {
        if current_bytes > self.max_output_bytes {
            Err(format!(
                "Budget output limit exceeded: {} > {} bytes",
                current_bytes, self.max_output_bytes
            ))
        } else {
            Ok(())
        }
    }

    pub fn effective_max_output(&self, input_len: usize) -> usize {
        if input_len == 0 {
            return 0;
        }
        let ratio = if self.max_expansion_ratio.is_finite() && self.max_expansion_ratio > 0.0 {
            self.max_expansion_ratio as f64
        } else {
            DEFAULT_MAX_EXPANSION_RATIO as f64
        };
        let ratio_bytes = (input_len as f64) * ratio;
        let ratio_cap = if ratio_bytes >= self.max_output_bytes as f64 {
            self.max_output_bytes
        } else {
            ratio_bytes.floor() as usize
        };
        self.max_output_bytes.min(ratio_cap)
    }

    pub fn read_bounded<R: Read>(
        &self,
        mut reader: R,
        input_len: usize,
    ) -> Result<Vec<u8>, String> {
        self.check_timeout()?;
        let limit = self.effective_max_output(input_len);
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];

        loop {
            self.check_timeout()?;
            let n = match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("Stream read error: {e}")),
            };

            let new_len = out.len().saturating_add(n);
            if new_len > limit {
                if new_len > self.max_output_bytes {
                    return Err(format!(
                        "Budget output limit exceeded: {} > {} bytes",
                        new_len, self.max_output_bytes
                    ));
                }
                return Err(format!(
                    "Budget expansion ratio exceeded: {} > {} bytes (input={}, max_ratio={})",
                    new_len, limit, input_len, self.max_expansion_ratio
                ));
            }
            out.extend_from_slice(&buf[..n]);
        }

        Ok(out)
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::default_budget()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::GzDecoder;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::{Cursor, Write};

    #[test]
    fn test_budget_limits() {
        let b = Budget::new(500, 100, 3);
        assert!(!b.is_expired());
        assert!(b.check_timeout().is_ok());
        assert!(b.check_output_limit(50).is_ok());
        assert!(b.check_output_limit(101).is_err());
    }

    #[test]
    fn test_budget_hard_ceiling_clamping() {
        let b = Budget::new(999_999, 1024 * 1024 * 1024, 999).with_max_expansion_ratio(5000.0);
        assert_eq!(b.timeout_ms, MAX_TIMEOUT_MS);
        assert_eq!(b.max_output_bytes, MAX_OUTPUT_BYTES_CEILING);
        assert_eq!(b.max_depth, MAX_DEPTH_CEILING);
        assert_eq!(b.max_expansion_ratio, MAX_EXPANSION_RATIO_CEILING);

        let b_nan = Budget::default().with_max_expansion_ratio(f32::NAN);
        assert_eq!(b_nan.max_expansion_ratio, DEFAULT_MAX_EXPANSION_RATIO);
    }

    #[test]
    fn test_read_bounded_blocks_expansion_ratio() {
        let budget = Budget::new(1000, 1024 * 1024, 5).with_max_expansion_ratio(5.0);

        let ok_stream = Cursor::new(vec![b'A'; 50]);
        let res = budget.read_bounded(ok_stream, 10);
        assert_eq!(res.expect("50 bytes should fit 5x ratio").len(), 50);

        let bomb_stream = Cursor::new(vec![b'A'; 51]);
        let err = budget
            .read_bounded(bomb_stream, 10)
            .expect_err("51 bytes must exceed 5x expansion ratio");
        assert!(err.contains("expansion ratio exceeded"), "err was: {err}");
    }

    #[test]
    fn test_read_bounded_blocks_max_output_bytes() {
        let budget = Budget::new(1000, 100, 5).with_max_expansion_ratio(100.0);

        let stream = Cursor::new(vec![b'B'; 120]);
        let err = budget
            .read_bounded(stream, 50)
            .expect_err("120 bytes must exceed max_output_bytes=100");
        assert!(err.contains("output limit exceeded"), "err was: {err}");
    }

    #[test]
    fn test_read_bounded_blocks_gzip_bomb() {

        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&vec![0u8; 256 * 1024]).unwrap();
        let compressed = encoder.finish().unwrap();
        assert!(compressed.len() < 1024);

        let budget = Budget::default();
        let decoder = GzDecoder::new(compressed.as_slice());
        let err = budget
            .read_bounded(decoder, compressed.len())
            .expect_err("gzip bomb exceeding 100x expansion ratio must be rejected");
        assert!(err.contains("expansion ratio exceeded"), "err was: {err}");
    }
}

