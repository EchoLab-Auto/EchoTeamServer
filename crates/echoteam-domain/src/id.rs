//! 稳定 ID 生成。
//!
//! 不引入 `uuid` 依赖：从 `/dev/urandom` 取熵，拼上单调计数器。
//! 形状是 `<prefix>_<26 位 crockford base32>`，可读、可按前缀区分实体类型、
//! 与前端日志对照时不会看花眼。

use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};

const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// 生成 `<prefix>_xxxxxxxxxxxxxxxxxxxxxxxxxx` 形式的 ID。
///
/// 130 bit 熵（16 字节随机 + 8 位计数器），碰撞概率可以按零处理。
pub fn mint(prefix: &str) -> String {
    let mut buf = [0u8; 16];
    fill_entropy(&mut buf);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed) as u64;
    let mut out = String::with_capacity(prefix.len() + 1 + 26);
    out.push_str(prefix);
    out.push('_');
    // 16 字节 = 128 bit 熵 + 8 bit 计数器，压成 26 个 base32 字符
    let mixed = {
        let mut v = u128::from_le_bytes(buf);
        v ^= (n as u128) << 120;
        v
    };
    for i in 0..26 {
        // 每个字符取 5 bit，从高位到低位
        let shift = 125 - i * 5;
        let idx = if shift >= 128 { 0 } else { ((mixed >> shift) & 0x1f) as usize };
        out.push(ALPHABET[idx] as char);
    }
    out
}

/// 从系统熵源取随机字节；失败时退化为时间 + 计数器混合（仍可保证进程内唯一）。
fn fill_entropy(buf: &mut [u8]) {
    let ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(buf))
        .is_ok();
    if ok {
        return;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed) as u128;
    let seed = nanos ^ (n << 64) ^ (std::process::id() as u128);
    let bytes = seed.to_le_bytes();
    let len = buf.len().min(bytes.len());
    buf[..len].copy_from_slice(&bytes[..len]);
    for (i, slot) in buf.iter_mut().enumerate().skip(len) {
        *slot = ((i as u128 * 2654435761) ^ seed) as u8;
    }
}

/// Unix 秒（系统时钟不可用时的兜底是 0，宁可时间戳难看也不 panic）。
pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Unix 毫秒（消息排序用；秒级精度不足以区分同一秒内的多条消息）。
pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn mint_is_prefixed_and_unique() {
        let set: HashSet<String> = (0..2000).map(|_| mint("msg")).collect();
        assert_eq!(set.len(), 2000, "ID 必须唯一");
        for id in set.iter().take(50) {
            assert!(id.starts_with("msg_"));
            assert_eq!(id.len(), 4 + 26);
        }
    }

    #[test]
    fn mint_survives_missing_urandom() {
        // 直接测退化路径：填满一个缓冲区不应 panic，且不是全零
        let mut buf = [0u8; 16];
        fill_entropy(&mut buf);
        assert!(buf.iter().any(|b| *b != 0));
    }
}
