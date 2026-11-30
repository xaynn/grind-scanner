use crate::report::VerdictLevel;

/// Represents a byte pattern with optional wildcards ('??').
#[derive(Clone, Debug)]
pub struct AobPattern {
    pub name: &'static str,
    pub description: &'static str,
    pub level: VerdictLevel,
    pub pattern: Vec<Option<u8>>,
    // Anchor for fast scanning with memchr (first non-wildcard byte)
    pub anchor_offset: usize,
    pub anchor_byte: u8,
}

impl AobPattern {
    /// Creates a new AOB pattern from a hex string supporting wildcards ('??' or '?')
    /// e.g. "48 89 5C 24 ?? 48 89 74 24 ?? 57 48 83 EC 20"
    #[allow(dead_code)]
    pub fn new(
        name: &'static str,
        hex_pattern: &str,
        description: &'static str,
        level: VerdictLevel,
    ) -> Result<Self, String> {
        let mut pattern = Vec::new();
        let parts: Vec<&str> = hex_pattern.split_whitespace().collect();

        if parts.is_empty() {
            return Err("Wzorzec AOB nie może być pusty".to_string());
        }

        let mut fallback_anchor: Option<(usize, u8)> = None;
        let mut preferred_anchor: Option<(usize, u8)> = None;

        for (idx, part) in parts.iter().enumerate() {
            if *part == "??" || *part == "?" {
                pattern.push(None);
            } else {
                if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(format!(
                        "Nieprawidłowy token hex '{}' (oczekiwano dokładnie 2 cyfr szesnastkowych lub '??')",
                        part
                    ));
                }
                let byte = u8::from_str_radix(part, 16)
                    .map_err(|e| format!("Błąd parsowania bajtu hex '{}': {}", part, e))?;
                pattern.push(Some(byte));
                if fallback_anchor.is_none() {
                    fallback_anchor = Some((idx, byte));
                }
                if preferred_anchor.is_none()
                    && !matches!(byte, 0x00 | 0x48 | 0xFF | 0x90 | 0xCC)
                {
                    preferred_anchor = Some((idx, byte));
                }
            }
        }

        let (anchor_offset, anchor_byte) = preferred_anchor
            .or(fallback_anchor)
            .ok_or_else(|| "Wzorzec AOB musi zawierać co najmniej jeden konkretny bajt (nie tylko ??)".to_string())?;

        Ok(Self {
            name,
            description,
            level,
            pattern,
            anchor_offset,
            anchor_byte,
        })
    }

    /// Checks if the pattern matches a memory slice at the given offset
    #[inline(always)]
    pub fn matches_at(&self, data: &[u8], offset: usize) -> bool {
        if self.pattern.len() > data.len().saturating_sub(offset) {
            return false;
        }

        for (i, expected) in self.pattern.iter().enumerate() {
            if let Some(expected_byte) = expected {
                if data[offset + i] != *expected_byte {
                    return false;
                }
            }
        }

        true
    }

    /// Finds the first occurrence of the pattern in memory using memchr acceleration
    pub fn find_in(&self, data: &[u8]) -> Option<usize> {
        if data.len() < self.pattern.len() || self.pattern.is_empty() {
            return None;
        }

        let tail_after_anchor = self.pattern.len() - self.anchor_offset;
        let search_end = data.len() - tail_after_anchor + 1;
        let mut search_from = self.anchor_offset;

        while search_from < search_end {
            if let Some(pos) = memchr::memchr(self.anchor_byte, &data[search_from..search_end]) {
                let absolute_pos = search_from + pos;
                let match_start = absolute_pos - self.anchor_offset;

                if self.matches_at(data, match_start) {
                    return Some(match_start);
                }

                search_from = absolute_pos + 1;
            } else {
                break;
            }
        }

        None
    }
}

/// Memory scanning engine using an Array of Bytes (AOB) signature database
pub struct AobScannerEngine {
    patterns: Vec<AobPattern>,
}

impl AobScannerEngine {
    pub fn new(patterns: Vec<AobPattern>) -> Self {
        Self { patterns }
    }

    /// Returns the number of loaded AOB patterns
    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Scans a memory chunk and returns all matched patterns with their offsets
    pub fn scan_chunk<'a>(&'a self, data: &[u8]) -> Vec<(&'a AobPattern, usize)> {
        let mut results = Vec::new();

        for pattern in &self.patterns {
            if let Some(offset) = pattern.find_in(data) {
                results.push((pattern, offset));
            }
        }

        results
    }

    /// Creates the default engine with built-in wildcard AOB cheat signatures.
    /// Exact non-wildcard byte sequences (such as Doomsday $h1-$h10) are scanned
    /// in a single SIMD pass via Aho-Corasick in `jvm.rs` to avoid redundant scanning.
    pub fn default_engine() -> Self {
        let list = Vec::new();

        // Only unique, long wildcarded signatures of specific cheats should be added here.
        // Never add short generic ASM sequences (np. 'mov rax; jmp rax' czy 'jmp rel32 int3'),
        // as HotSpot JVM JIT compiler (C1/C2) legally generates them for Java methods.

        Self::new(list)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_aob_exact_match() {
        let pattern = AobPattern::new(
            "Test",
            "DE AD BE EF",
            "Test desc",
            VerdictLevel::Detection,
        ).unwrap();

        let buffer = [0x00, 0x11, 0xDE, 0xAD, 0xBE, 0xEF, 0x22];
        assert_eq!(pattern.find_in(&buffer), Some(2));
    }

    #[test]
    fn test_aob_wildcard_match() {
        let pattern = AobPattern::new(
            "Test Wildcard",
            "48 8B ?? ?? 48 85 C0",
            "Test desc",
            VerdictLevel::Detection,
        ).unwrap();

        let buffer = [
            0x90, 0x90, 0x48, 0x8B, 0x05, 0xFA, 0x48, 0x85, 0xC0, 0x90,
        ];
        assert_eq!(pattern.find_in(&buffer), Some(2));
    }

    #[test]
    fn test_aob_no_match() {
        let pattern = AobPattern::new(
            "Test",
            "AA BB CC",
            "Test desc",
            VerdictLevel::Detection,
        ).unwrap();

        let buffer = [0xAA, 0xBB, 0xDD, 0xEE];
        assert_eq!(pattern.find_in(&buffer), None);
    }

    #[test]
    fn test_aob_overflow_and_strict_hex() {
        let pattern = AobPattern::new(
            "Anchor Pref",
            "48 00 ?? A5 FF",
            "Test anchor",
            VerdictLevel::Detection,
        ).unwrap();
        // Should prefer 0xA5 (index 3) over common bytes 0x48, 0x00, 0xFF
        assert_eq!(pattern.anchor_offset, 3);
        assert_eq!(pattern.anchor_byte, 0xA5);
        // Must not overflow on usize::MAX offset
        assert!(!pattern.matches_at(&[0x48, 0x00, 0x11, 0xA5, 0xFF], usize::MAX));
        assert_eq!(pattern.find_in(&[0x48, 0x00, 0x11, 0xA5, 0xFF]), Some(0));

        // Strict hex validation: single digit or invalid length must fail
        assert!(AobPattern::new("Bad1", "A BB", "desc", VerdictLevel::Detection).is_err());
        assert!(AobPattern::new("Bad2", "+A BB", "desc", VerdictLevel::Detection).is_err());
        assert!(AobPattern::new("Bad3", "0xAA BB", "desc", VerdictLevel::Detection).is_err());
    }
}
