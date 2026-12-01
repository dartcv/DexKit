// DexKit - An high-performance runtime parsing library for dex
// implemented in Rust.
// Copyright (C) 2022-2023 LuckyPray
// https://github.com/LuckyPray/DexKit
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation, either
// version 3 of the License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see
// <https://www.gnu.org/licenses/>.

//! Keeps the benchmark out of swap: a process is only started when its measured need fits, and is
//! stopped when the memory runs out anyway.

/// What must stay available, in kB.
pub const RESERVE_KB: u64 = 768 << 10;

fn field(meminfo: &str, name: &str) -> Option<u64> {
    let line = meminfo.lines().find_map(|l| l.strip_prefix(name))?;
    line.split_whitespace().next()?.parse().ok()
}

/// `MemAvailable` in kB, `None` where there is no such number.
pub fn available_kb() -> Option<u64> {
    field(
        &std::fs::read_to_string("/proc/meminfo").ok()?,
        "MemAvailable:",
    )
}

/// Before anything is measured: the dex files, and about seven times their size in tables and
/// results. On demo.apk the peaks are 11 to 16 times the size, most of it independent of the size.
pub fn guess_kb(dex_bytes: u64) -> u64 {
    8 * dex_bytes / 1024
}

/// Whether a process whose peak was `need_kb` (or is guessed to be) may start.
pub fn check(need_kb: u64, available_kb: u64, measured: bool) -> Result<(), String> {
    // Peaks of the same work vary a little.
    let need_kb = need_kb + need_kb / 10;
    if available_kb >= need_kb + RESERVE_KB {
        return Ok(());
    }
    let mb = |kb: u64| kb >> 10;
    Err(format!(
        "not enough memory: {} MB available, {} MB needed ({}) and {} MB kept free",
        mb(available_kb),
        mb(need_kb),
        if measured { "measured" } else { "estimated" },
        mb(RESERVE_KB),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn needs_are_checked_with_a_margin() {
        let gb = 1 << 20;
        assert!(check(2 * gb, 4 * gb, true).is_ok());
        let error = check(2 * gb, 2 * gb, true).unwrap_err();
        assert!(
            error.contains("2048 MB available") && error.contains("measured"),
            "{error}"
        );
        assert!(check(2 * gb, 2 * gb + RESERVE_KB, true).is_err());
        assert!(check(0, RESERVE_KB, false).is_ok());
        assert!(check(0, RESERVE_KB - 1, false).is_err());
    }

    #[test]
    fn meminfo_is_read() {
        let text = "MemTotal:  100 kB\nMemAvailable:   42 kB\n";
        assert_eq!(field(text, "MemAvailable:"), Some(42));
        assert_eq!(field("", "MemAvailable:"), None);
    }
}
