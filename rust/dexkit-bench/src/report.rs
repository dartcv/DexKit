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

//! Statistics, the verdict, the table and the JSON.

use std::fmt::Write;

use crate::measure::{Answer, Measured};

/// The largest ratio of the medians that passes.
pub const LIMIT: f64 = 1.10;

#[derive(Clone, Debug)]
pub struct Stats {
    /// Milliseconds per iteration.
    pub samples: Vec<f64>,
    pub median: f64,
    pub min: f64,
    /// (max - min) / median
    pub spread: f64,
    pub peak_kb: u64,
}

impl Stats {
    /// `None` without samples.
    pub fn of(blocks: &[Measured]) -> Option<Stats> {
        let ms = |block: &Measured| {
            let loops = block.loops as f64;
            let samples = block.samples.iter();
            samples
                .map(move |&ns| ns as f64 / loops / 1e6)
                .collect::<Vec<_>>()
        };
        let samples: Vec<f64> = blocks.iter().flat_map(ms).collect();
        let median = median(&samples)?;
        let min = samples.iter().copied().fold(f64::INFINITY, f64::min);
        let max = samples.iter().copied().fold(0.0, f64::max);
        Some(Stats {
            median,
            min,
            spread: (max - min) / median,
            peak_kb: blocks.iter().map(|b| b.peak_kb).max()?,
            samples,
        })
    }
}

/// The mean of the two middle ones of an even number.
pub fn median(xs: &[f64]) -> Option<f64> {
    let mut xs = xs.to_vec();
    xs.sort_by(f64::total_cmp);
    let at = xs.len() / 2;
    match xs.len() {
        0 => None,
        n if n % 2 == 1 => Some(xs[at]),
        _ => Some((xs[at - 1] + xs[at]) / 2.0),
    }
}

/// The result of a case. A side that was not asked for has no statistics.
#[derive(Clone, Debug)]
pub struct CaseResult {
    pub name: &'static str,
    pub cold: bool,
    pub questions: usize,
    pub query_hash: u64,
    /// What both sides answered, if they were compared.
    pub answer: Option<Answer>,
    pub loops: usize,
    pub cpp: Option<Stats>,
    pub rust: Option<Stats>,
}

impl CaseResult {
    pub fn ratio(&self) -> Option<f64> {
        Some(self.rust.as_ref()?.median / self.cpp.as_ref()?.median)
    }

    pub fn passes(&self) -> Option<bool> {
        self.ratio().map(|ratio| ratio <= LIMIT)
    }
}

/// 1 if a case fails, 0 otherwise.
pub fn exit_code(results: &[CaseResult]) -> u8 {
    u8::from(results.iter().any(|r| r.passes() == Some(false)))
}

pub struct Header {
    pub label: String,
    pub dex_count: u64,
    pub dex_bytes: u64,
    pub threads: &'static str,
    pub blocks: usize,
}

const COLUMNS: &str = "case                       cpp_median_ms  rust_median_ms   ratio  result  \
 cpp_min_ms  rust_min_ms  cpp_spread  rust_spread  samples  loops  cpp_peak_mb  rust_peak_mb     rows";

pub fn table(header: &Header, results: &[CaseResult]) -> String {
    let mut out = format!(
        "{}: {} dex files, {} bytes of dex; threads: {}; {} blocks per side\n{COLUMNS}\n",
        header.label, header.dex_count, header.dex_bytes, header.threads, header.blocks
    );
    for r in results {
        let of = |side: &Option<Stats>, f: &dyn Fn(&Stats) -> String| {
            side.as_ref().map_or("-".to_owned(), f)
        };
        let verdict = match r.passes() {
            Some(true) => "PASS",
            Some(false) => "FAIL",
            None => "-",
        };
        let ms = |x: f64| format!("{x:.4}");
        let percent = |s: &Stats| format!("{:.1}%", 100.0 * s.spread);
        let mb = |s: &Stats| format!("{:.1}", s.peak_kb as f64 / 1024.0);
        let count = r.cpp.as_ref().or(r.rust.as_ref());
        let _ = writeln!(
            out,
            "{:<26} {:>13}  {:>14}  {:>6}  {:>6}  {:>11}  {:>11}  {:>10}  {:>11}  {:>7}  {:>5}  \
             {:>11}  {:>12}  {:>7}",
            r.name,
            of(&r.cpp, &|s| ms(s.median)),
            of(&r.rust, &|s| ms(s.median)),
            r.ratio().map_or("-".to_owned(), |x| format!("{x:.3}")),
            verdict,
            of(&r.cpp, &|s| ms(s.min)),
            of(&r.rust, &|s| ms(s.min)),
            of(&r.cpp, &percent),
            of(&r.rust, &percent),
            count.map_or(0, |s| s.samples.len()),
            r.loops,
            of(&r.cpp, &mb),
            of(&r.rust, &mb),
            r.answer.map_or("-".to_owned(), |a| a.rows.to_string()),
        );
    }
    out
}

fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c < ' ' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out + "\""
}

fn json_side(side: &Option<Stats>) -> String {
    let Some(s) = side else {
        return "null".to_owned();
    };
    let samples: Vec<String> = s.samples.iter().map(|x| format!("{x:.6}")).collect();
    format!(
        "{{\"median_ms\": {:.6}, \"min_ms\": {:.6}, \"spread\": {:.4}, \"peak_rss_kb\": {}, \
         \"samples_ms\": [{}]}}",
        s.median,
        s.min,
        s.spread,
        s.peak_kb,
        samples.join(", ")
    )
}

/// Says nothing about the machine or the user: no path, no host, no thread count.
pub fn json(header: &Header, results: &[CaseResult]) -> String {
    let case = |r: &CaseResult| {
        let null = || "null".to_owned();
        let answer = r.answer.map_or_else(null, |a| {
            format!("{{\"rows\": {}, \"hash\": \"{:016x}\"}}", a.rows, a.hash)
        });
        format!(
            "    {{\n      \"name\": {},\n      \"kind\": \"{}\",\n      \"questions\": {},\n      \
             \"query_hash\": \"{:016x}\",\n      \"answer\": {answer},\n      \"loops\": {},\n      \
             \"cpp\": {},\n      \"rust\": {},\n      \"ratio\": {},\n      \"pass\": {}\n    }}",
            json_string(r.name),
            if r.cold { "cold" } else { "warm" },
            r.questions,
            r.query_hash,
            r.loops,
            json_side(&r.cpp),
            json_side(&r.rust),
            r.ratio().map_or_else(null, |x| format!("{x:.4}")),
            r.passes().map_or_else(null, |x| x.to_string()),
        )
    };
    let cases: Vec<String> = results.iter().map(case).collect();
    format!(
        "{{\n  \"apk\": {},\n  \"dex_count\": {},\n  \"dex_bytes\": {},\n  \"threads\": {},\n  \
         \"blocks\": {},\n  \"limit\": {LIMIT},\n  \"cases\": [\n{}\n  ]\n}}\n",
        json_string(&header.label),
        header.dex_count,
        header.dex_bytes,
        json_string(header.threads),
        header.blocks,
        cases.join(",\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(median_ns: u64) -> Option<Stats> {
        Stats::of(&[Measured {
            loops: 1,
            samples: vec![median_ns],
            peak_kb: 2048,
        }])
    }

    fn result(cpp: Option<Stats>, rust: Option<Stats>) -> CaseResult {
        CaseResult {
            name: "init_path",
            cold: true,
            questions: 1,
            query_hash: 1,
            answer: None,
            loops: 1,
            cpp,
            rust,
        }
    }

    #[test]
    fn medians() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[3.0]), Some(3.0));
        assert_eq!(median(&[5.0, 1.0, 100.0]), Some(5.0));
        assert_eq!(median(&[4.0, 1.0, 100.0, 2.0]), Some(3.0));
    }

    #[test]
    fn statistics_are_per_iteration_over_all_blocks() {
        let block = |samples: &[u64], peak_kb| Measured {
            loops: 2,
            samples: samples.to_vec(),
            peak_kb,
        };
        let s = Stats::of(&[block(&[2_000_000, 8_000_000], 7), block(&[4_000_000], 5)]).unwrap();
        assert_eq!(s.samples, [1.0, 4.0, 2.0]);
        assert_eq!((s.median, s.min, s.spread, s.peak_kb), (2.0, 1.0, 1.5, 7));
        assert!(Stats::of(&[]).is_none() && Stats::of(&[block(&[], 1)]).is_none());
    }

    #[test]
    fn the_limit_decides_the_exit_code() {
        let pass = result(stats(1_000_000), stats(1_100_000));
        let fail = result(stats(1_000_000), stats(1_101_000));
        let one = result(None, stats(1_000_000));
        assert_eq!(pass.passes(), Some(true));
        assert_eq!(fail.passes(), Some(false));
        assert_eq!((one.ratio(), one.passes()), (None, None));
        assert_eq!(exit_code(&[]), 0);
        assert_eq!(exit_code(&[pass.clone(), one.clone()]), 0);
        assert_eq!(exit_code(&[pass, fail, one]), 1);
    }

    #[test]
    fn reports_show_the_verdict_and_escape_the_label() {
        let header = Header {
            label: "a \"big\" one\n".to_owned(),
            dex_count: 2,
            dex_bytes: 345,
            threads: "max",
            blocks: 4,
        };
        let results = [
            result(stats(1_000_000), stats(2_000_000)),
            result(stats(5), None),
        ];
        let table = table(&header, &results);
        let rows: Vec<Vec<&str>> = table
            .lines()
            .filter(|l| l.starts_with("init_path"))
            .map(|l| l.split_whitespace().collect())
            .collect();
        assert_eq!(
            rows[0][..5],
            ["init_path", "1.0000", "2.0000", "2.000", "FAIL"]
        );
        assert_eq!(rows[1][2..5], ["-", "-", "-"]);
        let json = json(&header, &results);
        assert!(json.contains(r#""apk": "a \"big\" one\u000a""#), "{json}");
        assert!(
            json.contains("\"ratio\": 2.0000,\n      \"pass\": false"),
            "{json}"
        );
        assert!(json.contains("\"rust\": null"), "{json}");
    }
}
