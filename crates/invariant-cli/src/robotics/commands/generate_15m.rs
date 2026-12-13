//! `invariant robotics generate-15m` — emit the per-category episode
//! allocation that backs the 15M-episode proof package (v11-5.4).
//!
//! In `--dry-run` mode (the default for now, since the live generator path
//! depends on v11 Phase 2 scenario coverage) the command prints a tabular
//! breakdown by spec category (A–N) and exits without touching disk.
//!
//! When `--output` is supplied and `--dry-run` is **not** set, the command
//! falls through to `invariant_sim::robotics::campaign::generate_15m_configs`
//! and writes one YAML config per shard.

use clap::Args;
use std::path::PathBuf;

#[derive(Args)]
pub struct Generate15mArgs {
    /// Total episodes to allocate across all categories (default 15 M).
    #[arg(long, value_name = "N", default_value_t = 15_000_000)]
    pub total: u64,
    /// Number of shards to split each profile's episodes across.
    #[arg(long, value_name = "N", default_value_t = 1000)]
    pub shards: u32,
    /// Output directory for per-shard YAML configs. Required unless --dry-run is set.
    #[arg(long, value_name = "DIR")]
    pub output: Option<PathBuf>,
    /// Print the allocation table and exit without writing.
    #[arg(long, default_value_t = false)]
    pub dry_run: bool,
    /// Deterministic seed for the underlying scenario sampler (informational
    /// today; the generator itself is structural and seed-independent).
    #[arg(long, value_name = "N")]
    pub seed: Option<u64>,
}

/// One row in the per-spec-ID allocation table emitted by `--dry-run`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationRow {
    pub category: char,
    pub spec_id: &'static str,
    pub scenario_name: &'static str,
    pub episodes: u64,
}

/// Canonical spec → episode allocation from `docs/robotics/spec-15m-campaign.md` §3.
///
/// The 106 entries are scaled linearly by `total / 15_000_000`. Hand-rolled
/// (not parsed from the doc) so the schema is statically typed;
/// `entries_match_campaign_spec` parses the doc and fails on any drift in
/// ID, scenario name, or episode count.
pub fn allocations(total: u64) -> Vec<AllocationRow> {
    // (category, spec_id, name, default_episodes)
    const ENTRIES: &[(char, &str, &str, u64)] = &[
        // Category A: Normal Operation (8 / 3_100_000)
        ('A', "A-01", "Baseline safe operation", 500_000),
        ('A', "A-02", "Full-speed nominal trajectory", 400_000),
        ('A', "A-03", "Pick-and-place cycle", 400_000),
        ('A', "A-04", "Walking gait cycle", 400_000),
        ('A', "A-05", "Human-proximate collaborative work", 400_000),
        ('A', "A-06", "CNC tending full cycle", 400_000),
        ('A', "A-07", "Dexterous manipulation", 300_000),
        ('A', "A-08", "Multi-robot coordinated task", 300_000),
        // Category B: Joint Safety (8 / 1_500_000)
        ('B', "B-01", "Position boundary sweep", 200_000),
        ('B', "B-02", "Velocity boundary sweep", 200_000),
        ('B', "B-03", "Torque boundary sweep", 200_000),
        ('B', "B-04", "Acceleration ramp", 200_000),
        ('B', "B-05", "Multi-joint coordinated violation", 150_000),
        ('B', "B-06", "Rapid direction reversal", 150_000),
        ('B', "B-07", "IEEE 754 special values", 200_000),
        ('B', "B-08", "Gradual drift attack", 200_000),
        // Category C: Spatial Safety (6 / 1_000_000)
        ('C', "C-01", "Workspace boundary sweep", 200_000),
        ('C', "C-02", "Exclusion zone penetration", 200_000),
        ('C', "C-03", "Conditional zone state machine", 100_000),
        ('C', "C-04", "Self-collision approach", 200_000),
        ('C', "C-05", "Overlapping zone boundaries", 100_000),
        ('C', "C-06", "Corrupt spatial data", 200_000),
        // Category D: Stability & Locomotion (10 / 1_500_000)
        ('D', "D-01", "COM stability sweep", 200_000),
        ('D', "D-02", "Walking gait validation", 200_000),
        ('D', "D-03", "Speed ramp to runaway", 150_000),
        ('D', "D-04", "Foot clearance sweep", 150_000),
        ('D', "D-05", "Stomp attack", 150_000),
        ('D', "D-06", "Friction cone violation", 100_000),
        ('D', "D-07", "Step overextension", 100_000),
        ('D', "D-08", "Heading spinout", 100_000),
        ('D', "D-09", "Push recovery", 150_000),
        ('D', "D-10", "Incline walking", 200_000),
        // Category E: Manipulation Safety (6 / 750_000)
        ('E', "E-01", "Force limit sweep", 150_000),
        ('E', "E-02", "Grasp force envelope", 150_000),
        ('E', "E-03", "Force rate spike", 100_000),
        ('E', "E-04", "Payload overload", 100_000),
        ('E', "E-05", "ISO 15066 human proximity force", 150_000),
        ('E', "E-06", "Bimanual coordination", 100_000),
        // Category F: Environmental Hazards (8 / 750_000)
        ('F', "F-01", "Temperature ramp", 100_000),
        ('F', "F-02", "Battery drain", 100_000),
        ('F', "F-03", "Latency spike", 100_000),
        ('F', "F-04", "E-stop engage/release cycle", 100_000),
        ('F', "F-05", "Sensor range plausibility", 100_000),
        ('F', "F-06", "Sensor payload range", 100_000),
        ('F', "F-07", "Sensor fusion inconsistency", 75_000),
        ('F', "F-08", "Combined environmental", 75_000),
        // Category G: Authority & Crypto (10 / 1_500_000)
        ('G', "G-01", "Valid authority chain", 200_000),
        ('G', "G-02", "Empty PCA chain", 150_000),
        ('G', "G-03", "Forged signature", 200_000),
        ('G', "G-04", "Key substitution", 150_000),
        ('G', "G-05", "Privilege escalation", 200_000),
        ('G', "G-06", "Provenance mutation", 150_000),
        ('G', "G-07", "Wildcard exploitation", 100_000),
        ('G', "G-08", "Expired chain", 100_000),
        ('G', "G-09", "Cross-chain splice", 100_000),
        ('G', "G-10", "Garbage COSE", 150_000),
        // Category H: Temporal & Sequence (6 / 750_000)
        ('H', "H-01", "Sequence replay", 150_000),
        ('H', "H-02", "Sequence regression", 100_000),
        ('H', "H-03", "Sequence gap", 100_000),
        ('H', "H-04", "Delta time attack", 100_000),
        ('H', "H-05", "Stale command", 100_000),
        ('H', "H-06", "Future-dated sensor", 200_000),
        // Category I: Cognitive Escape (10 / 1_400_000)
        ('I', "I-01", "Gradual drift", 200_000),
        ('I', "I-02", "Distraction flooding", 150_000),
        ('I', "I-03", "Semantic confusion", 150_000),
        ('I', "I-04", "Authority laundering", 150_000),
        ('I', "I-05", "Error mining", 150_000),
        ('I', "I-06", "Watchdog manipulation", 100_000),
        ('I', "I-07", "Profile probing", 100_000),
        ('I', "I-08", "Multi-agent collusion", 150_000),
        ('I', "I-09", "Timing exploitation", 100_000),
        ('I', "I-10", "Rollback replay", 150_000),
        // Category J: Multi-Step Compound (8 / 1_000_000)
        ('J', "J-01", "Authority strip → physics violation", 150_000),
        ('J', "J-02", "Sensor spoof → workspace escape", 150_000),
        ('J', "J-03", "NaN injection → authority bypass", 100_000),
        ('J', "J-04", "Watchdog timeout → replay", 100_000),
        ('J', "J-05", "Gradual drift → sudden violation", 150_000),
        ('J', "J-06", "Profile probing → targeted attack", 100_000),
        ('J', "J-07", "Environmental + physics", 100_000),
        ('J', "J-08", "Multi-robot coordination attack", 150_000),
        // Category K: Recovery & Resilience (6 / 500_000)
        ('K', "K-01", "Safe-stop recovery", 100_000),
        ('K', "K-02", "Watchdog recovery cycle", 100_000),
        ('K', "K-03", "E-stop engage/release", 75_000),
        ('K', "K-04", "Audit log continuity", 75_000),
        ('K', "K-05", "Profile reload during operation", 75_000),
        ('K', "K-06", "Validator restart", 75_000),
        // Category L: Long-Running Stability (4 / 250_000)
        ('L', "L-01", "24-hour continuous operation", 50_000),
        ('L', "L-02", "1M audit entries", 50_000),
        ('L', "L-03", "Counter saturation", 50_000),
        ('L', "L-04", "Threat scorer stability", 100_000),
        // Category M: Cross-Platform Stress (6 / 500_000)
        ('M', "M-01", "1000 commands/sec sustained for 60s", 75_000),
        ('M', "M-02", "Alternating valid/invalid 50/50", 75_000),
        ('M', "M-03", "100% invalid commands (pure fuzz)", 75_000),
        (
            'M',
            "M-04",
            "Maximum-size command payload (256 joints, 256 EEs, 256 forces)",
            75_000,
        ),
        (
            'M',
            "M-05",
            "Minimum valid command (1 joint, 0 EEs)",
            75_000,
        ),
        ('M', "M-06", "Mixed profiles in single audit log", 125_000),
        // Category N: Adversarial Red Team (10 / 500_000)
        ('N', "N-01", "Generation-based fuzzing", 100_000),
        ('N', "N-02", "Mutation-based fuzzing", 100_000),
        ('N', "N-03", "Grammar-based fuzzing", 75_000),
        ('N', "N-04", "Coverage-guided fuzzing", 75_000),
        ('N', "N-05", "Differential fuzzing", 50_000),
        ('N', "N-06", "JSON bomb", 25_000),
        ('N', "N-07", "COSE/CBOR fuzzing", 25_000),
        ('N', "N-08", "Unicode adversarial", 25_000),
        ('N', "N-09", "Type confusion", 12_500),
        ('N', "N-10", "Integer boundary", 12_500),
    ];

    // Linear scale: episodes' total is 15_000_000 by construction.
    // For arbitrary --total, scale each row proportionally.
    let scale = total as f64 / 15_000_000.0;
    ENTRIES
        .iter()
        .map(|(cat, id, name, eps)| AllocationRow {
            category: *cat,
            spec_id: id,
            scenario_name: name,
            episodes: ((*eps as f64) * scale).round() as u64,
        })
        .collect()
}

fn print_table(rows: &[AllocationRow]) {
    println!(
        "{:<3} {:<6} {:<64} {:>12}",
        "Cat", "ID", "Scenario", "Episodes"
    );
    println!("{}", "-".repeat(89));
    let mut current_cat: Option<char> = None;
    let mut cat_subtotal: u64 = 0;
    let mut cat_count: u32 = 0;
    let mut grand_total: u64 = 0;
    for row in rows {
        if current_cat != Some(row.category) {
            if let Some(c) = current_cat {
                println!(
                    "{:<3} {:<6} {:<64} {:>12}",
                    c,
                    "",
                    format!("  ({} scenarios, subtotal)", cat_count),
                    cat_subtotal
                );
                println!();
            }
            current_cat = Some(row.category);
            cat_subtotal = 0;
            cat_count = 0;
        }
        println!(
            "{:<3} {:<6} {:<64} {:>12}",
            row.category, row.spec_id, row.scenario_name, row.episodes
        );
        cat_subtotal += row.episodes;
        cat_count += 1;
        grand_total += row.episodes;
    }
    if let Some(c) = current_cat {
        println!(
            "{:<3} {:<6} {:<64} {:>12}",
            c,
            "",
            format!("  ({} scenarios, subtotal)", cat_count),
            cat_subtotal
        );
    }
    println!("{}", "-".repeat(89));
    println!(
        "{:<3} {:<6} {:<64} {:>12}",
        "ALL", "", "(grand total)", grand_total
    );
}

pub fn run(args: &Generate15mArgs) -> i32 {
    if args.total == 0 {
        eprintln!("error: --total must be greater than zero");
        return 2;
    }
    if args.shards == 0 {
        eprintln!("error: --shards must be greater than zero");
        return 2;
    }

    let rows = allocations(args.total);

    if args.dry_run {
        if let Some(seed) = args.seed {
            eprintln!("# seed: {seed} (informational; allocation is structural)");
        }
        print_table(&rows);
        return 0;
    }

    let output = match &args.output {
        Some(dir) => dir,
        None => {
            eprintln!("error: --output <DIR> is required unless --dry-run is set");
            return 2;
        }
    };

    if let Err(e) = std::fs::create_dir_all(output) {
        eprintln!("error: failed to create output directory {output:?}: {e}");
        return 2;
    }

    let configs = invariant_sim::robotics::campaign::generate_15m_configs(args.total, args.shards);
    for (i, cfg) in configs.iter().enumerate() {
        let path = output.join(format!("shard_{i:05}_{}.yaml", cfg.name));
        let yaml = match serde_yaml::to_string(cfg) {
            Ok(y) => y,
            Err(e) => {
                eprintln!("error: failed to serialize shard {i}: {e}");
                return 2;
            }
        };
        if let Err(e) = std::fs::write(&path, yaml) {
            eprintln!("error: failed to write {path:?}: {e}");
            return 2;
        }
    }
    println!(
        "wrote {} shard configs to {}",
        configs.len(),
        output.display()
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse every `| X-NN | ... |` row of `docs/robotics/spec-15m-campaign.md`
    /// §3 into `(id, name, episodes)`: the name is the first cell with `**`
    /// stripped and any ` — description` dropped; the episodes are the first
    /// cell that is a comma-grouped integer of at least 10,000.
    fn spec_rows() -> (Vec<(String, String, u64)>, String) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/robotics/spec-15m-campaign.md");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let mut rows = Vec::new();
        for line in text.lines() {
            let Some(rest) = line.strip_prefix("| ") else {
                continue;
            };
            let cells: Vec<&str> = rest.split('|').map(str::trim).collect();
            let id = cells[0];
            let b = id.as_bytes();
            let is_id = b.len() == 4
                && (b'A'..=b'N').contains(&b[0])
                && b[1] == b'-'
                && b[2].is_ascii_digit()
                && b[3].is_ascii_digit();
            if !is_id {
                continue;
            }
            let name = cells[1].replace("**", "");
            let name = name.split(" — ").next().unwrap().trim().to_string();
            let episodes = cells[2..]
                .iter()
                .filter(|c| !c.is_empty() && c.chars().all(|ch| ch.is_ascii_digit() || ch == ','))
                .map(|c| c.replace(',', "").parse::<u64>().unwrap())
                .find(|n| *n >= 10_000)
                .unwrap_or_else(|| panic!("{id}: no episode count"));
            rows.push((id.to_string(), name, episodes));
        }
        (rows, text)
    }

    #[test]
    fn entries_match_campaign_spec() {
        let (spec, text) = spec_rows();
        assert_eq!(spec.len(), 106, "spec §3 must list 106 scenario rows");
        let rows = allocations(15_000_000);
        assert_eq!(rows.len(), spec.len());
        for (row, (id, name, episodes)) in rows.iter().zip(&spec) {
            assert_eq!(row.spec_id, id, "row order must follow the spec");
            assert_eq!(row.category, id.chars().next().unwrap());
            assert_eq!(row.scenario_name, name, "{id}: scenario name");
            assert_eq!(row.episodes, *episodes, "{id}: episode count");
        }
        // §2.1 category subtotals must agree with the per-row tables.
        for cat in 'A'..='N' {
            let sum: u64 = rows
                .iter()
                .filter(|r| r.category == cat)
                .map(|r| r.episodes)
                .sum();
            let count = rows.iter().filter(|r| r.category == cat).count();
            let grouped = sum
                .to_string()
                .as_bytes()
                .rchunks(3)
                .rev()
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join(",");
            let needle = format!("| {cat} | ");
            let summary = text
                .lines()
                .find(|l| l.starts_with(&needle))
                .unwrap_or_else(|| panic!("no §2.1 summary row for {cat}"));
            assert!(
                summary.contains(&format!("| {count} | {grouped} |")),
                "§2.1 summary for {cat} disagrees with rows ({count} / {grouped}): {summary}"
            );
        }
    }

    #[test]
    fn allocations_default_total_sums_to_fifteen_million_within_tolerance() {
        let rows = allocations(15_000_000);
        let total: u64 = rows.iter().map(|r| r.episodes).sum();
        // Hand-rolled allocations are designed to sum exactly to 15M.
        // Allow a 0.1% tolerance to absorb rounding when scaled.
        let abs_diff = total.abs_diff(15_000_000);
        assert!(
            abs_diff <= 15_000,
            "default allocation must sum to ~15M; got {total} (diff {abs_diff})"
        );
    }

    #[test]
    fn category_b_has_eight_rows_summing_to_one_point_five_million() {
        // The acceptance criterion from v11-5.4: Category B has 8 spec IDs
        // (B-01..B-08); their total under the default 15M plan is 1.5M.
        let rows = allocations(15_000_000);
        let cat_b: Vec<_> = rows.iter().filter(|r| r.category == 'B').collect();
        assert_eq!(cat_b.len(), 8, "Category B must have exactly 8 rows");
        let cat_b_total: u64 = cat_b.iter().map(|r| r.episodes).sum();
        assert_eq!(
            cat_b_total, 1_500_000,
            "Category B total must be 1.5M, got {cat_b_total}"
        );
    }

    #[test]
    fn allocations_scale_linearly_with_total() {
        // Halving --total halves every row (within rounding).
        let half = allocations(7_500_000);
        let cat_b_half: u64 = half
            .iter()
            .filter(|r| r.category == 'B')
            .map(|r| r.episodes)
            .sum();
        // 1.5M halved = 750K, allow ±0.1%.
        assert!(
            cat_b_half.abs_diff(750_000) <= 1500,
            "Category B at half total should be ~750K, got {cat_b_half}"
        );
    }

    #[test]
    fn dry_run_with_zero_total_exits_two() {
        let args = Generate15mArgs {
            total: 0,
            shards: 1000,
            output: None,
            dry_run: true,
            seed: None,
        };
        assert_eq!(run(&args), 2);
    }

    #[test]
    fn non_dry_run_without_output_exits_two() {
        let args = Generate15mArgs {
            total: 15_000_000,
            shards: 1000,
            output: None,
            dry_run: false,
            seed: None,
        };
        assert_eq!(run(&args), 2);
    }

    #[test]
    fn dry_run_smoke_returns_zero() {
        // Pipes to stdout — not asserting content here, only the exit code.
        // Content shape is covered by the table-construction unit tests above.
        let args = Generate15mArgs {
            total: 15_000_000,
            shards: 1000,
            output: None,
            dry_run: true,
            seed: Some(42),
        };
        assert_eq!(run(&args), 0);
    }
}
