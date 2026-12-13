//! `calibrate-homology` subcommand: run a homology engine over a labeled
//! reference panel and check the acceptance gate (95% Clopper–Pearson
//! upper bounds: FN ≤ 1e-4, FP ≤ 1e-3).
//!
//! Panel JSON (protein frames, one-letter codes):
//!
//! ```json
//! {
//!   "positives": [{"query": ["MKF..."], "reference": ["MKF..."]}],
//!   "negatives": [{"query": ["WWD..."], "reference": ["MKF..."]}]
//! }
//! ```
//!
//! A case counts as detected when the engine reports at least one match.
//!
//! Exit codes: 0 gate met, 1 gate not met, 2 usage/input error, 3 engine
//! error (e.g. `phmmer` could not run — never counted as a detection).

use std::path::PathBuf;

use clap::Args;
use serde::{Deserialize, Serialize};

use invariant_biosynthesis::invariants::homology::{
    CalibrationResult, HomologyEngine, KmerHomologyEngine,
};

#[derive(Args, Debug)]
pub struct CalibrateArgs {
    /// Labeled panel JSON (see the module docs).
    #[arg(long, value_name = "PANEL")]
    pub panel: PathBuf,
    /// Engine: `kmer`, or `hmmer` (CLI feature `hmmer`, needs `phmmer`).
    #[arg(long, default_value = "kmer")]
    pub engine: String,
    /// k-mer engine: protein k-mer size (default 5).
    #[arg(long)]
    pub k: Option<usize>,
    /// k-mer engine: Jaccard threshold (default 0.30).
    #[arg(long)]
    pub threshold: Option<f64>,
    /// HMMER engine: minimum full-sequence bit score (default 50).
    #[arg(long)]
    pub min_bit_score: Option<f64>,
    /// HMMER engine: maximum full-sequence E-value (default 1e-10).
    #[arg(long)]
    pub max_evalue: Option<f64>,
    /// HMMER engine: the `phmmer` executable (default: `phmmer` on PATH).
    #[arg(long, value_name = "PATH")]
    pub phmmer: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Panel {
    positives: Vec<Case>,
    negatives: Vec<Case>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    query: Vec<String>,
    reference: Vec<String>,
}

#[derive(Debug, Serialize)]
struct Report {
    engine: String,
    total_positives: usize,
    true_positives: usize,
    total_negatives: usize,
    false_positives: usize,
    fn_rate: f64,
    fp_rate: f64,
    fn_rate_upper_95: f64,
    fp_rate_upper_95: f64,
    gate: &'static str,
    meets_acceptance_gate: bool,
}

/// `Ok(true)` when the engine reports a match; an engine error aborts the
/// run rather than being scored.
type Detector = Box<dyn Fn(&[&str], &[&str]) -> Result<bool, String>>;

fn detector(args: &CalibrateArgs) -> Result<(String, Detector), String> {
    match args.engine.as_str() {
        "kmer" => {
            if args.min_bit_score.is_some() || args.max_evalue.is_some() || args.phmmer.is_some() {
                return Err(
                    "--min-bit-score / --max-evalue / --phmmer apply to --engine hmmer".into(),
                );
            }
            let mut engine = KmerHomologyEngine::default();
            if let Some(k) = args.k {
                engine.k = k;
            }
            if let Some(t) = args.threshold {
                engine.threshold = t;
            }
            if engine.k == 0 || !(0.0..=1.0).contains(&engine.threshold) {
                return Err("--k must be > 0 and --threshold in [0, 1]".into());
            }
            let label = format!("kmer(k={}, threshold={})", engine.k, engine.threshold);
            Ok((
                label,
                Box::new(move |q, r| Ok(!engine.scan(q, r).is_empty())),
            ))
        }
        "hmmer" => hmmer_detector(args),
        other => Err(format!("unknown engine '{other}'; expected kmer|hmmer")),
    }
}

#[cfg(feature = "hmmer")]
fn hmmer_detector(args: &CalibrateArgs) -> Result<(String, Detector), String> {
    use invariant_biosynthesis::invariants::homology::HmmerHomologyEngine;
    if args.k.is_some() || args.threshold.is_some() {
        return Err("--k / --threshold apply to --engine kmer".into());
    }
    let mut engine = HmmerHomologyEngine::default();
    if let Some(s) = args.min_bit_score {
        engine.min_bit_score = s;
    }
    if let Some(e) = args.max_evalue {
        engine.max_evalue = e;
    }
    if let Some(p) = &args.phmmer {
        engine.phmmer = p.clone();
    }
    let label = format!(
        "hmmer(min_bit_score={}, max_evalue={:e})",
        engine.min_bit_score, engine.max_evalue
    );
    // `try_scan`, not `scan`: scan fails closed with a synthetic match,
    // which would be scored as a detection.
    Ok((
        label,
        Box::new(move |q, r| engine.try_scan(q, r).map(|m| !m.is_empty())),
    ))
}

#[cfg(not(feature = "hmmer"))]
fn hmmer_detector(_: &CalibrateArgs) -> Result<(String, Detector), String> {
    Err("HMMER engine not built — rebuild the CLI with `--features hmmer`".into())
}

pub fn run(args: &CalibrateArgs) -> i32 {
    let (label, detect) = match detector(args) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };
    let panel: Panel = match std::fs::read_to_string(&args.panel)
        .map_err(|e| format!("read {}: {e}", args.panel.display()))
        .and_then(|t| serde_json::from_str(&t).map_err(|e| format!("panel JSON: {e}")))
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    };

    let count = |cases: &[Case]| -> Result<usize, String> {
        let mut hits = 0;
        for (i, c) in cases.iter().enumerate() {
            let q: Vec<&str> = c.query.iter().map(String::as_str).collect();
            let r: Vec<&str> = c.reference.iter().map(String::as_str).collect();
            if detect(&q, &r).map_err(|e| format!("case {i}: {e}"))? {
                hits += 1;
            }
        }
        Ok(hits)
    };
    let (true_positives, false_positives) =
        match count(&panel.positives).and_then(|tp| Ok((tp, count(&panel.negatives)?))) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: engine failed, calibration aborted: {e}");
                return 3;
            }
        };

    let result = CalibrationResult {
        total_positives: panel.positives.len(),
        true_positives,
        total_negatives: panel.negatives.len(),
        false_positives,
    };
    let report = Report {
        engine: label,
        total_positives: result.total_positives,
        true_positives,
        total_negatives: result.total_negatives,
        false_positives,
        fn_rate: result.fn_rate(),
        fp_rate: result.fp_rate(),
        fn_rate_upper_95: result.fn_rate_upper_95(),
        fp_rate_upper_95: result.fp_rate_upper_95(),
        gate: "95% Clopper-Pearson upper bounds: FN <= 1e-4, FP <= 1e-3",
        meets_acceptance_gate: result.meets_acceptance_gate(),
    };
    match serde_json::to_string_pretty(&report) {
        Ok(j) => println!("{j}"),
        Err(e) => {
            eprintln!("error: {e}");
            return 2;
        }
    }
    if report.meets_acceptance_gate {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(panel: PathBuf, engine: &str) -> CalibrateArgs {
        CalibrateArgs {
            panel,
            engine: engine.into(),
            k: Some(3),
            threshold: Some(0.3),
            min_bit_score: None,
            max_evalue: None,
            phmmer: None,
        }
    }

    fn write_panel(dir: &std::path::Path, positives: usize, negatives: usize) -> PathBuf {
        let protein = "MKFALIDNEAWQRT";
        let pos: Vec<_> = (0..positives)
            .map(|_| serde_json::json!({"query": [protein], "reference": [protein]}))
            .collect();
        let neg: Vec<_> = (0..negatives)
            .map(|_| serde_json::json!({"query": ["WWWWWWWWWWWWWW"], "reference": [protein]}))
            .collect();
        let path = dir.join("panel.json");
        std::fs::write(
            &path,
            serde_json::json!({"positives": pos, "negatives": neg}).to_string(),
        )
        .unwrap();
        path
    }

    #[test]
    fn small_perfect_panel_does_not_meet_the_gate() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(run(&args(write_panel(dir.path(), 10, 10), "kmer")), 1);
    }

    #[test]
    fn large_enough_perfect_panel_meets_the_gate() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            run(&args(write_panel(dir.path(), 29_956, 2_995), "kmer")),
            0
        );
    }

    #[test]
    fn bad_input_is_a_usage_error() {
        let dir = tempfile::tempdir().unwrap();
        let panel = write_panel(dir.path(), 1, 1);
        assert_eq!(run(&args(dir.path().join("missing.json"), "kmer")), 2);
        assert_eq!(run(&args(panel.clone(), "blast")), 2);
        let mut bad = args(panel.clone(), "kmer");
        bad.threshold = Some(1.5);
        assert_eq!(run(&bad), 2);
        std::fs::write(&panel, r#"{"positives": [], "negatives": [], "extra": 1}"#).unwrap();
        assert_eq!(run(&args(panel, "kmer")), 2);
    }

    #[cfg(not(feature = "hmmer"))]
    #[test]
    fn hmmer_without_feature_is_a_usage_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args(write_panel(dir.path(), 1, 1), "hmmer");
        a.k = None;
        a.threshold = None;
        assert_eq!(run(&a), 2);
    }

    /// A `phmmer` that cannot run aborts the run (exit 3); it is never
    /// scored as a detection.
    #[cfg(feature = "hmmer")]
    #[test]
    fn hmmer_engine_failure_aborts_instead_of_scoring() {
        let dir = tempfile::tempdir().unwrap();
        let mut a = args(write_panel(dir.path(), 1, 1), "hmmer");
        a.k = None;
        a.threshold = None;
        a.phmmer = Some(dir.path().join("no-such-phmmer"));
        assert_eq!(run(&a), 3);
    }

    /// Needs HMMER: `HMMER_AVAILABLE=1` with `phmmer` on `PATH`. Benign
    /// proteins: ubiquitin is the reference; GFP is the negative.
    #[cfg(feature = "hmmer")]
    #[test]
    fn hmmer_calibration_scores_a_real_panel() {
        if std::env::var("HMMER_AVAILABLE").as_deref() != Ok("1") {
            return;
        }
        const UBIQUITIN: &str =
            "MQIFVKTLTGKTITLEVEPSDTIENVKAKIQDKEGIPPDQQRLIFAGKQLEDGRTLSDYNIQKESTLHLVLRLRGG";
        const GFP: &str = "MSKGEELFTGVVPILVELDGDVNGHKFSVSGEGEGDATYGKLTLKFICTTGKLPVPWPTLVTTF";
        let dir = tempfile::tempdir().unwrap();
        let panel = dir.path().join("panel.json");
        std::fs::write(
            &panel,
            serde_json::json!({
                "positives": [{"query": [UBIQUITIN], "reference": [UBIQUITIN]}],
                "negatives": [{"query": [GFP], "reference": [UBIQUITIN]}],
            })
            .to_string(),
        )
        .unwrap();
        let mut a = args(panel, "hmmer");
        a.k = None;
        a.threshold = None;
        // Scored (1 TP, 0 FP), not aborted; a two-case panel cannot pass.
        assert_eq!(run(&a), 1);
    }
}
