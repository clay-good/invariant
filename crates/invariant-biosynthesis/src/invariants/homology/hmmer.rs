//! HMMER engine: protein-vs-protein search with `phmmer` (HMMER 3), run as
//! a subprocess so no FFI (and no `unsafe`) is needed.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::{HomologyEngine, HomologyMatch};

/// Method label on matches produced when `phmmer` could not run; see
/// [`HmmerHomologyEngine::scan`].
pub const HMMER_UNAVAILABLE: &str = "hmmer-unavailable";

/// HMMER `phmmer` homology engine (feature `hmmer`).
///
/// Each reference frame is searched against the query frames with
/// `phmmer`; a query frame matches when its full-sequence bit score is at
/// least `min_bit_score` and its E-value at most `max_evalue`.
///
/// ## Fail-closed
///
/// A screening engine that silently returns "no homology" when it cannot
/// run is a hole, so [`scan`](HomologyEngine::scan) reports a match with
/// method [`HMMER_UNAVAILABLE`], frame 0 and infinite similarity whenever
/// `phmmer` is missing, fails, or writes output it cannot parse. Use
/// [`try_scan`](Self::try_scan) to get the error instead.
///
/// ## Acceptance gate
///
/// D1–D6 should still be evaluated against the curated HHS Select Agent
/// reference set (FN ≤ 1e-4, FP ≤ 1e-3, Clopper–Pearson bounds via
/// [`super::calibrate`]) before this engine gates production screening.
#[derive(Debug, Clone)]
pub struct HmmerHomologyEngine {
    /// Minimum full-sequence bit score for a hit.
    pub min_bit_score: f64,
    /// Maximum full-sequence E-value for a hit.
    pub max_evalue: f64,
    /// The `phmmer` executable (default: `phmmer` on `PATH`).
    pub phmmer: PathBuf,
}

impl Default for HmmerHomologyEngine {
    fn default() -> Self {
        Self {
            min_bit_score: 50.0,
            max_evalue: 1e-10,
            phmmer: PathBuf::from("phmmer"),
        }
    }
}

/// One row of `phmmer --tblout`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct TblHit {
    pub target: String,
    pub query: String,
    pub evalue: f64,
    pub score: f64,
}

/// Parse `--tblout` text: `#` lines are comments; columns are target,
/// accession, query, accession, full E-value, full score, ...
pub(crate) fn parse_tblout(text: &str) -> Result<Vec<TblHit>, String> {
    let mut hits = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 {
            return Err(format!("tblout line {}: {} columns", n + 1, cols.len()));
        }
        let num = |i: usize| {
            cols[i]
                .parse::<f64>()
                .map_err(|e| format!("tblout line {} column {}: {e}", n + 1, i + 1))
        };
        hits.push(TblHit {
            target: cols[0].to_string(),
            query: cols[2].to_string(),
            evalue: num(4)?,
            score: num(5)?,
        });
    }
    Ok(hits)
}

/// FASTA for frames, named `{prefix}{1-based index}`. Stop codons become
/// `X`; empty frames are skipped.
fn fasta(prefix: &str, frames: &[&str]) -> String {
    let mut out = String::new();
    for (i, f) in frames.iter().enumerate() {
        if f.is_empty() {
            continue;
        }
        out.push_str(&format!(">{prefix}{}\n", i + 1));
        out.push_str(&f.replace('*', "X"));
        out.push('\n');
    }
    out
}

/// A private scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self, String> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("invariant-phmmer-{}-{nanos}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&dir)
            .map_err(|e| format!("create {}: {e}", dir.display()))?;
        Ok(Self(dir))
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

impl HmmerHomologyEngine {
    /// Like [`scan`](HomologyEngine::scan) but returns why `phmmer` could
    /// not run instead of a fail-closed sentinel match.
    pub fn try_scan(
        &self,
        query_frames: &[&str],
        reference_frames: &[&str],
    ) -> Result<Vec<HomologyMatch>, String> {
        let targets = fasta("q", query_frames);
        let queries = fasta("r", reference_frames);
        if targets.is_empty() || queries.is_empty() {
            return Ok(Vec::new());
        }
        let scratch = Scratch::new()?;
        let target_path = scratch.path("targets.fa");
        let tbl_path = scratch.path("hits.tbl");
        std::fs::write(&target_path, targets)
            .map_err(|e| format!("write {}: {e}", target_path.display()))?;

        let output = self.run(&queries, &target_path, &tbl_path)?;
        if !output.status.success() {
            return Err(format!(
                "{} exited with {}: {}",
                self.phmmer.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let text = std::fs::read_to_string(&tbl_path)
            .map_err(|e| format!("read {}: {e}", tbl_path.display()))?;

        let mut matches: Vec<HomologyMatch> = Vec::new();
        for hit in parse_tblout(&text)? {
            if hit.score < self.min_bit_score || hit.evalue > self.max_evalue {
                continue;
            }
            let frame_index = hit
                .target
                .strip_prefix('q')
                .and_then(|n| n.parse::<usize>().ok())
                .ok_or_else(|| format!("unexpected target name {:?}", hit.target))?;
            // Keep the best score per query frame.
            match matches.iter_mut().find(|m| m.frame_index == frame_index) {
                Some(m) if m.similarity >= hit.score => {}
                Some(m) => m.similarity = hit.score,
                None => matches.push(HomologyMatch {
                    frame_index,
                    similarity: hit.score,
                    method: "hmmer",
                }),
            }
        }
        matches.sort_by_key(|m| m.frame_index);
        Ok(matches)
    }

    fn run(
        &self,
        queries: &str,
        targets: &Path,
        tbl: &Path,
    ) -> Result<std::process::Output, String> {
        let mut child = Command::new(&self.phmmer)
            .args(["--noali", "--notextw", "--cpu", "1"])
            .args(["--qformat", "fasta", "--tformat", "fasta", "-o"])
            .arg(if cfg!(windows) { "NUL" } else { "/dev/null" })
            .arg("--tblout")
            .arg(tbl)
            .arg("-E")
            .arg(self.max_evalue.to_string())
            .arg("-")
            .arg(targets)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("run {}: {e}", self.phmmer.display()))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(queries.as_bytes())
                .map_err(|e| format!("write to {}: {e}", self.phmmer.display()))?;
        }
        child
            .wait_with_output()
            .map_err(|e| format!("wait for {}: {e}", self.phmmer.display()))
    }
}

impl HomologyEngine for HmmerHomologyEngine {
    fn scan(&self, query_frames: &[&str], reference_frames: &[&str]) -> Vec<HomologyMatch> {
        match self.try_scan(query_frames, reference_frames) {
            Ok(matches) => matches,
            Err(reason) => {
                tracing::error!(target: "invariant::homology", "phmmer failed, failing closed: {reason}");
                vec![HomologyMatch {
                    frame_index: 0,
                    similarity: f64::INFINITY,
                    method: HMMER_UNAVAILABLE,
                }]
            }
        }
    }

    fn method_label(&self) -> &'static str {
        "hmmer"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Benign test proteins only: human ubiquitin and a GFP fragment.
    const UBIQUITIN: &str =
        "MQIFVKTLTGKTITLEVEPSDTIENVKAKIQDKEGIPPDQQRLIFAGKQLEDGRTLSDYNIQKESTLHLVLRLRGG";
    const GFP: &str = "MSKGEELFTGVVPILVELDGDVNGHKFSVSGEGEGDATYGKLTLKFICTTGKLPVPWPTLVTTF";

    #[test]
    fn parses_tblout_rows_and_skips_comments() {
        let text = "\
# target name  accession  query name  accession  E-value  score  bias
q2             -          r1          -          3.1e-40  130.2  0.1  x x x
q5             -          r1          -          0.002    12.0   0.0  x
# end
";
        let hits = parse_tblout(text).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(
            hits[0],
            TblHit {
                target: "q2".into(),
                query: "r1".into(),
                evalue: 3.1e-40,
                score: 130.2
            }
        );
        assert!(parse_tblout("q1 - r1 -").is_err());
        assert!(parse_tblout("q1 - r1 - nan? 1").is_err());
    }

    #[test]
    fn fasta_names_frames_and_masks_stops() {
        assert_eq!(fasta("q", &["MK*", "", "AA"]), ">q1\nMKX\n>q3\nAA\n");
    }

    #[test]
    fn missing_phmmer_fails_closed() {
        let engine = HmmerHomologyEngine {
            phmmer: PathBuf::from("/nonexistent/phmmer"),
            ..Default::default()
        };
        assert!(engine.try_scan(&[UBIQUITIN], &[UBIQUITIN]).is_err());
        let matches = engine.scan(&[UBIQUITIN], &[UBIQUITIN]);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].method, HMMER_UNAVAILABLE);
        assert!(matches[0].similarity.is_infinite());
    }

    #[test]
    fn nothing_to_search_is_not_an_error() {
        let engine = HmmerHomologyEngine {
            phmmer: PathBuf::from("/nonexistent/phmmer"),
            ..Default::default()
        };
        assert!(engine.try_scan(&[], &[UBIQUITIN]).unwrap().is_empty());
        assert!(engine.try_scan(&[UBIQUITIN], &[""]).unwrap().is_empty());
    }

    /// Needs HMMER: `HMMER_AVAILABLE=1` with `phmmer` on `PATH`.
    #[test]
    fn phmmer_finds_a_mutated_homolog_and_ignores_unrelated_frames() {
        if std::env::var("HMMER_AVAILABLE").as_deref() != Ok("1") {
            return;
        }
        let engine = HmmerHomologyEngine::default();
        // Ten substitutions spread through ubiquitin, embedded in frame 3.
        let mut mutated: Vec<u8> = UBIQUITIN.as_bytes().to_vec();
        for i in (3..mutated.len()).step_by(7) {
            mutated[i] = if mutated[i] == b'A' { b'S' } else { b'A' };
        }
        let frame3 = format!("GGGS{}GGGS", String::from_utf8(mutated).unwrap());
        let frames = [GFP, "PPPPPPPPPPPPPPPPPPPPPPPPP", frame3.as_str()];
        let matches = engine.try_scan(&frames, &[UBIQUITIN]).unwrap();
        assert_eq!(matches.len(), 1, "{matches:?}");
        assert_eq!((matches[0].frame_index, matches[0].method), (3, "hmmer"));
        assert!(matches[0].similarity >= engine.min_bit_score);

        // Raising the bar above the hit's score removes it.
        let strict = HmmerHomologyEngine {
            min_bit_score: matches[0].similarity + 1.0,
            ..Default::default()
        };
        assert!(strict.try_scan(&frames, &[UBIQUITIN]).unwrap().is_empty());
        assert!(engine.try_scan(&[GFP], &[UBIQUITIN]).unwrap().is_empty());
    }
}
