mod atms_ppr;
mod gryphon_delta;

use std::time::Duration;

struct Rng(u64);
impl Rng {
    fn pick(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

fn distribution(label: &str, values: &mut [usize]) -> [usize; 3] {
    values.sort_unstable();
    let q = |p: usize| values[(p * values.len()).div_ceil(100) - 1];
    let qs = [q(50), q(95), q(99)];
    println!(
        "{label}: n={} p50={} p95={} p99={} max={}",
        values.len(),
        qs[0],
        qs[1],
        qs[2],
        values.last().unwrap()
    );
    qs
}

fn ns(d: Duration) -> usize {
    d.as_nanos().try_into().unwrap()
}

fn rss(phase: &str) {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for field in ["VmRSS:", "VmHWM:"] {
            if let Some(line) = status.lines().find(|line| line.starts_with(field)) {
                println!("{phase} {line}");
            }
        }
    } else {
        println!("{phase} RSS unavailable (requires Linux procfs)");
    }
}

fn main() -> std::io::Result<()> {
    rss("startup");
    let seed = std::env::args()
        .nth(2)
        .map(|s| s.parse().expect("integer seed"))
        .unwrap_or(599);
    assert_ne!(seed, 0, "xorshift requires a nonzero seed");
    let mut rng = Rng(seed);
    println!("seed={seed}");
    match std::env::args().nth(1).as_deref() {
        Some("atms-ppr") => atms_ppr::bench(&mut rng),
        Some("gryphon-delta") => gryphon_delta::bench(&mut rng)?,
        _ => panic!("usage: cognition-sync-proto <atms-ppr|gryphon-delta> [nonzero integer seed]"),
    }
    rss("final");
    Ok(())
}
