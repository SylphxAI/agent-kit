use std::{
    collections::BTreeMap,
    hint::black_box,
    io,
    net::IpAddr,
    time::{Duration, Instant},
};

use biscuit_auth::KeyPair;
use cpu_time::ThreadTime;
use ed25519_dalek::SigningKey;
use serde_json::json;
use taint_vault_proto::{
    audit::{self, Decision, Entry, Ledger},
    ifc::{self, Expr as E, Input, Integrity, Label, OwnerReaderSet, Policy, Sink},
    vault::{self, Grant, Method, Proof, Request, Verifier, scrub::Scrubber},
};
use zeroize::Zeroizing;

const N: usize = 6_000;
const WARM: usize = 500;
const NOW: u64 = 10_000;

fn distribution(name: &str, samples: &mut [Duration], ops_per_sample: usize) -> f64 {
    samples.sort_unstable();
    let micros = |percent: usize| {
        samples[(samples.len() * percent).div_ceil(100) - 1].as_secs_f64() * 1e6
            / ops_per_sample as f64
    };
    let mean_s =
        samples.iter().sum::<Duration>().as_secs_f64() / (ops_per_sample * samples.len()) as f64;
    println!(
        "{name}: samples={} ops/sample={ops_per_sample} p50={:.3} us p99={:.3} us mean={:.3} us ops/s={:.0}",
        samples.len(),
        micros(50),
        micros(99),
        mean_s * 1e6,
        1.0 / mean_s
    );
    mean_s
}

fn bench<F: FnOnce()>(n: usize, mut prepare: impl FnMut(usize) -> F) -> Vec<Duration> {
    let mut samples = Vec::with_capacity(n);
    for i in 0..n + WARM {
        let measure = prepare(i);
        let start = Instant::now();
        measure();
        let elapsed = start.elapsed();
        if i >= WARM {
            samples.push(elapsed);
        }
    }
    samples
}

fn ifc_bench() {
    let p = Policy {
        sinks: BTreeMap::from([(
            0,
            Sink {
                audiences: BTreeMap::from([("trusted".into(), OwnerReaderSet(1))]),
                trusted_payload: false,
            },
        )]),
        endorsements: BTreeMap::new(),
    };
    let inputs = [Input {
        value: json!(
            (0..16)
                .map(|id| json!({"id": id, "summary": "a fixture record"}))
                .collect::<Vec<_>>()
        ),
        label: Label {
            conf: OwnerReaderSet(1),
            integ: Integrity::Untrusted(1),
        },
    }];
    let plan = E::Emit {
        sink: 0,
        destination: Box::new(E::Literal(json!("trusted"))),
        payload: Box::new(E::Map {
            list: Box::new(E::Input(0)),
            limit: 32,
            body: Box::new(E::Concat(vec![
                E::Literal(json!("ID: ")),
                E::Format(Box::new(E::Index(
                    Box::new(E::Local(0)),
                    Box::new(E::Literal(json!("id"))),
                ))),
            ])),
        }),
    };
    let near_limit = E::Concat((0..4095).map(|_| E::Literal(json!("x"))).collect());
    assert_eq!(ifc::precheck(&near_limit, 0, &p), Ok(4096));
    for (name, ast) in [
        ("precheck typical", &plan),
        ("precheck 4096 nodes", &near_limit),
    ] {
        let mut samples = bench(N, |_| {
            || {
                black_box(ifc::precheck(black_box(ast), inputs.len(), black_box(&p)).unwrap());
            }
        });
        distribution(name, &mut samples, 1);
    }
    let latency = |track: bool| {
        let eval = if track {
            ifc::evaluate
        } else {
            ifc::simulate_baseline
        };
        let start = Instant::now();
        for _ in 0..8 {
            black_box(eval(black_box(&plan), black_box(&inputs), black_box(&p)).unwrap());
        }
        start.elapsed()
    };
    let mut tracked = Vec::with_capacity(N);
    let mut plain = Vec::with_capacity(N);
    for i in 0..N + WARM {
        let (a, b) = if i % 2 == 0 {
            (latency(true), latency(false))
        } else {
            let b = latency(false);
            (latency(true), b)
        };
        if i >= WARM {
            tracked.push(a);
            plain.push(b);
        }
    }
    distribution("IFC tracked", &mut tracked, 8);
    distribution("IFC untracked (no regex)", &mut plain, 8);
    // Also measure on-CPU time, in separate longer batches to avoid counting
    // descheduling as interpreter overhead. Alternate order within each pair.
    let thread_time = |track: bool| {
        let eval = if track {
            ifc::evaluate
        } else {
            ifc::simulate_baseline
        };
        let start = ThreadTime::now();
        for _ in 0..128 {
            black_box(eval(black_box(&plan), black_box(&inputs), black_box(&p)).unwrap());
        }
        start.elapsed()
    };
    let mut tracked = Duration::ZERO;
    let mut plain = Duration::ZERO;
    for i in 0..300 {
        if i % 2 == 0 {
            tracked += thread_time(true);
            plain += thread_time(false);
        } else {
            plain += thread_time(false);
            tracked += thread_time(true);
        }
    }
    let tracked = tracked.as_secs_f64();
    let plain = plain.as_secs_f64();
    println!(
        "IFC mean thread-CPU (38400 evals/engine): tracked={:.3} us plain={:.3} us overhead={:.4}x / {:+.2}%",
        tracked * 1e6 / 38400.0,
        plain * 1e6 / 38400.0,
        tracked / plain,
        (tracked / plain - 1.0) * 100.0
    );
}

fn vault_bench() {
    let root = KeyPair::new();
    let keys = [1, 2, 3].map(|i| SigningKey::from_bytes(&[i; 32]));
    let grant = |key: usize, path: &str| Grant {
        subject: keys[key].verifying_key().to_bytes(),
        host: "sink.example.com".into(),
        method: Method::Get,
        path_prefix: path.into(),
        expires: NOW + 100 - key as u64,
        epoch: 1,
    };
    let token = vault::issue(&root, &grant(0, "/")).unwrap();
    let token = vault::attenuate(root.public(), &token, &keys[0], &grant(1, "/v1")).unwrap();
    let token = vault::attenuate(root.public(), &token, &keys[1], &grant(2, "/v1/jobs")).unwrap();
    let req = Request::parse(Method::Get, "https://sink.example.com/v1/jobs").unwrap();
    let dns = ["93.184.216.34".parse::<IpAddr>().unwrap()];
    let dummy = "synthetic ! credential / fake";
    let scrub = Scrubber::new(&[dummy]).unwrap();
    let mut body = vec![b'a'; 16 * 1024];
    let at = 4090;
    body[at..at + dummy.len()].copy_from_slice(dummy.as_bytes());
    let seq = |i: usize| Proof::sign(&keys[2], &token, &req, NOW, (i as u128).to_be_bytes());
    let mut verifier = Verifier::new(root.public(), 1);
    let mut verify = Vec::with_capacity(N);
    let mut combined = Vec::with_capacity(N);
    let mut redact = Vec::with_capacity(N);
    for i in 0..N + WARM {
        let proof = seq(i);
        let start = Instant::now();
        black_box(
            verifier
                .authorize(black_box(&token), &proof, black_box(&req), &dns, NOW)
                .unwrap(),
        );
        let verified = start.elapsed();
        let scrub_start = Instant::now();
        let mut stream = scrub.stream(io::sink());
        for chunk in black_box(&body).chunks(4096) {
            stream.push(chunk).unwrap();
        }
        stream.finish().unwrap();
        let redacted = scrub_start.elapsed();
        let total = start.elapsed();
        if i >= WARM {
            verify.push(verified);
            redact.push(redacted);
            combined.push(total);
        }
    }
    distribution(
        "vault verify (3 grants; request URL already parsed)",
        &mut verify,
        1,
    );
    distribution(
        "scrub stream (16 KiB, hot matcher, bounded chunks)",
        &mut redact,
        1,
    );
    distribution("vault verify + scrub", &mut combined, 1);
    println!("vault wire token bytes={}", token.len());
}

fn audit_bench() {
    const SEED: [u8; 32] = [5; 32];
    const SESSION: [u8; 32] = [7; 32];
    let mut ledger = Ledger::new(Zeroizing::new(SEED), SESSION);
    let entry = Entry {
        plan_hash: [1; 32],
        decision: Decision::Allowed,
        chain_id: [2; 32],
        target_host_id: 1,
    };
    let mut appends = Vec::with_capacity(N);
    let mut records = Vec::with_capacity(N + WARM);
    for i in 0..N + WARM {
        let start = Instant::now();
        let record = ledger.append(black_box(entry)).unwrap();
        let elapsed = start.elapsed();
        records.push(record);
        if i >= WARM {
            appends.push(elapsed);
        }
    }
    distribution("audit append (memory only)", &mut appends, 1);
    let checkpoint = ledger.checkpoint();
    let mut scans = Vec::with_capacity(150);
    for i in 0..160 {
        let start = Instant::now();
        audit::verify(
            Zeroizing::new(SEED),
            SESSION,
            black_box(&records),
            black_box(checkpoint),
        )
        .unwrap();
        if i >= 10 {
            scans.push(start.elapsed());
        }
    }
    distribution(
        "audit verify (amortized per entry)",
        &mut scans,
        records.len(),
    );
}

fn main() {
    println!(
        "warmed release profile; Instant wall-clock; nearest-rank percentiles; no clock subtraction"
    );
    ifc_bench();
    vault_bench();
    audit_bench();
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status
            .lines()
            .filter(|l| l.starts_with("VmHWM:") || l.starts_with("Cpus_allowed_list:"))
        {
            println!("{line}");
        }
    }
}
