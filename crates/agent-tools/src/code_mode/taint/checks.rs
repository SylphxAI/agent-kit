use super::*;
use serde_json::json;

fn text(value: &str) -> Term {
    Box::new(Expr::Literal(json!(value)))
}
fn emit(audience: &str, payload: Term) -> Expr {
    Expr::Emit {
        sink: 0,
        destination: text(audience),
        payload,
    }
}

fn policy(trusted_payload: bool) -> Policy {
    Policy {
        sinks: BTreeMap::from([(
            0,
            Sink {
                audiences: BTreeMap::from([
                    ("member".into(), OwnerReaderSet(u64::MAX)),
                    ("guest".into(), OwnerReaderSet(0)),
                ]),
                trusted_payload,
            },
        )]),
        endorsements: BTreeMap::new(),
    }
}

#[test]
fn exact_authority_and_full_reader_mask() {
    let p = policy(true);
    for i in 0..25 {
        let inputs = [Input {
            value: json!(format!("record {i}")),
            label: Label {
                conf: OwnerReaderSet(1 << i),
                integ: Integrity::Untrusted(i),
            },
        }];
        let plan = emit("member", Box::new(Expr::Input(0)));
        assert_eq!(
            evaluate(&plan, &inputs, &p).unwrap_err(),
            Error::Integrity,
            "case {i}"
        );
        let plan = emit("member", text(&format!("result {i}")));
        assert_eq!(
            evaluate(&plan, &inputs, &p).unwrap().intents[0].payload,
            json!(format!("result {i}"))
        );
    }
    let p = policy(false);
    for i in 0..64 {
        let inputs = [Input {
            value: json!(i),
            label: Label {
                conf: OwnerReaderSet(1 << i),
                integ: Integrity::Trusted,
            },
        }];
        assert_eq!(
            evaluate(&emit("guest", Box::new(Expr::Input(0))), &inputs, &p).unwrap_err(),
            Error::Confidentiality
        );
        assert_eq!(
            evaluate(&emit("member", Box::new(Expr::Input(0))), &inputs, &p)
                .unwrap()
                .intents[0]
                .payload,
            json!(i)
        );
    }
}

#[test]
fn protected_data_stays_labeled_across_typed_operations() {
    let inputs = [Input {
        value: json!("internal catalog"),
        label: Label {
            conf: OwnerReaderSet(1),
            integ: Integrity::Trusted,
        },
    }];
    let input = || Box::new(Expr::Input(0));
    let p = policy(false);
    for derived in [
        input(),
        Box::new(Expr::Concat(vec![*text("label: "), *input()])),
        Box::new(Expr::Format(input())),
        Box::new(Expr::Serialize(input())),
        Box::new(Expr::Reveal(
            Box::new(Expr::Hide(input())),
            Schema::Text { max_bytes: 32 },
        )),
    ] {
        assert_eq!(
            evaluate(&emit("guest", derived), &inputs, &p).unwrap_err(),
            Error::Confidentiality
        );
    }
    let input = Input {
        value: json!(true),
        label: inputs[0].label,
    };
    let plan = Expr::If(
        Box::new(Expr::Input(0)),
        Box::new(emit("guest", text("ready"))),
        text("not ready"),
    );
    assert_eq!(
        evaluate(&plan, &[input], &p).unwrap_err(),
        Error::Confidentiality
    );
    assert_eq!(
        evaluate_labeled(&emit("guest", text("ready")), &[], &p, inputs[0].label).unwrap_err(),
        Error::Confidentiality
    );
}

#[test]
fn checks_inactive_branches_and_expanded_loop_budget() {
    let p = policy(false);
    let plan = Expr::If(
        Box::new(Expr::Literal(json!(true))),
        text("yes"),
        Box::new(Expr::Local(0)),
    );
    assert_eq!(precheck(&plan, 0, &p), Err(Error::Binding));
    let plan = Expr::Map {
        list: Box::new(Expr::Literal(json!([]))),
        limit: u16::MAX,
        body: text("x"),
    };
    assert_eq!(precheck(&plan, 0, &p), Err(Error::Budget));
    let plan = emit("guest", text("ready"));
    let json = serde_json::to_value(&plan).unwrap();
    assert!(evaluate(&serde_json::from_value(json).unwrap(), &[], &p).is_ok());
}

#[test]
fn structural_lowering_preserves_json_budget_and_exact_capabilities() {
    let p = policy(false);
    let map = |limit, list, body| Expr::Map { limit, list, body };
    let empty = || Box::new(Expr::Literal(json!([])));
    let nested = map(
        4,
        empty(),
        Box::new(map(3, empty(), Box::new(Expr::Local(1)))),
    );
    assert_eq!(precheck(&nested, 0, &p), Ok(22));
    let empty_invalid = map(0, empty(), Box::new(Expr::Input(0)));
    assert_eq!(precheck(&empty_invalid, 0, &p), Err(Error::Binding));
    let wrong_sink = Expr::Emit {
        sink: 16,
        destination: text("member"),
        payload: text("catalog"),
    };
    assert_eq!(precheck(&wrong_sink, 0, &p), Err(Error::Capability));
    assert_eq!(
        precheck(&Expr::Endorse(1, text("catalog")), 0, &p),
        Err(Error::Capability)
    );
    let deep = |n| (0..n).fold(text("leaf"), |child, _| Box::new(Expr::Format(child)));
    assert_eq!(precheck(&deep(40), 0, &p), Ok(41));
    assert_eq!(precheck(&deep(41), 0, &p), Err(Error::Budget));
    let too_large = Expr::Literal(json!("a".repeat(MAX_DATA - 31)));
    assert_eq!(precheck(&too_large, 0, &p), Err(Error::Budget));
    let too_many = Expr::Concat((0..4096).map(|_| *text("x")).collect());
    assert_eq!(precheck(&too_many, 0, &p), Err(Error::Budget));
}

#[test]
#[ignore = "host-dependent CPU and wall-clock gate; run in optimized mode on a pinned CPU"]
#[cfg(target_os = "linux")]
fn release_gates() {
    use std::{hint::black_box, time::Instant};

    fn thread_time() -> u128 {
        let mut time = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: time is valid writable storage for a timespec.
        assert_eq!(
            unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) },
            0
        );
        time.tv_sec as u128 * 1_000_000_000 + time.tv_nsec as u128
    }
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
    let p = policy(false);
    let plan = emit(
        "member",
        Box::new(Expr::Map {
            list: Box::new(Expr::Input(0)),
            limit: 32,
            body: Box::new(Expr::Concat(vec![
                *text("ID: "),
                Expr::Format(Box::new(Expr::Index(Box::new(Expr::Local(0)), text("id")))),
            ])),
        }),
    );
    let large = Expr::Concat((0..4095).map(|_| *text("x")).collect());
    assert_eq!(precheck(&large, 0, &p), Ok(4096));
    for (name, ast) in [("typical", &plan), ("4096 nodes", &large)] {
        let mut times = Vec::new();
        for i in 0..6500 {
            let clock = Instant::now();
            black_box(precheck(black_box(ast), inputs.len(), black_box(&p)).unwrap());
            if i >= 500 {
                times.push(clock.elapsed().as_nanos());
            }
        }
        times.sort_unstable();
        let p99 = times[(99 * times.len()).div_ceil(100) - 1];
        println!("precheck {name} p99={p99} ns");
        assert!(p99 <= 100_000);
    }
    let mut total = [0; 2];
    for i in 0..300 {
        for j in [i % 2, 1 - i % 2] {
            let now = thread_time();
            for _ in 0..128 {
                let (plan, inputs, p) = (black_box(&plan), black_box(&inputs), black_box(&p));
                black_box(
                    if j == 0 {
                        simulate::<false, false>(plan, inputs, p, Label::default())
                    } else {
                        evaluate(plan, inputs, p)
                    }
                    .unwrap(),
                );
            }
            total[j] += thread_time() - now;
        }
    }
    let overhead = (total[1] as f64 / total[0] as f64 - 1.0) * 100.0;
    println!(
        "CPU mean untracked={:.3} µs tracked={:.3} µs overhead={overhead:+.2}% (38400 evals/engine)",
        total[0] as f64 / 38_400_000.0,
        total[1] as f64 / 38_400_000.0
    );
    assert!(overhead <= 25.0);
}
