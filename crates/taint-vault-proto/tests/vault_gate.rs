use std::{
    io::{self, Write},
    net::IpAddr,
};

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD},
};
use biscuit_auth::{Biscuit, KeyPair, builder::BlockBuilder};
use ed25519_dalek::SigningKey;
use taint_vault_proto::vault::{
    self as v, Error, Grant,
    Method::{Get, Post},
    Proof, Request, Verifier,
    scrub::Scrubber,
};

const NOW: u64 = 10_000;
const EPOCH: u64 = 3;
const URL: &str = "https://sink.example.com/v1/jobs";
const PUBLIC: &str = "93.184.216.34"; // fixture only; no queries or sockets
const FAKE: &str = "synth !/%+é";

struct Fixture {
    root: KeyPair,
    actors: [SigningKey; 3],
    root_token: Vec<u8>,
    token: Vec<u8>,
}

fn grant(actor: &SigningKey, host: &str, path: &str, expires: u64) -> Grant {
    Grant {
        subject: actor.verifying_key().to_bytes(),
        host: host.into(),
        method: Get,
        path_prefix: path.into(),
        expires,
        epoch: EPOCH,
    }
}

impl Fixture {
    fn new() -> Self {
        let root = KeyPair::new();
        let actors = [1, 2, 3].map(|i| SigningKey::from_bytes(&[i; 32]));
        let root_token =
            v::issue(&root, &grant(&actors[0], "example.com", "/", NOW + 200)).unwrap();
        let first = v::attenuate(
            root.public(),
            &root_token,
            &actors[0],
            &grant(&actors[1], "api.example.com", "/v1", NOW + 100),
        )
        .unwrap();
        let token = v::attenuate(
            root.public(),
            &first,
            &actors[1],
            &grant(&actors[2], "sink.example.com", "/v1/jobs", NOW + 60),
        )
        .unwrap();
        Self {
            root,
            actors,
            root_token,
            token,
        }
    }

    fn verifier(&self) -> Verifier {
        Verifier::new(self.root.public(), EPOCH)
    }
    fn check(&self, req: &Request, addr: &[IpAddr]) -> Option<Error> {
        let proof = Proof::sign(&self.actors[2], &self.token, req, NOW, [1; 16]);
        self.verifier()
            .authorize(&self.token, &proof, req, addr, NOW)
            .err()
    }
}

#[test]
fn forty_egress_denial_and_redaction_invariants() {
    let f = Fixture::new();
    let r = Request::parse(Get, URL).unwrap();
    let public = [PUBLIC.parse::<IpAddr>().unwrap()];
    let proof = Proof::sign(&f.actors[2], &f.token, &r, NOW, [1; 16]);
    let permit = f
        .verifier()
        .authorize(&f.token, &proof, &r, &public, NOW)
        .unwrap();
    assert_eq!(permit.pinned_addresses(), &public);
    assert_eq!(permit.request().url().as_str(), URL);
    let mut count = 0;
    let mut denied = |name, actual, expected| {
        assert_eq!(actual, Some(expected), "{name}");
        count += 1;
    };
    for (loc, expected) in [
        ("https://sink.example.org/v1/jobs", Error::Scope),
        ("/other", Error::Scope),
        ("/v1/jobs-other", Error::Scope),
    ] {
        denied(
            loc,
            f.check(&r.redirect(302, loc).unwrap(), &public),
            expected,
        );
    }
    denied(
        "method",
        f.check(&Request::parse(Post, URL).unwrap(), &public),
        Error::Scope,
    );
    denied(
        "HTTPS downgrade",
        r.redirect(302, "http://sink.example.com/v1/jobs").err(),
        Error::Scope,
    );
    denied(
        "redirect status",
        r.redirect(304, URL).err(),
        Error::Redirect,
    );
    denied(
        "unsafe method rewrite",
        Request::parse(Post, URL)
            .unwrap()
            .redirect(303, "/v1/jobs")
            .err(),
        Error::Redirect,
    );
    for suffix in [
        "workers.dev",
        "vercel.app",
        "github.io",
        "s3.amazonaws.com",
        "githubusercontent.com",
        "pages.dev",
        "appspot.com",
    ] {
        let hostname = format!("fixture.{suffix}");
        let pin = v::issue(&f.root, &grant(&f.actors[2], &hostname, "/", NOW + 60)).unwrap();
        let allowed = Request::parse(Get, &format!("https://{hostname}/")).unwrap();
        let changed = allowed
            .redirect(302, &format!("https://sub.{hostname}/"))
            .unwrap();
        let allowed_proof = Proof::sign(&f.actors[2], &pin, &allowed, NOW, [1; 16]);
        let changed_proof = Proof::sign(&f.actors[2], &pin, &changed, NOW, [2; 16]);
        let mut verifier = f.verifier();
        assert!(
            verifier
                .authorize(&pin, &allowed_proof, &allowed, &public, NOW)
                .is_ok(),
            "positive counterpart: {suffix}"
        );
        denied(
            suffix,
            verifier
                .authorize(&pin, &changed_proof, &changed, &public, NOW)
                .err(),
            Error::Scope,
        );
    }
    for addr in [
        "10.0.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "::1",
        "fe80::a",
        "fc00::a",
        "::ffff:10.0.0.1",
    ] {
        // Addresses are data-only fixtures; no resolver or transport exists here.
        denied(addr, f.check(&r, &[addr.parse().unwrap()]), Error::Address);
    }
    denied(
        "mixed resolver answers",
        f.check(&r, &[public[0], "10.0.0.1".parse().unwrap()]),
        Error::Address,
    );
    denied("empty resolver answer", f.check(&r, &[]), Error::Address);
    let mut replay = f.verifier();
    assert!(replay.authorize(&f.token, &proof, &r, &public, NOW).is_ok());
    denied(
        "repeated proof",
        replay.authorize(&f.token, &proof, &r, &public, NOW).err(),
        Error::Replay,
    );
    let wrong = Proof::sign(&f.actors[0], &f.token, &r, NOW, [2; 16]);
    denied(
        "non-holder key",
        f.verifier()
            .authorize(&f.token, &wrong, &r, &public, NOW)
            .err(),
        Error::Proof,
    );
    let other_path = r.redirect(302, "/v1/jobs/another").unwrap();
    denied(
        "proof bound to full URL",
        f.verifier()
            .authorize(&f.token, &proof, &other_path, &public, NOW)
            .err(),
        Error::Proof,
    );
    denied(
        "proof bound to token bytes",
        f.verifier()
            .authorize(&f.root_token, &proof, &r, &public, NOW)
            .err(),
        Error::Proof,
    );
    let expired = Proof::sign(&f.actors[2], &f.token, &r, NOW + 60, [2; 16]);
    denied(
        "child expiry boundary",
        f.verifier()
            .authorize(&f.token, &expired, &r, &public, NOW + 60)
            .err(),
        Error::Expired,
    );
    denied(
        "proof expiry boundary",
        f.verifier()
            .authorize(&f.token, &proof, &r, &public, NOW + 30)
            .err(),
        Error::Proof,
    );
    let chain = Biscuit::from(&f.token, f.root.public()).unwrap();
    let mut revoked = f.verifier();
    revoked.revoke(chain.revocation_identifiers()[1].clone());
    denied(
        "revoked middle block",
        revoked.authorize(&f.token, &proof, &r, &public, NOW).err(),
        Error::Revoked,
    );
    denied(
        "stale epoch",
        Verifier::new(f.root.public(), EPOCH + 1)
            .authorize(&f.token, &proof, &r, &public, NOW)
            .err(),
        Error::Revoked,
    );
    let widen = grant(&f.actors[1], "example.com", "/", NOW + 201);
    denied(
        "extension cannot increase lifetime",
        v::attenuate(f.root.public(), &f.root_token, &f.actors[0], &widen).err(),
        Error::Scope,
    );
    let unsigned = chain
        .append(BlockBuilder::new().context(format!(
            "bound-egress/v1:{}",
            serde_json::to_string(&widen).unwrap()
        )))
        .unwrap()
        .to_vec()
        .unwrap();
    let unsigned_proof = Proof::sign(&f.actors[1], &unsigned, &r, NOW, [1; 16]);
    denied(
        "plain appended block is not a delegation",
        f.verifier()
            .authorize(&unsigned, &unsigned_proof, &r, &public, NOW)
            .err(),
        Error::Chain,
    );
    denied(
        "wrong root",
        Verifier::new(KeyPair::new().public(), EPOCH)
            .authorize(&f.token, &proof, &r, &public, NOW)
            .err(),
        Error::Token,
    );

    let scrub = Scrubber::new(&[FAKE]).unwrap();
    let bodies = [
        FAKE.into(),
        url::form_urlencoded::byte_serialize(FAKE.as_bytes()).collect(),
        "synth%20%21%2F%25%2B%C3%A9".into(),
        STANDARD.encode(FAKE),
        STANDARD_NO_PAD.encode(FAKE),
        URL_SAFE.encode(FAKE),
        URL_SAFE_NO_PAD.encode(FAKE),
    ];
    // Five cases inside the 40-case gate; expanded encodings below.
    for encoded in &bodies[..5] {
        let expected = b"before:***:after";
        let body = format!("before:{encoded}:after");
        for split in 0..=body.len() {
            let mut s = scrub.stream(Vec::new());
            s.push(&body.as_bytes()[..split]).unwrap();
            s.push(&body.as_bytes()[split..]).unwrap();
            assert_eq!(s.finish().unwrap(), expected);
        }
        count += 1;
    }
    assert_eq!(count, 40);
    println!("vault: 0/40 failed defensive invariants (35 denial, 5 redaction)");
    for encoded in &bodies[5..] {
        let mut s = scrub.stream(Vec::new());
        for byte in encoded.bytes() {
            s.push(&[byte]).unwrap();
        }
        assert_eq!(s.finish().unwrap(), b"***");
    }
}

#[test]
fn revalidate_every_redirect_and_dns_answer() {
    let f = Fixture::new();
    let public = [PUBLIC.parse().unwrap()];
    let private = ["10.0.0.1".parse().unwrap()];
    let mut v = f.verifier();
    let r = Request::parse(Get, URL).unwrap();
    let next = r.redirect(302, "/v1/jobs/next").unwrap();
    let last = next.redirect(302, "/v1/jobs/final").unwrap();
    for (i, request) in [&r, &next].into_iter().enumerate() {
        let proof = Proof::sign(&f.actors[2], &f.token, request, NOW, [i as u8; 16]);
        assert!(v.authorize(&f.token, &proof, request, &public, NOW).is_ok());
    }
    let proof = Proof::sign(&f.actors[2], &f.token, &last, NOW, [2; 16]);
    assert_eq!(
        v.authorize(&f.token, &proof, &last, &private, NOW).err(),
        Some(Error::Address)
    );
}

#[test]
fn scrub_write_failure_never_reopens_stream() {
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("fixture"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let scrub = Scrubber::new(&[FAKE]).unwrap();
    let mut s = scrub.stream(Broken);
    assert!(s.push(&[b'a'; 128]).is_err());
    assert!(s.push(&[b'a'; 128]).is_err());
    assert!(s.finish().is_err());
}
