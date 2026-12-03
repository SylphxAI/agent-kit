//! Offline capability verification. No resolver, socket, HTTP client, or secret store.
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
};

use biscuit_auth::{
    Biscuit, KeyPair, PublicKey,
    builder::{Algorithm, BlockBuilder},
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::{Host, Url};

pub mod scrub;

const MAX_HOPS: usize = 8;
const MAX_TOKEN: usize = 8192;
const PROOF_TTL: u64 = 30;
const MAX_REPLAYS: usize = 8192;
const PROFILE: &str = "bound-egress/v1:";

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Token,
    Chain,
    Scope,
    Revoked,
    Expired,
    Address,
    Proof,
    Replay,
    Capacity,
    Redirect,
    Scrub,
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Method {
    Get,
    Post,
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// The signer of each successive block is the previous grantee; the final subject
/// signs the request. Signed contexts use a data-only application profile, not Datalog.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub subject: [u8; 32],
    pub host: String,
    pub method: Method,
    pub path_prefix: String,
    pub expires: u64,
    pub epoch: u64,
}

const SHARED: &[&str] = &[
    "workers.dev",
    "vercel.app",
    "github.io",
    "s3.amazonaws.com",
    "githubusercontent.com",
    "pages.dev",
    "appspot.com",
];

fn beneath(name: &str, suffix: &str, boundary: char) -> bool {
    name == suffix
        || name
            .strip_suffix(suffix)
            .is_some_and(|p| p.ends_with(boundary))
}

fn host_scope(host: &str) -> Result<(&str, bool)> {
    if host.len() > 253
        || host.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
    {
        return Err(Error::Scope);
    }
    let suffix = psl::suffix(host.as_bytes())
        .filter(|s| s.is_known())
        .ok_or(Error::Scope)?;
    let shared = suffix.typ() == Some(psl::Type::Private)
        || SHARED.iter().any(|name| beneath(host, name, '.'));
    if SHARED.contains(&host) {
        return Err(Error::Scope);
    }
    let domain = psl::domain_str(host).ok_or(Error::Scope)?;
    Ok((domain, shared))
}

fn host_allows(grant: &str, candidate: &str) -> Result<bool> {
    let (a, shared_a) = host_scope(grant)?;
    let (b, shared_b) = host_scope(candidate)?;
    Ok(if shared_a || shared_b {
        grant == candidate
    } else {
        a == b
    })
}

fn valid_path(path: &str) -> bool {
    path.len() <= 1024
        && path.starts_with('/')
        && !path.contains("//")
        && !path
            .split('/')
            .any(|segment| segment == "." || segment == "..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
}

fn path_allows(prefix: &str, path: &str) -> bool {
    prefix == "/"
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|p| p.starts_with('/'))
}

impl Grant {
    fn validate(&self) -> Result<()> {
        host_scope(&self.host)?;
        if !valid_path(&self.path_prefix)
            || (self.path_prefix != "/" && self.path_prefix.ends_with('/'))
        {
            return Err(Error::Scope);
        }
        let key = VerifyingKey::from_bytes(&self.subject).map_err(|_| Error::Proof)?;
        if key.is_weak() {
            return Err(Error::Proof);
        }
        Ok(())
    }

    fn constrain(&self, child: &Self) -> Result<()> {
        if !host_allows(&self.host, &child.host)?
            || self.method != child.method
            || !path_allows(&self.path_prefix, &child.path_prefix)
            || child.expires > self.expires
            || self.epoch != child.epoch
        {
            return Err(Error::Scope);
        }
        Ok(())
    }

    fn context(&self) -> Result<String> {
        self.validate()?;
        serde_json::to_string(self)
            .map(|body| format!("{PROFILE}{body}"))
            .map_err(|_| Error::Token)
    }
}

pub fn issue(root: &KeyPair, grant: &Grant) -> Result<Vec<u8>> {
    Biscuit::builder()
        .context(grant.context()?)
        .build(root)
        .and_then(|b| b.to_vec())
        .map_err(|_| Error::Token)
}

/// No root private key or online authorizer needed. Previous holder must sign over
/// the prior block and new constraints. The verifier never trusts the builder.
pub fn attenuate(
    root: PublicKey,
    token: &[u8],
    holder: &SigningKey,
    child: &Grant,
) -> Result<Vec<u8>> {
    let (biscuit, grants) = decode(root, token)?;
    let parent = grants.last().ok_or(Error::Chain)?;
    parent.constrain(child)?;
    if parent.subject != holder.verifying_key().to_bytes() || grants.len() >= MAX_HOPS {
        return Err(Error::Chain);
    }
    let signer = KeyPair::from_bytes(holder.as_bytes(), Algorithm::Ed25519.into())
        .map_err(|_| Error::Proof)?;
    let block = BlockBuilder::new().context(child.context()?);
    let signed = biscuit
        .third_party_request()
        .and_then(|r| r.create_block(&signer.private(), block))
        .map_err(|_| Error::Token)?;
    biscuit
        .append_third_party(signer.public(), signed)
        .and_then(|b| b.to_vec())
        .map_err(|_| Error::Token)
}

fn decode(root: PublicKey, token: &[u8]) -> Result<(Biscuit, Vec<Grant>)> {
    if token.len() > MAX_TOKEN {
        return Err(Error::Token);
    }
    let biscuit = Biscuit::from(token, root).map_err(|_| Error::Token)?;
    if !(1..=MAX_HOPS).contains(&biscuit.block_count()) {
        return Err(Error::Chain);
    }
    let mut grants: Vec<Grant> = Vec::new();
    for (context, signer) in biscuit.context().iter().zip(biscuit.external_public_keys()) {
        let grant: Grant = serde_json::from_str(
            context
                .as_deref()
                .and_then(|s| s.strip_prefix(PROFILE))
                .ok_or(Error::Chain)?,
        )
        .map_err(|_| Error::Chain)?;
        grant.validate()?;
        if let Some(parent) = grants.last() {
            let expected = PublicKey::from_bytes(&parent.subject, Algorithm::Ed25519)
                .map_err(|_| Error::Chain)?;
            if signer != Some(expected) {
                return Err(Error::Chain);
            }
            parent.constrain(&grant)?;
        }
        grants.push(grant);
    }
    Ok((biscuit, grants))
}

#[derive(Clone, Debug)]
pub struct Request {
    url: Url,
    method: Method,
}

impl Request {
    pub fn parse(method: Method, url: &str) -> Result<Self> {
        if url.len() > 2048
            || url
                .bytes()
                .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'\\' | b'%'))
        {
            return Err(Error::Scope);
        }
        Self::from_url(method, Url::parse(url).map_err(|_| Error::Scope)?)
    }

    fn from_url(method: Method, url: Url) -> Result<Self> {
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || !matches!(url.host(), Some(Host::Domain(_)))
            || url.fragment().is_some()
            || url.query().is_some()
            || !valid_path(url.path())
        {
            return Err(Error::Scope);
        }
        host_scope(url.host_str().ok_or(Error::Scope)?)?;
        Ok(Self { url, method })
    }

    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn method(&self) -> Method {
        self.method
    }

    /// Candidate only. Obtain fresh DNS answers and proof; call authorize again.
    pub fn redirect(&self, status: u16, location: &str) -> Result<Self> {
        if !matches!(status, 301 | 302 | 303 | 307 | 308)
            || (self.method != Method::Get && !matches!(status, 307 | 308))
            || location.len() > 2048
            || location
                .bytes()
                .any(|b| b.is_ascii_control() || matches!(b, b' ' | b'\\' | b'%'))
        {
            return Err(Error::Redirect);
        }
        Self::from_url(
            self.method,
            self.url.join(location).map_err(|_| Error::Redirect)?,
        )
    }
}

fn public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(matches!(a, 0 | 10 | 127 | 224..=255)
        || matches!(
            (a, b, c),
            (100, 64..=127, _)
                | (169, 254, _)
                | (172, 16..=31, _)
                | (192, 0, 0 | 2)
                | (192, 88, 99)
                | (192, 168, _)
                | (198, 18 | 19, _)
                | (198, 51, 100)
                | (203, 0, 113)
        ))
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => public_ipv4(ip),
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            // Fail closed on mapped, local, multicast, transition and special ranges.
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && a != 0x3fff
                && !(a == 0x2001 && (b < 0x0200 || b == 0x0db8))
        }
    }
}

fn token_hash(token: &[u8]) -> [u8; 32] {
    Sha256::digest(token).into()
}

fn message(chain_id: &[u8; 32], r: &Request, issued: u64, nonce: &[u8; 16]) -> Vec<u8> {
    let mut out = b"capability/request-proof/v1\0".to_vec();
    out.extend(chain_id);
    out.extend(issued.to_be_bytes());
    out.extend(nonce);
    out.extend(r.method.name().as_bytes());
    out.push(0);
    out.extend(r.url.as_str().as_bytes());
    out
}

/// DPoP-style binding, not an RFC 9449 JWT or hardened wire protocol. Nonces
/// must be unique per sender; replay state is process-local to this prototype.
pub struct Proof {
    issued: u64,
    nonce: [u8; 16],
    signature: Signature,
}

impl Proof {
    pub fn sign(
        sender: &SigningKey,
        token: &[u8],
        request: &Request,
        issued: u64,
        nonce: [u8; 16],
    ) -> Self {
        let signature = sender.sign(&message(&token_hash(token), request, issued, &nonce));
        Self {
            issued,
            nonce,
            signature,
        }
    }
}

#[derive(Debug)]
pub struct Permit<'a> {
    chain_id: [u8; 32],
    request: &'a Request,
    addrs: Vec<IpAddr>,
}

impl Permit<'_> {
    pub fn request(&self) -> &Request {
        self.request
    }
    pub fn chain_id(&self) -> [u8; 32] {
        self.chain_id
    }
    /// A transport must dial only one of these addresses and still verify TLS
    /// against the original request hostname; it must not resolve again.
    pub fn pinned_addresses(&self) -> &[IpAddr] {
        &self.addrs
    }
}

pub struct Verifier {
    root: PublicKey,
    epoch: u64,
    revoked: HashSet<Vec<u8>>,
    replay: HashMap<([u8; 32], [u8; 16]), u64>,
    now: u64,
}

impl Verifier {
    pub fn new(root: PublicKey, epoch: u64) -> Self {
        Self {
            root,
            epoch,
            revoked: HashSet::new(),
            replay: HashMap::new(),
            now: 0,
        }
    }

    pub fn revoke(&mut self, block: Vec<u8>) {
        self.revoked.insert(block);
    }

    /// Model the production DNS/connection boundary without dialing it. The input
    /// must be the full resolver answer; mixed public/private responses fail closed.
    pub fn authorize<'a>(
        &mut self,
        token: &[u8],
        proof: &Proof,
        req: &'a Request,
        dns: &[IpAddr],
        now: u64,
    ) -> Result<Permit<'a>> {
        if dns.is_empty() || dns.len() > 32 || !dns.iter().copied().all(public_ip) {
            return Err(Error::Address);
        }
        let (biscuit, grants) = decode(self.root, token)?;
        if biscuit
            .revocation_identifiers()
            .iter()
            .any(|id| self.revoked.contains(id))
        {
            return Err(Error::Revoked);
        }
        let host = req.url.host_str().ok_or(Error::Scope)?;
        for g in &grants {
            if g.epoch != self.epoch {
                return Err(Error::Revoked);
            }
            if now >= g.expires {
                return Err(Error::Expired);
            }
            if g.method != req.method
                || !host_allows(&g.host, host)?
                || !path_allows(&g.path_prefix, req.url.path())
            {
                return Err(Error::Scope);
            }
        }
        let holder = grants.last().ok_or(Error::Chain)?.subject;
        if now < self.now || proof.issued > now || now - proof.issued >= PROOF_TTL {
            return Err(Error::Proof);
        }
        let chain_id = token_hash(token);
        let pk = VerifyingKey::from_bytes(&holder).map_err(|_| Error::Proof)?;
        pk.verify_strict(
            &message(&chain_id, req, proof.issued, &proof.nonce),
            &proof.signature,
        )
        .map_err(|_| Error::Proof)?;
        if now != self.now {
            self.now = now;
            self.replay
                .retain(|_, t| now.saturating_sub(*t) < PROOF_TTL);
        }
        let id = (holder, proof.nonce);
        if self.replay.contains_key(&id) {
            return Err(Error::Replay);
        }
        if self.replay.len() >= MAX_REPLAYS {
            return Err(Error::Capacity);
        }
        self.replay.insert(id, proof.issued);
        Ok(Permit {
            chain_id,
            request: req,
            addrs: dns.to_vec(),
        })
    }
}
