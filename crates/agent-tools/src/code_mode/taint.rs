//! Bounded structural information-flow control for typed Code Mode plans.
//!
//! The host binds input labels before execution. Use this interpreter for all
//! transformations between labeled inputs and protected sinks; JSON produced
//! by an untracked runtime is not proof of its provenance. Success, timing,
//! and resource-use side channels are outside the explicit-flow/PC guarantee.
//! Keep high-data evaluations and tool responses inside their trusted host.

use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, ops::Range};

use base64::{Engine, engine::general_purpose::STANDARD};
use craton_verify::{PolicySink, TaintWord};
use serde_json::Value;

pub type NodeId = u32;
pub type OriginId = u32;
pub type SinkId = u16;

/// Exact mounted destination, supplied only by the trusted host.
pub struct Route {
    pub namespace: String,
    pub method: String,
}

pub type Routes = BTreeMap<SinkId, BTreeMap<String, Route>>;

/// Requirements keyed by owner-reader policy. A bit in a sink's clearance
/// means every reader in that audience satisfies the corresponding policy.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct OwnerReaderSet(pub u64);

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Integrity {
    #[default]
    Trusted,
    Untrusted(OriginId),
}

#[derive(Clone, Copy, Default, Debug)]
pub struct Label {
    pub conf: OwnerReaderSet,
    pub integ: Integrity,
}

// Craton has 32 secrecy compartments per word. Two lanes retain all 64
// host reader bits, without aliasing or truncating the upper compartments.
// This adapter interprets JSON; Craton owns the label lattice and sink check.
#[derive(Clone, Copy)]
struct Tag {
    low: TaintWord,
    high: TaintWord,
}

impl From<Label> for Tag {
    fn from(label: Label) -> Self {
        let readers = label.conf.0;
        let integrity = if label.integ == Integrity::Trusted {
            u32::MAX
        } else {
            0
        };
        Self {
            low: TaintWord::new(readers as u32, integrity),
            high: TaintWord::new((readers >> 32) as u32, u32::MAX),
        }
    }
}

impl Tag {
    const PUBLIC: Self = Self {
        low: TaintWord::PUBLIC_TRUSTED,
        high: TaintWord::PUBLIC_TRUSTED,
    };

    #[inline]
    fn join(self, other: Self) -> Self {
        Self {
            low: self.low.combine(other.low),
            high: self.high.combine(other.high),
        }
    }

    #[inline]
    fn visible_to(self, audience: OwnerReaderSet) -> bool {
        PolicySink::new(audience.0 as u32, 0).allows(self.low)
            && PolicySink::new((audience.0 >> 32) as u32, 0).allows(self.high)
    }

    #[inline]
    fn trusted(self) -> bool {
        PolicySink::new(u32::MAX, u32::MAX).allows(self.low)
    }

    fn endorsed(self) -> Self {
        Self {
            low: TaintWord::new(self.low.secrecy(), u32::MAX),
            ..self
        }
    }
}

pub struct Input {
    pub value: Value,
    pub label: Label,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Schema {
    Text { max_bytes: usize },
    Integer { min: i64, max: i64 },
    Object,
}

impl Schema {
    fn accepts(self, v: &Value) -> bool {
        match self {
            Self::Text { max_bytes } => v.as_str().is_some_and(|s| s.len() <= max_bytes),
            Self::Integer { min, max } => v.as_i64().is_some_and(|n| (min..=max).contains(&n)),
            Self::Object => v.is_object(),
        }
    }
}

/// Only the trusted host endows these rules. Shape validation alone grants no integrity.
pub struct Endorsement {
    pub schema: Schema,
    pub approved: Value,
}

pub struct Sink {
    /// Concrete destination -> clearance for the entire audience at that destination.
    pub audiences: BTreeMap<String, OwnerReaderSet>,
    pub trusted_payload: bool,
}

#[derive(Default)]
pub struct Policy {
    pub sinks: BTreeMap<SinkId, Sink>,
    pub endorsements: BTreeMap<u16, Endorsement>,
}

type Term = Box<Expr>;

/// Untrusted, structurally checked plan. Labels and authority are host-owned.
#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Expr {
    Literal(Value),
    Input(usize),
    Local(usize), // de Bruijn offset, zero = nearest binder
    Let(Term, Term),
    Concat(Vec<Expr>),
    Format(Term),
    Parse(Term),
    Serialize(Term),
    Base64(Term),
    Index(Term, Term),
    Slice(Term, Range<usize>),
    If(Term, Term, Term),
    Map {
        list: Term,
        limit: u16,
        body: Term,
    },
    Hide(Term),
    Reveal(Term, Schema),
    Endorse(u16, Term),
    Emit {
        sink: SinkId,
        destination: Term,
        payload: Term,
    },
}

const MAX_STEPS: u32 = 4096;
const MAX_AST_DEPTH: usize = 40;
const MAX_DATA_DEPTH: usize = 32;
const MAX_DATA: usize = 64 * 1024;
const MAX_LITERAL_DATA: usize = 256 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Budget,
    Binding,
    Type,
    Bounds,
    Capability,
    Confidentiality,
    Integrity,
    Endorsement,
}

fn data_cost(value: &Value, left: &mut usize, depth: usize) -> Result<(), Error> {
    fn charge(left: &mut usize, n: usize) -> Result<(), Error> {
        *left = left.checked_sub(n).ok_or(Error::Budget)?;
        Ok(())
    }
    if depth > MAX_DATA_DEPTH {
        return Err(Error::Budget);
    }
    charge(left, 32)?;
    match value {
        Value::String(s) => charge(left, s.len())?,
        Value::Array(values) => {
            for v in values {
                data_cost(v, left, depth + 1)?;
            }
        }
        Value::Object(values) => {
            for (k, v) in values {
                charge(left, k.len())?;
                data_cost(v, left, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn bounded(value: &Value) -> Result<(), Error> {
    let mut left = MAX_DATA;
    data_cost(value, &mut left, 0)
}

/// Lexical scope, capability references and worst-case VM step bound.
/// Both branches are counted. The bound is not a native CPU time estimate.
pub fn precheck(plan: &Expr, input_count: usize, policy: &Policy) -> Result<u32, Error> {
    struct Budget {
        steps: u32,
        literals: usize,
    }
    fn walk(
        expr: &Expr,
        inputs: usize,
        policy: &Policy,
        scope: usize,
        depth: usize,
        left: &mut Budget,
    ) -> Result<(), Error> {
        fn charge(left: &mut u32, cost: u32) -> Result<(), Error> {
            *left = left.checked_sub(cost).ok_or(Error::Budget)?;
            Ok(())
        }
        charge(&mut left.steps, 1)?;
        if depth > MAX_AST_DEPTH {
            return Err(Error::Budget);
        }
        let next = |node: &Expr, scope, left: &mut Budget| {
            walk(node, inputs, policy, scope, depth + 1, left)
        };
        match expr {
            Expr::Literal(v) => {
                let before = left.literals;
                data_cost(v, &mut left.literals, 0)?;
                if before - left.literals > MAX_DATA {
                    return Err(Error::Budget);
                }
            }
            Expr::Input(i) if *i >= inputs => return Err(Error::Binding),
            Expr::Local(i) if *i >= scope => return Err(Error::Binding),
            Expr::Let(a, b) => {
                next(a, scope, left)?;
                next(b, scope + 1, left)?;
            }
            Expr::Concat(parts) => {
                for part in parts {
                    next(part, scope, left)?;
                }
            }
            Expr::Format(a)
            | Expr::Parse(a)
            | Expr::Serialize(a)
            | Expr::Base64(a)
            | Expr::Slice(a, _)
            | Expr::Hide(a)
            | Expr::Reveal(a, _) => next(a, scope, left)?,
            Expr::Index(a, b) => {
                next(a, scope, left)?;
                next(b, scope, left)?;
            }
            Expr::If(c, a, b) => {
                next(c, scope, left)?;
                next(a, scope, left)?;
                next(b, scope, left)?;
            }
            Expr::Map { list, limit, body } => {
                next(list, scope, left)?;
                let before_body = left.steps;
                next(body, scope + 1, left)?;
                let repeated =
                    (before_body - left.steps).saturating_mul(u32::from(limit.saturating_sub(1)));
                charge(&mut left.steps, repeated)?;
            }
            Expr::Endorse(id, a) => {
                if !policy.endorsements.contains_key(id) {
                    return Err(Error::Capability);
                }
                next(a, scope, left)?;
            }
            Expr::Emit {
                sink,
                destination,
                payload,
            } => {
                if !policy.sinks.contains_key(sink) {
                    return Err(Error::Capability);
                }
                next(destination, scope, left)?;
                next(payload, scope, left)?;
            }
            Expr::Input(_) | Expr::Local(_) => {}
        }
        Ok(())
    }
    let mut budget = Budget {
        steps: MAX_STEPS,
        literals: MAX_LITERAL_DATA,
    };
    walk(plan, input_count, policy, 0, 0, &mut budget)?;
    Ok(MAX_STEPS - budget.steps)
}

#[derive(Clone)]
enum Data {
    Json(Value),
    Handle(usize),
}

#[derive(Clone)]
struct TrackedVal {
    val: Data,
    label: Tag,
    prov: NodeId,
}

impl TrackedVal {
    fn json(&self) -> Result<&Value, Error> {
        match &self.val {
            Data::Json(v) => Ok(v),
            Data::Handle(_) => Err(Error::Type),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Literal,
    Input(usize),
    Transform,
    Control,
    Hide,
    Reveal,
    Endorse,
    Emit,
}

#[derive(Debug)]
pub struct Intent {
    pub sink: SinkId,
    pub destination: String,
    pub payload: Value,
    pub provenance: Option<NodeId>,
}

/// Intents commit atomically after evaluation. Timing and success/abort channels
/// are out of scope; callers must not offer high-data evaluation as a public oracle.
#[derive(Debug)]
pub struct Run {
    pub intents: Vec<Intent>,
    nodes: Vec<(Operation, Range<u32>)>,
    edges: Vec<NodeId>,
}

impl Run {
    pub fn provenance(&self, id: NodeId) -> Option<(Operation, &[NodeId])> {
        let (op, r) = self.nodes.get(id as usize)?;
        Some((*op, self.edges.get(r.start as usize..r.end as usize)?))
    }
}

struct Vm<'a, const TRACK: bool, const TRACE: bool> {
    inputs: &'a [Input],
    policy: &'a Policy,
    locals: Vec<TrackedVal>,
    hidden: Vec<TrackedVal>,
    run: Run,
    fuel: u32,
    output_left: usize,
}

type Pc = (Tag, Option<NodeId>);
const ROOT_PC: Pc = (Tag::PUBLIC, None);

impl<const TRACK: bool, const TRACE: bool> Vm<'_, TRACK, TRACE> {
    fn value(
        &mut self,
        val: Data,
        label: Tag,
        op: Operation,
        pc: Pc,
        deps: &[NodeId],
    ) -> TrackedVal {
        let prov = if TRACE {
            let start = self.run.edges.len() as u32;
            self.run.edges.extend_from_slice(deps);
            self.run.edges.extend(pc.1);
            let prov = self.run.nodes.len() as u32;
            self.run
                .nodes
                .push((op, start..self.run.edges.len() as u32));
            prov
        } else {
            0
        };
        TrackedVal {
            val,
            label: if TRACK { label.join(pc.0) } else { Tag::PUBLIC },
            prov,
        }
    }

    fn under(&mut self, pc: Pc, v: &TrackedVal) -> Pc {
        if !TRACK {
            return ROOT_PC;
        }
        let v = self.value(
            Data::Json(Value::Null),
            v.label,
            Operation::Control,
            pc,
            &[v.prov],
        );
        (v.label, TRACE.then_some(v.prov))
    }

    fn eval(&mut self, expr: &Expr, pc: Pc) -> Result<TrackedVal, Error> {
        use Operation as Op;
        self.fuel = self.fuel.checked_sub(1).ok_or(Error::Budget)?;
        let (val, label, dep) = match expr {
            Expr::Literal(v) => {
                return Ok(self.value(Data::Json(v.clone()), Tag::PUBLIC, Op::Literal, pc, &[]));
            }
            Expr::Input(i) => {
                let input = self.inputs.get(*i).ok_or(Error::Binding)?;
                return Ok(self.value(
                    Data::Json(input.value.clone()),
                    input.label.into(),
                    Op::Input(*i),
                    pc,
                    &[],
                ));
            }
            Expr::Local(i) => {
                // Composition/effect boundaries apply the active PC.
                let i = self.locals.len().checked_sub(i + 1).ok_or(Error::Binding)?;
                return Ok(self.locals[i].clone());
            }
            Expr::Let(a, b) => {
                let v = self.eval(a, pc)?;
                self.locals.push(v);
                let r = self.eval(b, pc);
                self.locals.pop();
                return r;
            }
            Expr::Concat(parts) => {
                let mut out = String::new();
                let mut label = Tag::PUBLIC;
                let mut deps = Vec::new();
                for part in parts {
                    let v = self.eval(part, pc)?;
                    let s = v.json()?.as_str().ok_or(Error::Type)?;
                    if out.len() + s.len() > MAX_DATA - 32 {
                        return Err(Error::Budget);
                    }
                    out.push_str(s);
                    if TRACK {
                        label = label.join(v.label);
                        if TRACE {
                            deps.push(v.prov);
                        }
                    }
                }
                return Ok(self.value(
                    Data::Json(Value::String(out)),
                    label,
                    Op::Transform,
                    pc,
                    &deps,
                ));
            }
            Expr::Format(a)
            | Expr::Parse(a)
            | Expr::Serialize(a)
            | Expr::Base64(a)
            | Expr::Slice(a, _) => {
                let a = self.eval(a, pc)?;
                let j = a.json()?;
                let text = || j.as_str().ok_or(Error::Type);
                let result = match expr {
                    Expr::Format(_) => Value::String(match j {
                        Value::String(s) => s.clone(),
                        _ => j.to_string(),
                    }),
                    Expr::Parse(_) => serde_json::from_str(text()?).map_err(|_| Error::Type)?,
                    Expr::Serialize(_) => Value::String(j.to_string()),
                    Expr::Base64(_) => Value::String(STANDARD.encode(text()?)),
                    Expr::Slice(_, range) => match j {
                        Value::String(s) => {
                            Value::String(s.get(range.clone()).ok_or(Error::Bounds)?.to_owned())
                        }
                        Value::Array(xs) => {
                            Value::Array(xs.get(range.clone()).ok_or(Error::Bounds)?.to_vec())
                        }
                        _ => return Err(Error::Type),
                    },
                    _ => unreachable!(),
                };
                bounded(&result)?;
                (Data::Json(result), a.label, a.prov)
            }
            Expr::Index(a, b) => {
                let a = self.eval(a, pc)?;
                let b = self.eval(b, pc)?;
                let j = a.json()?;
                let out = match b.json()? {
                    Value::String(s) => j.get(s),
                    Value::Number(n) => n
                        .as_u64()
                        .and_then(|i| usize::try_from(i).ok())
                        .and_then(|i| j.get(i)),
                    _ => return Err(Error::Type),
                }
                .ok_or(Error::Bounds)?
                .clone();
                return Ok(self.value(
                    Data::Json(out),
                    a.label.join(b.label),
                    Op::Transform,
                    pc,
                    &[a.prov, b.prov],
                ));
            }
            Expr::If(c, a, b) => {
                let c = self.eval(c, pc)?;
                let branch_pc = self.under(pc, &c);
                let v = self.eval(
                    if c.json()?.as_bool().ok_or(Error::Type)? {
                        a
                    } else {
                        b
                    },
                    branch_pc,
                )?;
                return Ok(self.value(v.val, v.label, Op::Control, branch_pc, &[v.prov]));
            }
            Expr::Map { list, limit, body } => {
                let list = self.eval(list, pc)?;
                let items = list.json()?.as_array().ok_or(Error::Type)?;
                if items.len() > usize::from(*limit) {
                    return Err(Error::Budget);
                }
                let loop_pc = self.under(pc, &list);
                let mut label = list.label;
                let mut deps = Vec::new();
                let mut out = Vec::with_capacity(items.len());
                let mut left = MAX_DATA - 32;
                for item in items {
                    let item = self.value(
                        Data::Json(item.clone()),
                        list.label,
                        Op::Transform,
                        loop_pc,
                        &[list.prov],
                    );
                    self.locals.push(item);
                    let v = self.eval(body, loop_pc);
                    self.locals.pop();
                    let v = v?;
                    if TRACK {
                        label = label.join(v.label);
                        if TRACE {
                            deps.push(v.prov);
                        }
                    }
                    match v.val {
                        Data::Json(j) => {
                            data_cost(&j, &mut left, 1)?;
                            out.push(j);
                        }
                        Data::Handle(_) => return Err(Error::Type),
                    }
                }
                if TRACE {
                    deps.push(list.prov);
                }
                return Ok(self.value(
                    Data::Json(Value::Array(out)),
                    label,
                    Op::Transform,
                    loop_pc,
                    &deps,
                ));
            }
            Expr::Hide(a) => {
                let a = self.eval(a, pc)?;
                a.json()?;
                let id = self.hidden.len();
                let (label, prov) = (a.label, a.prov);
                self.hidden.push(a);
                return Ok(self.value(Data::Handle(id), label, Op::Hide, pc, &[prov]));
            }
            Expr::Reveal(a, schema) => {
                let a = self.eval(a, pc)?;
                let Data::Handle(id) = a.val else {
                    return Err(Error::Type);
                };
                let hidden = &self.hidden[id];
                if !schema.accepts(hidden.json()?) {
                    return Err(Error::Type);
                }
                return Ok(self.value(
                    hidden.val.clone(),
                    hidden.label.join(a.label),
                    Op::Reveal,
                    pc,
                    &[hidden.prov, a.prov],
                ));
            }
            Expr::Endorse(id, a) => {
                let a = self.eval(a, pc)?;
                let rule = self.policy.endorsements.get(id).ok_or(Error::Capability)?;
                let j = a.json()?;
                if !rule.schema.accepts(j) || *j != rule.approved {
                    return Err(Error::Endorsement);
                }
                let label = a.label.endorsed();
                return Ok(self.value(a.val, label, Op::Endorse, pc, &[a.prov]));
            }
            Expr::Emit {
                sink,
                destination,
                payload,
            } => {
                let cap = self.policy.sinks.get(sink).ok_or(Error::Capability)?;
                let dest = self.eval(destination, pc)?;
                let body = self.eval(payload, pc)?;
                let destination = dest.json()?.as_str().ok_or(Error::Type)?;
                let clearance = cap.audiences.get(destination).ok_or(Error::Capability)?;
                let label = dest.label.join(body.label).join(pc.0);
                if TRACK {
                    if !label.visible_to(*clearance) {
                        return Err(Error::Confidentiality);
                    }
                    if !dest.label.join(pc.0).trusted()
                        || (cap.trusted_payload && !body.label.join(pc.0).trusted())
                    {
                        return Err(Error::Integrity);
                    }
                }
                let payload = body.json()?;
                data_cost(payload, &mut self.output_left, 0)?;
                self.output_left = self
                    .output_left
                    .checked_sub(destination.len())
                    .ok_or(Error::Budget)?;
                let destination = destination.to_owned();
                let payload = payload.clone();
                let node = self.value(
                    Data::Json(Value::Null),
                    label,
                    Op::Emit,
                    pc,
                    &[dest.prov, body.prov],
                );
                self.run.intents.push(Intent {
                    sink: *sink,
                    destination,
                    payload,
                    provenance: TRACE.then_some(node.prov),
                });
                return Ok(node);
            }
        };
        Ok(self.value(val, label, Op::Transform, pc, &[dep]))
    }
}

fn simulate<const TRACK: bool, const TRACE: bool>(
    plan: &Expr,
    inputs: &[Input],
    policy: &Policy,
    plan_label: Label,
) -> Result<Run, Error> {
    let fuel = precheck(plan, inputs.len(), policy)?;
    let mut left = MAX_DATA;
    for input in inputs {
        data_cost(&input.value, &mut left, 0)?;
    }
    let mut vm = Vm::<TRACK, TRACE> {
        inputs,
        policy,
        locals: Vec::new(),
        hidden: Vec::new(),
        run: Run {
            intents: Vec::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
        },
        fuel,
        output_left: MAX_LITERAL_DATA,
    };
    vm.eval(plan, (plan_label.into(), None))?;
    Ok(vm.run)
}

/// Evaluate a bounded, host-authorized AST and stage its effects. This does not
/// intercept arbitrary JavaScript or reconstruct provenance of text seen by an LLM.
pub fn evaluate(plan: &Expr, inputs: &[Input], policy: &Policy) -> Result<Run, Error> {
    evaluate_labeled(plan, inputs, policy, Label::default())
}

/// Also attach the host-known provenance of the plan itself. A plan synthesized
/// from protected text inherits those restrictions, including on its literals.
pub fn evaluate_labeled(
    plan: &Expr,
    inputs: &[Input],
    policy: &Policy,
    plan_label: Label,
) -> Result<Run, Error> {
    simulate::<true, false>(plan, inputs, policy, plan_label)
}

/// The same enforcement error semantics plus a process-local causal trace for trusted audit code.
/// Keep trace output in the authorization domain of the underlying input data.
pub fn evaluate_with_trace(plan: &Expr, inputs: &[Input], policy: &Policy) -> Result<Run, Error> {
    simulate::<true, true>(plan, inputs, policy, Label::default())
}

#[cfg(test)]
mod checks;
