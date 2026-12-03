use super::{Error, Expr, MAX_DATA, MAX_LITERAL_DATA, MAX_STEPS, Policy, data_cost};
use craton_verify::{StructuralLimits, StructuralNode, StructuralPrechecker};
use serde_json::Value;
use std::cell::RefCell;

// Keep the original depth contract: the root had depth zero.
const MAX_DEPTH: usize = 41;
const ENDORSE: u64 = 1;
const EMIT: u64 = 2;

// Every parent reserves consecutive slots for its immediate children. A
// shared identity array lets nodes name those slots without a second arena.
static INDICES: [usize; MAX_STEPS as usize] = {
    let mut arr = [0; MAX_STEPS as usize];
    let mut i = 0;
    while i < arr.len() {
        arr[i] = i;
        i += 1;
    }
    arr
};

#[derive(Default)]
struct Scratch {
    nodes: Vec<StructuralNode<'static>>,
    verifier: StructuralPrechecker,
}

thread_local! {
    static SCRATCH: RefCell<Scratch> = RefCell::default();
}

/// Check JSON-specific lexical scope and capability IDs, then certify depth,
/// arity, effect classes, binding ceiling and expanded plan fuel in Craton.
/// Both branches and even an empty map's body are checked. Fuel is a VM step
/// bound, not a native CPU time estimate.
pub fn precheck(plan: &Expr, input_count: usize, policy: &Policy) -> Result<u32, Error> {
    SCRATCH.with_borrow_mut(|scratch| scratch.check(plan, input_count, policy))
}

impl Scratch {
    fn check(&mut self, plan: &Expr, input_count: usize, policy: &Policy) -> Result<u32, Error> {
        self.nodes.clear();
        self.nodes.push(StructuralNode {
            fuel: 1,
            ..StructuralNode::default()
        });
        let mut lower = Lower {
            nodes: &mut self.nodes,
            input_count,
            policy,
            literals: MAX_LITERAL_DATA,
        };
        lower.push(0, plan, 0, 1, 1)?;
        let limits = StructuralLimits {
            max_nodes: MAX_STEPS as usize,
            max_depth: MAX_DEPTH,
            max_arity: MAX_STEPS as usize - 1,
            max_bindings: MAX_DEPTH,
            max_fuel: u64::from(MAX_STEPS),
            allowed_effects: (if policy.endorsements.is_empty() {
                0
            } else {
                ENDORSE
            }) | (if policy.sinks.is_empty() { 0 } else { EMIT }),
        };
        let summary = self
            .verifier
            .check(&self.nodes, 0, limits)
            .map_err(|_| Error::Budget)?;
        Ok(summary.fuel as u32)
    }
}

struct Lower<'a> {
    nodes: &'a mut Vec<StructuralNode<'static>>,
    input_count: usize,
    policy: &'a Policy,
    literals: usize,
}

impl Lower<'_> {
    #[inline]
    fn literal(&mut self, value: &Value) -> Result<(), Error> {
        // Same budget as data_cost, with a single subtraction for scalar text.
        if let Value::String(s) = value {
            let cost = s
                .len()
                .checked_add(32)
                .filter(|&n| n <= MAX_DATA)
                .ok_or(Error::Budget)?;
            self.literals = self.literals.checked_sub(cost).ok_or(Error::Budget)?;
            return Ok(());
        }
        let before = self.literals;
        data_cost(value, &mut self.literals, 0)?;
        if before - self.literals <= MAX_DATA {
            Ok(())
        } else {
            Err(Error::Budget)
        }
    }

    fn push(
        &mut self,
        index: usize,
        expr: &Expr,
        scope: usize,
        depth: usize,
        fuel: u64,
    ) -> Result<(), Error> {
        // Bound lowering itself before allocating or recursing. Craton
        // separately checks the completed arena.
        if depth > MAX_DEPTH || fuel > u64::from(MAX_STEPS) {
            return Err(Error::Budget);
        }
        // Parent reservation initializes each leaf with its inherited fuel.
        match expr {
            Expr::Literal(v) => return self.literal(v),
            Expr::Input(i) => {
                return if *i < self.input_count {
                    Ok(())
                } else {
                    Err(Error::Binding)
                };
            }
            Expr::Local(i) => {
                return if *i < scope {
                    Ok(())
                } else {
                    Err(Error::Binding)
                };
            }
            _ => {}
        }
        let (children, arity, bindings, effects) = match expr {
            Expr::Literal(_) | Expr::Input(_) | Expr::Local(_) => (0, 0, 0, 0),
            Expr::Concat(parts) => (parts.len(), parts.len(), 0, 0),
            Expr::Let(..) => (2, 2, 1, 0),
            Expr::Map { limit, .. } => (2, usize::from(*limit), 1, 0),
            Expr::If(..) => (3, 3, 0, 0),
            Expr::Index(..) => (2, 2, 0, 0),
            Expr::Emit { .. } => (2, 2, 0, EMIT),
            Expr::Endorse(..) => (1, 1, 0, ENDORSE),
            Expr::Format(_)
            | Expr::Parse(_)
            | Expr::Serialize(_)
            | Expr::Base64(_)
            | Expr::Slice(..)
            | Expr::Hide(_)
            | Expr::Reveal(..) => (1, 1, 0, 0),
        };
        let start = self.nodes.len();
        let end = start
            .checked_add(children)
            .filter(|&n| n <= INDICES.len())
            .ok_or(Error::Budget)?;
        self.nodes.resize(
            end,
            StructuralNode {
                fuel,
                ..StructuralNode::default()
            },
        );
        self.nodes[index] = StructuralNode {
            children: &INDICES[start..end],
            fuel,
            arity,
            bindings,
            effects,
        };
        let child = |this: &mut Self, offset, expr, scope, fuel| {
            this.push(start + offset, expr, scope, depth + 1, fuel)
        };
        match expr {
            Expr::Literal(_) | Expr::Input(_) | Expr::Local(_) => unreachable!(),
            Expr::Let(a, b) => {
                child(self, 0, a, scope, fuel)?;
                child(self, 1, b, scope + 1, fuel)?;
            }
            Expr::Concat(parts) => {
                for (offset, part) in parts.iter().enumerate() {
                    if let Expr::Literal(value) = part {
                        if depth == MAX_DEPTH {
                            return Err(Error::Budget);
                        }
                        self.literal(value)?;
                    } else {
                        child(self, offset, part, scope, fuel)?;
                    }
                }
            }
            Expr::Format(a)
            | Expr::Parse(a)
            | Expr::Serialize(a)
            | Expr::Base64(a)
            | Expr::Slice(a, _)
            | Expr::Hide(a)
            | Expr::Reveal(a, _) => child(self, 0, a, scope, fuel)?,
            Expr::Index(a, b) => {
                child(self, 0, a, scope, fuel)?;
                child(self, 1, b, scope, fuel)?;
            }
            Expr::If(c, a, b) => {
                child(self, 0, c, scope, fuel)?;
                child(self, 1, a, scope, fuel)?;
                child(self, 2, b, scope, fuel)?;
            }
            Expr::Map { list, limit, body } => {
                child(self, 0, list, scope, fuel)?;
                // Weight each body occurrence by its enclosing loop bounds,
                // without expanding the arena or trusting the input list size.
                let body_fuel = fuel
                    .checked_mul(u64::from((*limit).max(1)))
                    .ok_or(Error::Budget)?;
                self.nodes[start + 1].fuel = body_fuel;
                child(self, 1, body, scope + 1, body_fuel)?;
            }
            Expr::Endorse(id, a) => {
                if !self.policy.endorsements.contains_key(id) {
                    return Err(Error::Capability);
                }
                child(self, 0, a, scope, fuel)?;
            }
            Expr::Emit {
                sink,
                destination,
                payload,
            } => {
                if !self.policy.sinks.contains_key(sink) {
                    return Err(Error::Capability);
                }
                child(self, 0, destination, scope, fuel)?;
                child(self, 1, payload, scope, fuel)?;
            }
        }
        Ok(())
    }
}
