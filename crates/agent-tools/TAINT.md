# Typed Code Mode

`taint::Expr` is a bounded plan, distinct from an arbitrary JavaScript snippet.
`CodeModeRunner::execute_typed_plan` checks lexical references, worst-case plan
steps, and mounted routes before dispatching any effect. Host-supplied
confidentiality requirements and integrity bits propagate through expressions
and control flow. Route bindings, reader clearances, and exact endorsements
are supplied by the host, never by the plan. A route must constrain the actual
audience; do not bind it to a generic destination selected inside the payload.

Keep protected inputs and their derived outputs inside this path. If an LLM
sees labeled data before generating a plan, attach the resulting plan's
provenance at admission. Likewise, keep runner responses in the trusted host;
relabel responses before reusing them. Do not copy untracked JavaScript or
model output into a trusted literal. The interpreter does not protect timing,
completion, shared-resource, or other side channels. Effect admission is
all-or-nothing, not a transaction over already dispatched tool calls.

The enforcement path uses an inline mask for all 64 reader compartments and
an integrity bit. Trusted callers
can request a separate process-local causal trace. Trace collection is not
included in the enforcement CPU gate. This is not a Vault token verifier, scrubber,
or transport policy, and does not replace host authorization.

`evaluate_with_trace` returns source-slot dependencies, not a cryptographic audit
log. For a reproducible CPU/precheck check on Linux, choose an available core:

~~~sh
CARGO_INCREMENTAL=0 taskset -c 2 cargo test --release --locked -j 1 -p agent-tools --lib release_gates -- --ignored --nocapture
~~~

The release check measures the 16-record JSON plan and a 4,096-node JSON AST.
The JSON adapter checks exact lexical references, capability IDs, and literal
size. The structural verifier checks the resulting arena’s node count,
depth, arity, effect classes, binding ceiling, and fuel. Map bodies carry the
product of enclosing loop bounds without expanding the arena. The benchmark
is not a model utility, Vault egress, or live transport measurement.

The standalone checker has no additional dependencies. A trusted host can
implement `StructuralPrechecker` and call `execute_typed_plan_with_prechecker`;
JSON validation and dynamic sink enforcement remain in the library.
