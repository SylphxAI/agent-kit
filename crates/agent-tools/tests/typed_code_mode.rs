use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use agent_tools::code_mode::{CodeModeRunner, FnNamespaceHandler, ToolRegistry, taint::*};
use serde_json::{Value, json};

fn emit(destination: &str, payload: Expr) -> Expr {
    Expr::Emit {
        sink: 0,
        destination: Box::new(Expr::Literal(json!(destination))),
        payload: Box::new(payload),
    }
}

#[tokio::test]
async fn only_complete_authorized_plans_reach_mounted_handlers() {
    let records = Arc::new(Mutex::new(Vec::<Value>::new()));
    let handler = FnNamespaceHandler::new("catalog", &["show"], {
        let records = Arc::clone(&records);
        move |_, value| {
            let records = Arc::clone(&records);
            async move {
                records.lock().unwrap().push(value);
                Ok(Value::Null)
            }
        }
    });
    let runner = CodeModeRunner::new(
        ToolRegistry::new()
            .with_namespace(Arc::new(handler))
            .into_dispatcher(),
    );
    let policy = Policy {
        sinks: BTreeMap::from([(
            0,
            Sink {
                audiences: BTreeMap::from([
                    ("member".into(), OwnerReaderSet(1)),
                    ("guest".into(), OwnerReaderSet(0)),
                    ("unmounted".into(), OwnerReaderSet(1)),
                ]),
                trusted_payload: false,
            },
        )]),
        endorsements: BTreeMap::new(),
    };
    let routes = BTreeMap::from([(
        0,
        BTreeMap::from([
            (
                "member".into(),
                Route {
                    namespace: "catalog".into(),
                    method: "show".into(),
                },
            ),
            (
                "guest".into(),
                Route {
                    namespace: "catalog".into(),
                    method: "show".into(),
                },
            ),
        ]),
    )]);
    let inputs = [Input {
        value: json!("internal catalog"),
        label: Label {
            conf: OwnerReaderSet(1),
            integ: Integrity::Trusted,
        },
    }];
    for (destination, failure) in [
        ("guest", Error::Confidentiality),
        ("unmounted", Error::Capability),
    ] {
        let plan = Expr::Let(
            Box::new(emit("member", Expr::Literal(json!("catalog title")))),
            Box::new(emit(destination, Expr::Input(0))),
        );
        assert_eq!(
            runner
                .execute_typed_plan(&plan, &inputs, Label::default(), &policy, &routes)
                .await
                .err(),
            Some(failure)
        );
        assert!(records.lock().unwrap().is_empty());
    }
    struct Deny;
    impl StructuralPrechecker for Deny {
        fn check(&self, _: &[StructuralNode<'_>], _: StructuralLimits) -> Result<u64, Error> {
            Err(Error::Budget)
        }
    }
    assert_eq!(
        runner
            .execute_typed_plan_with_prechecker(
                &emit("member", Expr::Input(0)),
                &inputs,
                Label::default(),
                &policy,
                &routes,
                &Deny,
            )
            .await
            .err(),
        Some(Error::Budget)
    );
    assert!(records.lock().unwrap().is_empty());

    let run = runner
        .execute_typed_plan(
            &emit("member", Expr::Input(0)),
            &inputs,
            Label::default(),
            &policy,
            &routes,
        )
        .await
        .unwrap();
    assert!(run.ok);
    assert_eq!(&*records.lock().unwrap(), &[inputs[0].value.clone()]);
}
