use super::*;

struct EchoOwnedOutput(LabelTarget);

impl Labeler for EchoOwnedOutput {
    fn target(&self) -> &LabelTarget {
        &self.0
    }
    fn derive(&self, resource: &Resource) -> Option<AttrValue> {
        resource
            .attributes()
            .get(self.target().attribute())
            .cloned()
    }
}

struct CopyLaterOwnedOutput(LabelTarget);

impl Labeler for CopyLaterOwnedOutput {
    fn target(&self) -> &LabelTarget {
        &self.0
    }
    fn derive(&self, resource: &Resource) -> Option<AttrValue> {
        resource.attributes().get("laterLabels").cloned()
    }
}

struct OwnLaterOutput(LabelTarget);

impl Labeler for OwnLaterOutput {
    fn target(&self) -> &LabelTarget {
        &self.0
    }
    fn derive(&self, _resource: &Resource) -> Option<AttrValue> {
        None
    }
}

#[parameterized(
        alice_edit_allow = { "alice", "edit", "VacationPhoto94.jpg" },
        alice_view_allow = { "alice", "view", "VacationPhoto94.jpg" },
        alice_delete_allow = { "alice", "delete", "VacationPhoto94.jpg" },
        alice_view_deny_wrong_photo = { "alice", "view", "wrongphoto.jpg" },
        bob_view_allow = { "bob", "view", "VacationPhoto94.jpg" },
        bob_edit_deny = { "bob", "edit", "VacationPhoto94.jpg", },
        bob_view_deny_wrong_photo = { "bob", "edit", "wrongphoto.jpg", },
        charlie_view_deny = { "charlie", "view", "VacationPhoto94.jpg", },
    )]
fn test_evaluate_requests(user: &str, action: &str, resource: &str) {
    let engine = PolicyEngine::new_from_str(TEST_POLICY).unwrap();

    // Convert the resource to the appropriate type
    let resource = Resource::new("Photo", resource.to_string())
        .unwrap()
        .with_attr("name", AttrValue::String(resource.to_string()));

    let request = Request {
        principal: Principal::User(User::new(user, None, None).unwrap()),
        action: Action::new(action, None).unwrap(),
        resource,
    };
    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[parameterized(
        alice_create_host_allow = { "alice", "create_host", "web-01.example.com", "192.0.1.1" },
        bob_create_host_allow = { "bob", "create_host", "bob-01.example.com", "192.0.0.1" },
        alice_create_host_wrong_net_deny = { "alice", "create_host", "web-99.example.com", "192.0.2.1" },
        alice_create_host_wrong_name_deny = { "alice", "create_host", "abc.example.com", "192.0.1.2" },
    )]
fn test_create_host_requests(user: &str, action: &str, host_name: &str, ip: &str) {
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_CONTEXT).unwrap();

    let request = Request {
        principal: Principal::User(User::new(user, None, None).unwrap()),
        action: Action::new(action, None).unwrap(),
        resource: Resource::new("Host", host_name)
            .unwrap()
            .with_attr("name", AttrValue::String(host_name.into()))
            .with_attr("ip", AttrValue::ip(ip).unwrap()),
    };
    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[parameterized(
        alice_view_allow = { "alice", "view", "VacationPhoto94.jpg" },
        alice_edit_deny_explicit = { "alice", "edit", "VacationPhoto94.jpg" },
        alice_delete_forbid_any = { "alice", "delete", "VacationPhoto94.jpg" },
    )]
fn test_policy_with_forbid(user: &str, action: &str, resource: &str) {
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_FORBID).unwrap();

    // Convert the resource to the appropriate type
    let resource = Resource::new("Photo", resource.to_string())
        .unwrap()
        .with_attr("name", AttrValue::String(resource.to_string()));

    let request = Request {
        principal: Principal::User(User::new(user, None, None).unwrap()),
        action: Action::new(action, None).unwrap(),
        resource,
    };
    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[parameterized(
        alice_web_and_example_allow = { "alice", "web-01.example.com" },
        alice_no_web_allow = { "alice", "flappa.example.com" },
        alice_only_example_allow = { "alice", "whatever.example.com" },
        alice_no_example_deny = { "alice", "web.examples.com" },
        bob_web_and_example_allow = { "bob", "web-01.example.com" },
        bob_host_pattern_no_web_deny = { "bob", "somehost.example.com" },
        bob_host_pattern_no_example_deny = { "bob", "example.com" },

    )]
fn test_policy_with_host_patterns(username: &str, host_name: &str) {
    let patterns = vec![
        ("valid_web_name".to_string(), Regex::new(r"^web.*").unwrap()),
        (
            "example_domain".to_string(),
            Regex::new(r"example\.com$").unwrap(),
        ),
    ];
    let labeler = RegexLabeler::new(
        LabelTarget::new("Host", "nameLabels").unwrap(),
        "name",
        patterns.into_iter().collect(),
    )
    .unwrap();

    let label_registry = LabelRegistryBuilder::versioned("host-patterns-v1")
        .add_labeler(Arc::new(labeler))
        .build()
        .unwrap();

    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_HOST_PATTERNS)
        .unwrap()
        .with_label_registry(label_registry);

    let request = Request {
        principal: Principal::User(User::new(username, None, None).unwrap()),
        action: Action::new("create_host", None).unwrap(),
        resource: Resource::new("Host", host_name.to_string())
            .unwrap()
            .with_attr("name", AttrValue::String(host_name.into()))
            .with_attr("ip", AttrValue::ip("10.0.0.1").unwrap()),
    };

    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[test]
fn derived_labels_cannot_be_forged_by_resource_attributes() {
    let labeler = RegexLabeler::new(
        LabelTarget::new("Host", "nameLabels").unwrap(),
        "name",
        vec![(
            "example_domain".to_string(),
            Regex::new(r"example\.com$").unwrap(),
        )],
    )
    .unwrap();
    let registry = LabelRegistryBuilder::versioned("anti-forgery-v1")
        .add_labeler(Arc::new(labeler))
        .build()
        .unwrap();
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_HOST_PATTERNS)
        .unwrap()
        .with_label_registry(registry);
    let request = Request {
        principal: Principal::User(User::new("alice", None, None).unwrap()),
        action: Action::new("create_host", None).unwrap(),
        resource: Resource::new("Host", "attacker.invalid")
            .unwrap()
            .with_attr("name", AttrValue::String("attacker.invalid".into()))
            .with_attr(
                "nameLabels",
                AttrValue::Set(vec![AttrValue::String("example_domain".into())]),
            ),
    };

    assert!(!engine.evaluate(&request).unwrap().is_allowed());
}

#[test]
fn custom_labeler_cannot_echo_forged_authorization_label() {
    let registry = LabelRegistryBuilder::versioned("custom-anti-forgery-v1")
        .add_labeler(Arc::new(EchoOwnedOutput(
            LabelTarget::new("Host", "nameLabels").unwrap(),
        )))
        .build()
        .unwrap();
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_HOST_PATTERNS)
        .unwrap()
        .with_label_registry(registry);
    let request = Request {
        principal: Principal::User(User::new("alice", None, None).unwrap()),
        action: Action::new("create_host", None).unwrap(),
        resource: Resource::new("Host", "attacker.invalid")
            .unwrap()
            .with_attr(
                "nameLabels",
                AttrValue::Set(vec![AttrValue::String("example_domain".into())]),
            ),
    };

    assert!(!engine.evaluate(&request).unwrap().is_allowed());
}

#[test]
fn unrelated_type_labeler_preserves_application_owned_attributes() {
    let labeler = RegexLabeler::new(
        LabelTarget::new("Document", "nameLabels").unwrap(),
        "name",
        Vec::new(),
    )
    .unwrap();
    let registry = LabelRegistryBuilder::versioned("document-labels-v1")
        .add_labeler(Arc::new(labeler))
        .build()
        .unwrap();
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_HOST_PATTERNS)
        .unwrap()
        .with_label_registry(registry);
    let request = Request {
        principal: Principal::User(User::new("alice", None, None).unwrap()),
        action: Action::new("create_host", None).unwrap(),
        resource: Resource::new("Host", "attacker.invalid")
            .unwrap()
            .with_attr(
                "nameLabels",
                AttrValue::Set(vec![AttrValue::String("example_domain".into())]),
            ),
    };

    // Host.nameLabels is application-owned because only Document.nameLabels is registered.
    let decision = engine.evaluate(&request).unwrap();
    assert!(decision.is_allowed());
    assert_eq!(
        decision.version().label_set.as_ref().unwrap().as_str(),
        "document-labels-v1"
    );
}

#[test]
fn earlier_labeler_cannot_consume_forged_later_owned_output() {
    let registry = LabelRegistryBuilder::versioned("ordered-anti-forgery-v1")
        .add_labeler(Arc::new(CopyLaterOwnedOutput(
            LabelTarget::new("Host", "nameLabels").unwrap(),
        )))
        .add_labeler(Arc::new(OwnLaterOutput(
            LabelTarget::new("Host", "laterLabels").unwrap(),
        )))
        .build()
        .unwrap();
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_HOST_PATTERNS)
        .unwrap()
        .with_label_registry(registry);
    let request = Request {
        principal: Principal::User(User::new("alice", None, None).unwrap()),
        action: Action::new("create_host", None).unwrap(),
        resource: Resource::new("Host", "attacker.invalid")
            .unwrap()
            .with_attr(
                "laterLabels",
                AttrValue::Set(vec![AttrValue::String("example_domain".into())]),
            ),
    };

    assert!(!engine.evaluate(&request).unwrap().is_allowed());
}

#[parameterized(
        alice_allow = {"alice" },
        bob_deny = {"bob" }
    )]
fn test_only_here_policy(username: &str) {
    let engine = PolicyEngine::new_from_str(TEST_POLICY_ACTION_ONLY_HERE).unwrap();
    let request = Request {
        principal: Principal::User(User::new(username, None, None).unwrap()),
        action: Action::new("only_here", None).unwrap(),
        resource: Resource::new("Photo", "irrelevant_photo.jpg")
            .unwrap()
            .with_attr("name", AttrValue::String("irrelevant.example.com".into()))
            .with_attr("ip", AttrValue::ip("10.0.0.1").unwrap()),
    };

    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[parameterized(
        alice_assign_gateway_allow = { "alice", "assign_gateway", "mygateway" },
        bob_assign_gateway_deny = { "bob", "assign_gateway", "mygateway" },
        alice_assign_gateway_wrong_id_deny = { "alice", "assign_gateway", "wronggateway" },
    )]
fn test_generic_policies(user: &str, action: &str, resource_id: &str) {
    let engine = PolicyEngine::new_from_str(TEST_POLICY_GENERIC_RESOURCE).unwrap();
    let request = Request {
        principal: Principal::User(User::new(user, None, None).unwrap()),
        action: Action::new(action, None).unwrap(),
        resource: Resource::new("Gateway", resource_id.to_string()).unwrap(),
    };
    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[parameterized(
        alice_delete_allow = { "alice", "admins", "delete" },
        alice_view_allow = { "alice", "admins", "view" },
        bob_delete_deny = { "bob", "users", "delete" },
        bob_view_allow = { "bob", "users", "view" },
    )]
fn test_policy_with_groups(user: &str, group: &str, action: &str) {
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_GROUPS).unwrap();

    // Convert the resource to the appropriate type
    let resource = Resource::new("Photo", "photo.jpg".to_string()).unwrap();

    let request = Request {
        principal: Principal::User(User::new(user, Some(vec![group.to_string()]), None).unwrap()),
        action: Action::new(action, None).unwrap(),
        resource,
    };
    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[parameterized(
        admins_delete_allow = { "admins", "delete" },
        admins_view_allow = { "admins", "view" },
        users_view_allow = { "users", "view" },
        users_delete_deny = { "users", "delete" },
    )]
fn test_group_direct_access(group: &str, action: &str) {
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_GROUPS).unwrap();

    // Convert the resource to the appropriate type
    let resource = Resource::new("Photo", "photo.jpg".to_string()).unwrap();

    let request = Request {
        principal: Principal::Group(Group::new(group, None).unwrap()),
        action: Action::new(action, None).unwrap(),
        resource,
    };

    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[test]
fn test_policy_by_id() {
    let engine = PolicyEngine::new_from_str(TEST_POLICY_BY_ID).unwrap();
    let request = Request {
        principal: Principal::User(
            User::new("alice", Some(vec!["admins".to_string()]), None).unwrap(),
        ),
        action: Action::new("view", None).unwrap(),
        resource: Resource::new("Photo", "VacationPhoto94.jpg".to_string()).unwrap(),
    };
    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[parameterized(
        alice_namespace_database_create_allow = { "alice", "create_table", "dbusers", "Database" },
        bob_namespace_database_create_deny = { "bob", "create_table", "dbusers", "Database" },
        bob_namespace_database_view_allow = { "bob", "view_table", "dbusers", "Database" },
        bob_namespace_furniture_allow = { "bob", "create_table", "carpenters", "Furniture" },
        alice_namespace_furniture_deny = { "alice", "create_table", "spectators", "Furniture" },

    )]
fn test_namespaces(user: &str, action: &str, group: &str, namespace: &str) {
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_NAMESPACES).unwrap();
    let request = Request {
        principal: Principal::User(
            User::new(
                user,
                Some(vec![group.to_string()]),
                Some(vec![namespace.to_string()]),
            )
            .unwrap(),
        ),
        action: Action::new(action, Some(vec![namespace.to_string()])).unwrap(),
        resource: Resource::new(format!("{}::{}", namespace, "Table"), "mytable".to_string())
            .unwrap(),
    };

    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[parameterized(
        alice_ip_allow_1 = { "192.168.0.1" },
        alice_ip_allow_255 = { "192.168.0.255" },
        alice_ip_deny_wrong_net = { "10.0.0.1" },
        alice_ip_allow_same_network = { "192.168.0.0/24" }, // The same network is OK
        alice_ip_deny_largernetwork = { "192.168.0.0/23" }, // A larger network is NOT OK
        alice_ip_allow_subnet_of_network = { "192.168.0.0/25" } // A smaller subnet is OK


    )]
fn test_ip_functionality(ip: &str) {
    let engine = PolicyEngine::new_from_str(TEST_POLICY_WITH_IP).unwrap();
    let request = Request {
        principal: Principal::User(User::new("alice", None, None).unwrap()),
        action: Action::new("create_host", None).unwrap(),
        resource: Resource::new("Host", "host.example.com".to_string())
            .unwrap()
            .with_attr("ip", AttrValue::ip(ip.to_string()).unwrap()),
    };

    let decision = engine.evaluate(&request).unwrap();
    snapshot_decision_engine!(decision);
}

#[parameterized(
        alice_ip_err_not_ip = { "not.an.ip.address" },
        alice_ip_err_empty = { "" },
    )]
fn test_ip_functionality_errors(ip: &str) {
    assert!(AttrValue::ip(ip).is_err());
}

#[test]
fn test_evaluate_with_context_supports_context_conditions() {
    let policy = r#"
permit (
    principal == User::"alice",
    action == Action::"deploy",
    resource == Service::"backend"
) when {
    context.env == "prod" && context.ticket > 1000
};
"#;
    let engine = PolicyEngine::new_from_str(policy).unwrap();
    let request = Request {
        principal: Principal::User(User::new("alice", None, None).unwrap()),
        action: Action::new("deploy", None).unwrap(),
        resource: Resource::new("Service", "backend").unwrap(),
    };

    let without_context = engine.evaluate(&request).unwrap();
    assert!(!without_context.is_allowed());

    let context = RequestContext::new()
        .with_attr("env", AttrValue::String("prod".to_string()))
        .with_attr("ticket", AttrValue::Long(1337));
    let with_context = engine.evaluate_with_context(&request, &context).unwrap();
    assert!(with_context.is_allowed());
}

#[test]
fn test_evaluate_with_diagnostics_reports_forbid_ids() {
    let policy = r#"
@id("allow_alice_read")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource == Document::"doc1"
);
@id("deny_alice_read")
forbid (
    principal == User::"alice",
    action == Action::"read",
    resource == Document::"doc1"
);
"#;
    let engine = PolicyEngine::new_from_str(policy).unwrap();
    let request = Request {
        principal: Principal::User(User::new("alice", None, None).unwrap()),
        action: Action::new("read", None).unwrap(),
        resource: Resource::new("Document", "doc1").unwrap(),
    };

    let diagnostics = engine.evaluate_with_diagnostics(&request).unwrap();
    assert!(!diagnostics.decision().is_allowed());
    assert_eq!(
        diagnostics.matched_forbid_policy_ids(),
        vec!["deny_alice_read".to_string()]
    );
}

#[test]
fn qualified_label_targets_keep_authorization_and_sessions_coherent() {
    fn registry(version: &str, first: &str, second: &str) -> LabelRegistry {
        let pattern = Regex::new("prod").unwrap();
        let mut builder = LabelRegistryBuilder::versioned(version);
        for (resource_type, label) in [("App::Host", first), ("Other::Host", second)] {
            builder = builder.add_labeler(Arc::new(
                RegexLabeler::new(
                    LabelTarget::new(resource_type, "labels").unwrap(),
                    "name",
                    vec![(label.to_string(), pattern.clone())],
                )
                .unwrap(),
            ));
        }
        builder.build().unwrap()
    }
    fn request(resource_type: &str) -> Request {
        Request {
            principal: Principal::User(User::new("alice", None, None).unwrap()),
            action: Action::new("read", None).unwrap(),
            resource: Resource::new(resource_type, "one")
                .unwrap()
                .with_attr("name", AttrValue::String("prod".into()))
                .with_attr(
                    "labels",
                    AttrValue::Set(vec![AttrValue::String("trusted".into())]),
                ),
        }
    }
    let engine = PolicyEngine::new_from_str(
        r#"
        permit(principal, action, resource is App::Host)
          when { resource.labels.contains("trusted") };
        permit(principal, action, resource is Other::Host);
        forbid(principal, action, resource is Other::Host)
          when { resource.labels.contains("blocked") };
    "#,
    )
    .unwrap()
    .with_label_registry(registry("initial", "trusted", "blocked"));
    let old = engine.session();
    assert!(old.evaluate(&request("App::Host")).unwrap().is_allowed());
    assert!(!old.evaluate(&request("Other::Host")).unwrap().is_allowed());
    engine.set_label_registry(registry("replacement", "untrusted", "clear"));
    assert!(!engine.evaluate(&request("App::Host")).unwrap().is_allowed());
    assert!(
        engine
            .evaluate(&request("Other::Host"))
            .unwrap()
            .is_allowed()
    );
    for resource_type in ["App::Host", "Other::Host"] {
        let decision = old.evaluate(&request(resource_type)).unwrap();
        assert_eq!(decision.version(), &old.version());
        assert_eq!(
            decision.version().label_set.as_ref().unwrap().as_str(),
            "initial"
        );
    }
    let before = engine.current_version();
    let target = LabelTarget::new("App::Host", "labels").unwrap();
    assert!(
        LabelRegistryBuilder::new()
            .add_labeler(Arc::new(EchoOwnedOutput(target.clone())))
            .add_labeler(Arc::new(EchoOwnedOutput(target)))
            .build()
            .is_err()
    );
    assert_eq!(engine.current_version(), before);
}

#[parameterized(
    failed_forbid = { "forbid" },
    failed_permit = { "permit" },
)]
fn incomplete_evaluation_cannot_authorize(effect: &str) {
    let policies = format!(
        "permit(principal, action, resource);
         {effect}(principal, action, resource) when {{ context.restricted }};"
    );
    let engine = PolicyEngine::new_from_str(&policies).unwrap();
    let request = user_request("alice", "read", Resource::new("Document", "one").unwrap());
    let session = engine.session();
    let context = RequestContext::new();
    let version = session.version();
    assert!(matches!(
        engine.evaluate(&request),
        Err(PolicyError::EvalError(_))
    ));
    assert!(matches!(
        engine.evaluate_with_diagnostics(&request),
        Err(PolicyError::EvalError(_))
    ));
    assert!(matches!(
        engine.evaluate_with_context(&request, &context),
        Err(PolicyError::EvalError(_))
    ));
    assert!(matches!(
        engine.evaluate_with_context_and_diagnostics(&request, &context),
        Err(PolicyError::EvalError(_))
    ));
    assert_eq!(engine.current_version(), version);
    engine
        .reload_from_str("permit(principal, action, resource);")
        .unwrap();
    assert!(engine.evaluate(&request).unwrap().is_allowed());
    assert!(matches!(
        session.evaluate(&request),
        Err(PolicyError::EvalError(_))
    ));
    assert!(matches!(
        session.evaluate_with_diagnostics(&request),
        Err(PolicyError::EvalError(_))
    ));
    assert!(matches!(
        session.evaluate_with_context(&request, &context),
        Err(PolicyError::EvalError(_))
    ));
    assert!(matches!(
        session.evaluate_with_context_and_diagnostics(&request, &context),
        Err(PolicyError::EvalError(_))
    ));
    let complete = context.with_attr("restricted", AttrValue::Bool(false));
    let decision = session.evaluate_with_context(&request, &complete).unwrap();
    assert!(decision.is_allowed());
    assert_eq!(decision.version(), &version);
}

#[test]
fn explicit_deny_retains_diagnostics_on_other_policy_errors() {
    let engine = PolicyEngine::new_from_str(
        r#"permit(principal, action, resource) when { context.approved };
           @id("blocked") forbid(principal, action, resource);"#,
    )
    .unwrap();
    let request = user_request("alice", "read", Resource::new("Document", "one").unwrap());
    let result = engine.evaluate_with_diagnostics(&request).unwrap();
    assert!(!result.decision().is_allowed());
    assert_eq!(result.matched_forbid_policy_ids(), ["blocked"]);
}
