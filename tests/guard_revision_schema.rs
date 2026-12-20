//! Numeric contract shared by the three GuardPort responses that carry a revision.
use serde_json::Value;

fn assert_revision_range(schema: &Value) {
    let field = &schema["properties"]["policy_revision"];
    assert_eq!(field["type"], "integer");
    assert_eq!(field["minimum"], 1);
    assert_eq!(field["maximum"], 9_007_199_254_740_991_u64);
}

#[test]
fn health_v1_1_revision_is_an_exact_json_integer() {
    let health: Value =
        serde_json::from_str(include_str!("../schemas/guard-v1-health.schema.json")).unwrap();
    let v1_1 = health["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|version| version["properties"]["schema_version"]["const"] == "unleash.guard.v1.1")
        .unwrap();
    assert_revision_range(v1_1);
}

#[test]
fn policy_summary_revision_is_an_exact_json_integer() {
    let schema = include_str!("../schemas/guard-v1-policy-summary.schema.json");
    assert_revision_range(&serde_json::from_str(schema).unwrap());
}

#[test]
fn evaluate_v1_1_revision_is_an_exact_json_integer() {
    let schema = include_str!("../schemas/guard-v1-evaluate-v1_1-response.schema.json");
    assert_revision_range(&serde_json::from_str(schema).unwrap());
}
