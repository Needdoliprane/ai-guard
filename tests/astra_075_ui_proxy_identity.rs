use agentsandbox::aifm::sign_proxy_identity_headers_scoped;
use uuid::Uuid;

// Public synthetic inputs for the AI-Guard/Unleash canonical representations.
const KEY: [u8; 32] = [0x13; 32];
const TENANT_ID: Uuid = Uuid::from_u128(1);
const WORKSPACE_ID: Uuid = Uuid::from_u128(2);
const DATA_WORKSPACE_ID: Uuid = Uuid::from_u128(3);
const OWNER: &str = "fixture-owner";
const DISPLAY: &str = "Fixture Owner";
const GENERATION: u64 = 5;
const TIMESTAMP: i64 = 1_700_000_000;
const UNLINKED_EXPECTED: &str = "e7cc0a00bd22db8f484dbe9852823f05200cab78378933572f4812ee7235909c";
const LINKED_EXPECTED: &str = "b610a5c7014a1e435eb63ef169a47fc6e40413628003a394418f025147e089be";

#[test]
fn proxy_identity_uses_canonical_representation_for_workspace_scope() {
    for (data_workspace_id, expected) in [
        (None, UNLINKED_EXPECTED),
        (Some(DATA_WORKSPACE_ID), LINKED_EXPECTED),
    ] {
        let actual = sign_proxy_identity_headers_scoped(
            &KEY,
            TENANT_ID,
            OWNER,
            DISPLAY,
            WORKSPACE_ID,
            data_workspace_id,
            GENERATION,
            TIMESTAMP,
        )
        .unwrap();
        assert_eq!(
            actual, expected,
            "AI-Guard representation for the declared workspace scope"
        );
    }
}
