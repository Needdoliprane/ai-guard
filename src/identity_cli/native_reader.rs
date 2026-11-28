//! Offline enrollment of one named content reader by the local installation owner.
use super::{
    LocalProvisionInput,
    http::credential_text,
    offline::{destination, save},
    prepare_local_provision,
};
use crate::{
    audit::Store,
    control_fs::{Directory, PrivateFile},
    human_authority::{
        HumanAuthorityClosureV1, HumanSourceKindV1,
        startup::{HumanOwnedSourceOptions, HumanOwnedStartupRequest, OwnedStartupPreparation},
    },
    identity::{
        HumanCapabilityV1, IdentityChangeV1, IdentityReceiptV1, LegacyControlRoleV1,
        LocalHumanProvisionV1, PrincipalRefV1, generate_local_credential,
    },
    redaction::Redactor,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use uuid::Uuid;

const PLAN_BYTES: u64 = 16 * 1024;
const RECEIPT_BYTES: u64 = 8192;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReaderScope {
    installation_id: Uuid,
    closure_digest: String,
    source_id: Uuid,
    namespace: String,
    tenant_id: String,
    output_path: PathBuf,
    output_device: u64,
    output_inode: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReaderPlan {
    version: u32,
    scope: ReaderScope,
    provision: LocalHumanProvisionV1,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReaderReceipt {
    version: u32,
    scope: ReaderScope,
    principal: PrincipalRefV1,
    receipts: Vec<IdentityReceiptV1>,
}

/// Open the resolved native installation exclusively and apply its three typed
/// enrollment operations. The caller has already validated its private technical
/// envelope. The returned path contains the durable SQLite receipts.
pub fn provision_native_local_reader(
    request: HumanOwnedStartupRequest,
    tenant_id: &str,
    organization: &str,
    name: &str,
    output_path: &Path,
    resume: bool,
) -> Result<PathBuf> {
    ensure!(
        output_path.is_absolute()
            && [(name, 160), (organization, 128)]
                .into_iter()
                .all(|(value, limit)| !value.trim().is_empty()
                    && value.len() <= limit
                    && !value.chars().any(char::is_control)),
        "select a named local reader, organization and absolute private destination"
    );
    let closure = HumanAuthorityClosureV1::from_bytes(request.manifest.bytes())?;
    let descriptor = closure
        .sources
        .iter()
        .find(|source| {
            source.kind == HumanSourceKindV1::TenantStore
                && source.tenant_id.as_deref() == Some(tenant_id)
        })
        .context("selected tenant is absent from the owned closure")?;
    let Some(HumanOwnedSourceOptions::TenantStore { redactor, .. }) =
        request.sources.get(&descriptor.source_id)
    else {
        anyhow::bail!("native tenant Store options are unavailable");
    };
    let redactor = redactor.clone();
    ensure!(
        [
            name,
            organization,
            tenant_id,
            output_path.to_str().context("invalid reader destination")?
        ]
        .into_iter()
        .all(|value| redactor.text(value) == value),
        "reader selection contains protected material"
    );
    let (startup, source) =
        OwnedStartupPreparation::for_local_reader(request, descriptor.source_id)?;
    let (parent, leaf) = destination(output_path)?;
    let output = if resume {
        parent
            .persistent_child(&leaf, false)?
            .context("private reader preparation is absent")?
    } else {
        parent
            .exclusive_child(&leaf)
            .context("reader enrollment requires a new private destination")?
    };
    let facts = output.try_clone_file()?.metadata()?;
    let scope = ReaderScope {
        installation_id: closure.installation_id,
        closure_digest: closure.closure_digest,
        source_id: source.source_id(),
        namespace: source.descriptor().durable_namespace_id.to_string(),
        tenant_id: tenant_id.to_owned(),
        output_path: output.path().to_owned(),
        output_device: facts.dev(),
        output_inode: facts.ino(),
    };
    // The actor is derived from the effective owner of the retained files. The
    // runner control role here records the installer, separately from the reader.
    // SAFETY: geteuid takes no arguments and reads only the current process.
    let uid = unsafe { libc::geteuid() };
    let actor = PrincipalRefV1::LegacyControl {
        credential_id: format!(
            "native-local-reader:uid:{uid}:namespace:{}",
            scope.namespace
        ),
        role: LegacyControlRoleV1::Runner,
    };
    let (plan_file, credential) = if resume {
        (
            output
                .persistent_read("plan.json", PLAN_BYTES, &[])?
                .context("private reader plan is missing")?,
            output
                .persistent_read("credential", 128, &[])?
                .context("private reader credential is missing")?,
        )
    } else {
        let secret = generate_local_credential()?;
        let provision = prepare_local_provision(LocalProvisionInput {
            namespace: &scope.namespace,
            tenant_id,
            name,
            organization,
            capabilities: [HumanCapabilityV1::ReadContent].into(),
            secret: &secret,
            actor: &actor,
        })?;
        let plan = ReaderPlan {
            version: 1,
            scope: scope.clone(),
            provision,
        };
        check_plan_redaction(&plan, &redactor)?;
        let plan = serde_json::to_vec(&plan)?;
        ensure!(
            plan.len() as u64 <= PLAN_BYTES,
            "reader preparation exceeds its bound"
        );
        let credential = save(&output, "credential", secret.as_bytes())?;
        (save(&output, "plan.json", &plan)?, credential)
    };
    ensure!(
        plan_file.persistent_try_lock()?,
        "private reader plan is in use"
    );
    let prepared: ReaderPlan = serde_json::from_slice(plan_file.bytes())
        .map_err(|_| anyhow::anyhow!("invalid private reader plan"))?;
    check_plan_redaction(&prepared, &redactor)?;
    let principal = validate_plan(&prepared, &scope, &actor, name, organization, &credential)?;
    let check_files = || -> Result<()> {
        credential.persistent_revalidate()?;
        plan_file.persistent_revalidate()?;
        output.revalidate()
    };
    if let Some((completed, existing)) = read_receipt(&output)? {
        let retained: ReaderReceipt = serde_json::from_slice(existing.bytes())
            .map_err(|_| anyhow::anyhow!("invalid private reader receipt"))?;
        ensure!(
            retained.version == 1
                && retained.scope == scope
                && &retained.principal == principal
                && retained.receipts.len() == prepared.provision.mutations.len(),
            "reader receipt belongs to a different preparation"
        );
        for (receipt, mutation) in retained.receipts.iter().zip(&prepared.provision.mutations) {
            ensure!(
                receipt.operation_id == mutation.operation_id
                    && receipt.input_hash == mutation.input_hash()?,
                "reader receipt differs from the prepared identity operations"
            );
        }
        check_files()?;
        existing.persistent_revalidate()?;
        let epoch = startup.local_reader_read_epoch(&source)?;
        Store::confirm_native_local_reader_receipts(
            &epoch,
            &source,
            &prepared.provision,
            &retained.receipts,
        )
        .context("published reader receipts differ from the native tenant history")?;
        ensure!(
            existing.bytes() == serde_json::to_vec(&retained)?.as_slice(),
            "reader receipt differs from its committed representation"
        );
        existing.persistent_sync()?;
        completed.durable_bootstrap()?;
        existing.persistent_revalidate()?;
        check_files()?;
        epoch.validate_source(&source)?;
        return Ok(existing.path().to_owned());
    }
    credential.persistent_sync()?;
    plan_file.persistent_sync()?;
    output.durable_bootstrap()?;
    let check_unpublished = || -> Result<()> {
        check_files()?;
        output.require_absent_child("completed")
    };
    check_unpublished()?;
    let bundle = startup.open_for_local_reader(&check_unpublished)?;
    let store = bundle
        .stores
        .get(&source.source_id())
        .context("native tenant Store is unavailable")?;
    let epoch = bundle.owner.try_write_epoch()?;
    let receipts = store
        .provision_prepared_local_reader_scoped(
            &epoch,
            &source,
            &prepared.provision,
            check_unpublished,
        )
        .context("reader enrollment is unconfirmed. Use --resume with the exact preparation")?;
    drop(epoch);
    let receipt = serde_json::to_vec(&ReaderReceipt {
        version: 1,
        scope,
        principal: principal.clone(),
        receipts,
    })?;
    let published = publish_receipt(&output, &receipt).context(
        "reader enrollment committed. Use --resume with the exact preparation to recover its receipt",
    )?;
    check_files()?;
    Ok(published)
}

fn check_plan_redaction(plan: &ReaderPlan, redactor: &Redactor) -> Result<()> {
    let value = serde_json::to_value(plan)?;
    ensure!(
        redactor.value(&value) == value,
        "reader preparation contains protected material"
    );
    Ok(())
}

fn validate_plan<'a>(
    plan: &'a ReaderPlan,
    scope: &ReaderScope,
    actor: &PrincipalRefV1,
    name: &str,
    organization: &str,
    credential: &PrivateFile,
) -> Result<&'a PrincipalRefV1> {
    plan.provision.validate()?;
    let [account, binding, membership] = &plan.provision.mutations;
    let (
        IdentityChangeV1::Account { account: human, .. },
        IdentityChangeV1::Credential { binding, .. },
        IdentityChangeV1::Membership { membership, .. },
    ) = (&account.change, &binding.change, &membership.change)
    else {
        anyhow::bail!("reader preparation has unexpected identity operations");
    };
    ensure!(
        plan.version == 1
            && &plan.scope == scope
            && &account.actor == actor
            && matches!(&human.principal, PrincipalRefV1::HumanLocal { installation_id, .. } if installation_id == &scope.namespace)
            && human.display_name == name
            && membership.tenant_id == scope.tenant_id
            && membership.organization_scope == organization
            && membership.capabilities
                == std::collections::BTreeSet::from([HumanCapabilityV1::ReadContent])
            && binding.expires_at.is_none()
            && binding.sha256_digest
                == hex::encode(Sha256::digest(
                    credential_text(credential.bytes())?.as_bytes()
                )),
        "reader preparation differs from the selected authority, person, credential, destination or grant"
    );
    Ok(&human.principal)
}

fn read_receipt(output: &Directory) -> Result<Option<(Directory, PrivateFile)>> {
    let Some(completed) = output.persistent_child("completed", false)? else {
        return Ok(None);
    };
    let receipt = completed
        .persistent_read("receipt.json", RECEIPT_BYTES, &[])?
        .context("reader receipt is missing")?;
    Ok(Some((completed, receipt)))
}

fn publish_receipt(output: &Directory, bytes: &[u8]) -> Result<PathBuf> {
    ensure!(
        bytes.len() as u64 <= RECEIPT_BYTES,
        "reader receipt exceeds its bound"
    );
    if output.persistent_child("completed", false)?.is_none() {
        let stage = output.exclusive_child(&format!("receipt-{}", Uuid::new_v4()))?;
        save(&stage, "receipt.json", bytes)?;
        output
            .publish_child_exclusive(&stage, "completed")
            .map_err(|_| anyhow::anyhow!("reader receipt publication is unresolved"))?;
    }
    let (completed, receipt) =
        read_receipt(output)?.context("reader receipt directory is missing")?;
    ensure!(
        receipt.bytes() == bytes,
        "reader receipt differs from the committed identity operations"
    );
    receipt.persistent_sync()?;
    completed.durable_bootstrap()?;
    receipt.persistent_revalidate()?;
    Ok(receipt.path().to_owned())
}
