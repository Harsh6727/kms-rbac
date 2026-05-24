use std::collections::HashSet;

use cosmian_kms_server_database::reexport::cosmian_kmip::{
    kmip_0::kmip_types::{RevocationReason, State},
    kmip_2_1::kmip_types::UniqueIdentifier,
};
use time::OffsetDateTime;

use super::locate_usk;
use crate::{
    core::{KMS, operations::recursively_revoke_key},
    middlewares::AuthenticatedUser,
    result::KResult,
};

/// Revoke all the user decryption keys associated with the master secret key
pub(crate) async fn revoke_user_decryption_keys(
    master_secret_key_id: &str,
    revocation_reason: RevocationReason,
    compromise_occurrence_date: Option<OffsetDateTime>,
    kms: &KMS,
    auth_user: &AuthenticatedUser,
    ids_to_skip: HashSet<String>,
) -> KResult<()> {
    let owner = auth_user.username.as_str();
    if let Some(ids) =
        locate_usk(kms, master_secret_key_id, None, Some(State::Active), owner).await?
    {
        for id in ids.iter().filter(|&id| !ids_to_skip.contains(id)) {
            recursively_revoke_key(
                &UniqueIdentifier::TextString(id.to_owned()),
                revocation_reason.clone(),
                compromise_occurrence_date,
                false,
                kms,
                auth_user,
                ids_to_skip.clone(),
            )
            .await?;
        }
    }
    Ok(())
}
