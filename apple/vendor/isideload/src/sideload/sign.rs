use std::collections::BTreeMap;

use apple_codesign_quick::{
    BundleSigningSettings, ProvisioningProfile, RustCryptoCmsSigner, sign_bundle,
};

use plist::Dictionary;
use rootcause::prelude::*;

use crate::{
    dev::{app_ids::Profile, teams::DeveloperTeam},
    sideload::{application::Application, cert_identity::CertificateIdentity},
};

pub async fn sign<F, Fut>(
    app: &mut Application,
    cert_identity: &CertificateIdentity,
    main_provisioning_profile: &Profile,
    all_profiles: &mut [(String, Profile, Dictionary)],

    team: &DeveloperTeam,
    progress_callback: Option<F>,
) -> Result<(), Report>
where
    F: Fn(f32) -> Fut,
    Fut: Future<Output = ()>,
{
    if let Some(callback) = &progress_callback {
        callback(0.4).await;
    }

    let bundle_dir = app.bundle.bundle_dir.clone();
    let team_id = team.team_id.clone();
    let main_encoded = main_provisioning_profile.encoded_profile.clone();
    let profiles_owned: Vec<(String, Vec<u8>, Dictionary)> = all_profiles
        .iter()
        .map(|(bundle_id, data, entitlements)| {
            (
                bundle_id.clone(),
                data.encoded_profile.as_ref().to_vec(),
                entitlements.clone(),
            )
        })
        .collect();
    let private_key = cert_identity.private_key.clone();
    let certificate = cert_identity.certificate.clone();

    let (certificate_chain, entitlements) = {
        let profile = ProvisioningProfile::parse(main_encoded.as_ref())?;
        let certificate_chain = cert_identity.profile_to_certificate_chain(&profile)?;
        let entitlements = profile.entitlements().clone();
        (certificate_chain, entitlements)
    };

    if let Some(callback) = &progress_callback {
        callback(0.5).await;
    }

    #[cfg(not(feature = "wasm"))]
    {
        tokio::task::spawn_blocking(move || {
            let signer = RustCryptoCmsSigner::new(private_key, certificate, certificate_chain);
            let mut settings = BundleSigningSettings::new(&team_id, entitlements, Some(&signer));
            settings.embedded_mobileprovision = Some(main_encoded.as_ref());
            settings.embedded_mobileprovisions_by_bundle_id = profiles_owned
                .iter()
                .map(|(bundle_id, data, _)| (bundle_id.clone(), data.as_slice()))
                .collect::<BTreeMap<_, _>>();
            settings.entitlements_by_bundle_id = profiles_owned
                .iter()
                .map(|(bundle_id, _, ents)| (bundle_id.clone(), ents.clone()))
                .collect();
            Ok::<_, Report>(sign_bundle(&bundle_dir, &settings)?)
        })
        .await
        .context("Signing worker task failed")?
    }
    #[cfg(feature = "wasm")]
    {
        let signer = RustCryptoCmsSigner::new(private_key, certificate, certificate_chain);
        let mut settings = BundleSigningSettings::new(&team_id, entitlements, Some(&signer));
        settings.embedded_mobileprovision = Some(main_encoded.as_ref());
        settings.embedded_mobileprovisions_by_bundle_id = profiles_owned
            .iter()
            .map(|(bundle_id, data, _)| (bundle_id.clone(), data.as_slice()))
            .collect::<BTreeMap<_, _>>();
        settings.entitlements_by_bundle_id = profiles_owned
            .iter()
            .map(|(bundle_id, _, ents)| (bundle_id.clone(), ents.clone()))
            .collect();
        Ok(sign_bundle(&bundle_dir, &settings)?)
    }
}
