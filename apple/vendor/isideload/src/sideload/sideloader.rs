use crate::{
    dev::{
        app_groups::AppGroupsApi,
        app_ids::{AppIdsApi, Profile},
        developer_session::DeveloperSession,
        devices::DevicesApi,
        teams::{DeveloperTeam, TeamsApi},
    },
    sideload::{
        TeamSelection,
        application::Application,
        builder::{ExtensionsBehavior, ExtensionsBehaviorSelection, MaxCertsBehavior},
        cert_identity::CertificateIdentity,
        sign,
    },
    util::{
        callbacks::{ExtensionsBehaviorCallback, MaxCertsCallback},
        device::IdeviceInfo,
        storage::SideloadingStorage,
    },
};

use std::ops::Deref;
use std::path::{Path, PathBuf};

/// RAII wrapper around a signed `.app` bundle directory that cleans up the temporary
/// extracted staging directory on drop unless explicitly preserved via [`Self::into_path`].
pub struct SignedApp {
    bundle_dir: PathBuf,
    cleanup_dir: Option<PathBuf>,
}

impl SignedApp {
    pub fn path(&self) -> &Path {
        &self.bundle_dir
    }

    pub fn into_path(mut self) -> PathBuf {
        self.cleanup_dir = None;
        std::mem::take(&mut self.bundle_dir)
    }
}

impl Deref for SignedApp {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
        &self.bundle_dir
    }
}

impl AsRef<Path> for SignedApp {
    fn as_ref(&self) -> &Path {
        &self.bundle_dir
    }
}

impl Drop for SignedApp {
    fn drop(&mut self) {
        if let Some(dir) = self.cleanup_dir.take() {
            let _ = isideload_vfs::fs::remove_dir_all(dir);
        }
    }
}

use apple_codesign_quick::ProvisioningProfile;
use idevice::provider::IdeviceProvider;
use plist::Dictionary;
use rootcause::{option_ext::OptionExt, prelude::*};
use tracing::info;

pub struct Sideloader<C: MaxCertsCallback, E: ExtensionsBehaviorCallback> {
    team_selection: TeamSelection,
    storage: Box<dyn SideloadingStorage>,
    dev_session: DeveloperSession,
    machine_name: String,
    apple_email: String,
    max_certs_behavior: MaxCertsBehavior<C>,
    extensions_behavior: ExtensionsBehaviorSelection<E>,
    delete_app_after_install: bool,
    team: Option<DeveloperTeam>,
}

impl<C: MaxCertsCallback, E: ExtensionsBehaviorCallback> Sideloader<C, E> {
    /// Construct a new `Sideloader` instance with the provided configuration
    ///
    /// See [`crate::sideload::SideloaderBuilder`] for more details and a more convenient way to construct a `Sideloader`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        dev_session: DeveloperSession,
        apple_email: String,
        team_selection: TeamSelection,
        max_certs_behavior: MaxCertsBehavior<C>,
        machine_name: String,
        storage: Box<dyn SideloadingStorage>,
        extensions_behavior: ExtensionsBehaviorSelection<E>,
        delete_app_after_install: bool,
    ) -> Self {
        Sideloader {
            team_selection,
            storage,
            dev_session,
            machine_name,
            apple_email,
            max_certs_behavior,
            extensions_behavior,
            delete_app_after_install,
            team: None,
        }
    }

    /// Sign the app at the provided path and return a RAII [`SignedApp`] guard for the
    /// signed app bundle (cleaning up any temporary extracted directory on drop). To sign
    /// and install, see [`Self::install_app`].
    pub async fn sign_app<F, Fut>(
        &mut self,
        app_path: PathBuf,
        team: Option<DeveloperTeam>,
        // this will be replaced with proper entitlement handling later
        increased_memory_limit: bool,
        progress_callback: Option<F>,
    ) -> Result<SignedApp, Report>
    where
        F: Fn(f32) -> Fut,
        Fut: Future<Output = ()>,
    {
        let (bundle_dir, extracted_dir) = self
            .sign_app_internal(app_path, team, increased_memory_limit, progress_callback)
            .await?;
        Ok(SignedApp {
            bundle_dir,
            cleanup_dir: extracted_dir,
        })
    }

    async fn sign_app_internal<F, Fut>(
        &mut self,
        app_path: PathBuf,
        team: Option<DeveloperTeam>,
        increased_memory_limit: bool,
        progress_callback: Option<F>,
    ) -> Result<(PathBuf, Option<PathBuf>), Report>
    where
        F: Fn(f32) -> Fut,
        Fut: Future<Output = ()>,
    {
        let team = match team {
            Some(t) => t,
            None => self.get_team().await?,
        };
        #[cfg(not(feature = "wasm"))]
        let mut app = tokio::task::spawn_blocking(move || Application::new(app_path))
            .await
            .context("Application unpack worker failed")??;
        #[cfg(feature = "wasm")]
        let mut app = Application::new(app_path)?;

        let main_bundle_id = app.main_bundle_id()?;
        let main_app_name = app.main_app_name()?;
        let team_suffix = format!(".{}", team.team_id);
        let main_app_id_str = if main_bundle_id.ends_with(&team_suffix) {
            main_bundle_id.clone()
        } else {
            format!("{main_bundle_id}{team_suffix}")
        };
        app.update_bundle_id(&main_bundle_id, &main_app_id_str)?;

        let cert_identity = CertificateIdentity::retrieve(
            &self.machine_name,
            &self.apple_email,
            &mut self.dev_session,
            &team,
            self.storage.as_ref(),
            &self.max_certs_behavior,
        )
        .await
        .context("Failed to retrieve certificate identity")?;

        if let Some(callback) = &progress_callback {
            callback(0.1).await;
        }

        let extensions_behavior = self
            .extensions_behavior
            .behavior(app.bundle.app_extensions())
            .await?;
        let mut app_ids = app
            .register_app_ids(&extensions_behavior, &mut self.dev_session, &team)
            .await?;
        let main_app_id = match app_ids
            .iter()
            .find(|app_id| app_id.identifier == main_app_id_str)
        {
            Some(id) => id,
            None => {
                bail!(
                    "Main app ID {} not found in registered app IDs",
                    main_app_id_str
                );
            }
        }
        .clone();

        let group_identifier = format!("group.{main_app_id_str}");
        let app_group = self
            .dev_session
            .ensure_app_group(&team, &main_app_name, &group_identifier, None)
            .await?;

        for app_id in app_ids.iter_mut() {
            app_id
                .ensure_group_feature(&mut self.dev_session, &team)
                .await?;

            self.dev_session
                .assign_app_group(&team, &app_group, app_id, None)
                .await?;

            if increased_memory_limit {
                self.dev_session
                    .add_increased_memory_limit(&team, app_id)
                    .await?;
            }
        }

        if let Some(callback) = &progress_callback {
            callback(0.15).await;
        }

        info!("App IDs configured");

        let main_provisioning_profile = self
            .dev_session
            .download_team_provisioning_profile(&team, &main_app_id, None)
            .await
            .context("Failed to download provisioning profile")?;

        let mut provisioning_profiles: Vec<(String, Profile, Dictionary)> = Vec::new();

        match extensions_behavior {
            ExtensionsBehavior::ReuseMain => {
                // For each extension bundle id, push the main provisioning profile and entitlements to the provisioning_profiles vector
                let main_entitlements =
                    ProvisioningProfile::parse(main_provisioning_profile.encoded_profile.as_ref())?
                        .entitlements()
                        .clone();
                let extensions = app.bundle.app_extensions();
                for ext in extensions {
                    provisioning_profiles.push((
                        ext.bundle_identifier().unwrap_or_default().to_string(),
                        main_provisioning_profile.clone(),
                        main_entitlements.clone(),
                    ));
                }
            }
            ExtensionsBehavior::RegisterAll => {
                for id in app_ids
                    .into_iter()
                    .filter(|id| id.identifier != main_app_id.identifier)
                {
                    let bundle_id = id.identifier.clone();

                    let profile = self
                        .dev_session
                        .download_team_provisioning_profile(&team, &id, None)
                        .await
                        .context(format!(
                            "Failed to download provisioning profile for {}",
                            bundle_id
                        ))?;

                    let parsed_profile =
                        ProvisioningProfile::parse(profile.encoded_profile.as_ref())?;
                    let entitlements = parsed_profile.entitlements().clone();

                    provisioning_profiles.push((bundle_id, profile, entitlements));
                }
            }
        }

        if let Some(callback) = &progress_callback {
            callback(0.2).await;
        }

        info!("Acquired provisioning profile");

        #[cfg(not(feature = "wasm"))]
        {
            let bundle = app.bundle.clone();
            tokio::task::spawn_blocking(move || {
                bundle.write_info()?;
                for ext in bundle.app_extensions() {
                    ext.write_info()?;
                }
                for fw in bundle.frameworks() {
                    fw.write_info()?;
                }
                Ok::<_, Report>(())
            })
            .await
            .context("Info.plist write worker failed")??;
        }
        #[cfg(feature = "wasm")]
        {
            app.bundle.write_info()?;
            for ext in app.bundle.app_extensions_mut() {
                ext.write_info()?;
            }
            for ext in app.bundle.frameworks_mut() {
                ext.write_info()?;
            }
        }

        // isideload_vfs::fs::write(
        //     app.bundle.bundle_dir.join("embedded.mobileprovision"),
        //     provisioning_profile.encoded_profile.as_ref(),
        // )?;

        if let Some(callback) = &progress_callback {
            callback(0.3).await;
        }

        sign::sign(
            &mut app,
            &cert_identity,
            &main_provisioning_profile,
            &mut provisioning_profiles,
            &team,
            progress_callback,
        )
        .await
        .context("Failed to sign app")?;

        info!("App signed!");

        let extracted = app.take_extracted_dir();
        Ok((app.bundle.bundle_dir.clone(), extracted))
    }

    #[cfg(feature = "install")]
    /// Sign and install an app to a device.
    /// This is more intended to be a helper function for simple use cases, for more complex scenarios you should call `sign_app` and `install_app` separately.
    pub async fn install_app<F, Fut>(
        &mut self,
        device_provider: &impl IdeviceProvider,
        app_path: PathBuf,
        // this is gross but will be replaced with proper entitlement handling later
        increased_memory_limit: bool,
        progress_callback: Option<F>,
    ) -> Result<(), Report>
    where
        F: Fn(f32) -> Fut,
        Fut: Future<Output = ()>,
    {
        let device_info = IdeviceInfo::from_device(device_provider).await?;

        let team = self.get_team().await?;
        self.dev_session
            .ensure_device_registered(&team, &device_info.name, &device_info.udid, None)
            .await?;

        let (signed_app_path, extracted_dir) = self
            .sign_app_internal(
                app_path,
                Some(team),
                increased_memory_limit,
                progress_callback,
            )
            .await?;
        let signed_guard = SignedApp {
            bundle_dir: signed_app_path.clone(),
            cleanup_dir: if self.delete_app_after_install {
                Some(extracted_dir.unwrap_or_else(|| signed_app_path.clone()))
            } else {
                None
            },
        };

        info!("Transferring App...");

        let last_logged_progress = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
        let install_res = crate::sideload::install::install_app(device_provider, signed_guard.path(), move |progress| {
            let mut prev = last_logged_progress.load(std::sync::atomic::Ordering::Relaxed);
            while progress >= prev + 10 {
                match last_logged_progress.compare_exchange_weak(
                    prev,
                    progress,
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        info!("Installing: {}%", progress);
                        break;
                    }
                    Err(actual) => prev = actual,
                }
            }
        })
        .await
        .context("Failed to install app on device");

        if self.delete_app_after_install {
            drop(signed_guard);
        }

        Ok(install_res?)
    }

    /// Get the developer team according to the configured team selection behavior
    pub async fn get_team(&mut self) -> Result<DeveloperTeam, Report> {
        if let Some(team) = &self.team {
            return Ok(team.clone());
        }
        let teams = self.dev_session.list_teams().await?;
        let team = match teams.len() {
            0 => {
                bail!("No developer teams available")
            }
            1 => teams.into_iter().next().ok_or_report()?,
            _ => {
                info!(
                    "Multiple developer teams found, {} as per configuration",
                    self.team_selection
                );
                match &self.team_selection {
                    TeamSelection::First => teams.into_iter().next().ok_or_report()?,
                    TeamSelection::PromptOnce(prompt_fn)
                    | TeamSelection::PromptAlways(prompt_fn) => {
                        let selection =
                            prompt_fn(&teams).ok_or_else(|| report!("No team selected"))?;
                        teams
                            .into_iter()
                            .find(|t| t.team_id == selection)
                            .ok_or_else(|| report!("No team found with ID {}", selection))?
                    }
                }
            }
        };
        if !matches!(&self.team_selection, TeamSelection::PromptAlways(_)) {
            self.team = Some(team.clone());
        }
        Ok(team)
    }

    pub fn get_dev_session(&mut self) -> &mut DeveloperSession {
        &mut self.dev_session
    }

    pub fn get_email(&self) -> &str {
        &self.apple_email
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn c5_p5_signed_app_drop_cleans_temp_dir() {
        let dir = std::env::temp_dir().join(format!("isideload-{}", uuid::Uuid::new_v4()));
        let bundle = dir.join("Payload").join("App.app");
        std::fs::create_dir_all(&bundle).unwrap();
        std::fs::write(bundle.join("Info.plist"), b"plist").unwrap();

        let signed = SignedApp {
            bundle_dir: bundle,
            cleanup_dir: Some(dir.clone()),
        };
        assert!(signed.path().exists());
        drop(signed);
        assert!(
            !dir.exists(),
            "Dropping SignedApp must permanently clean temporary isideload-* directory"
        );
    }
}
