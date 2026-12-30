// Serialization/Desieralization borrowed from https://github.com/SideStore/apple-private-apis/blob/master/omnisette/src/remote_anisette_v3.rs

use plist::Data;
use rand::random;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use uuid::Uuid;

fn bin_serialize<S>(x: &[u8], s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    s.serialize_bytes(x)
}

fn bin_serialize_opt<S>(x: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    x.clone().map(Data::new).serialize(s)
}

fn bin_deserialize_opt<'de, D>(d: D) -> Result<Option<Vec<u8>>, D::Error>
where
    D: Deserializer<'de>,
{
    let s: Option<Data> = Deserialize::deserialize(d)?;
    Ok(s.map(|i| i.into()))
}

fn bin_deserialize_16<'de, D>(d: D) -> Result<[u8; 16], D::Error>
where
    D: Deserializer<'de>,
{
    let s: Data = Deserialize::deserialize(d)?;
    let bytes: Vec<u8> = s.into();
    bytes
        .try_into()
        .map_err(|v: Vec<u8>| serde::de::Error::invalid_length(v.len(), &"16 bytes"))
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AnisetteState {
    #[serde(
        serialize_with = "bin_serialize",
        deserialize_with = "bin_deserialize_16"
    )]
    pub keychain_identifier: [u8; 16],
    #[serde(
        serialize_with = "bin_serialize_opt",
        deserialize_with = "bin_deserialize_opt"
    )]
    pub adi_pb: Option<Vec<u8>>,
}

impl Default for AnisetteState {
    fn default() -> Self {
        AnisetteState {
            keychain_identifier: random::<[u8; 16]>(),
            adi_pb: None,
        }
    }
}

impl AnisetteState {
    pub fn new() -> AnisetteState {
        AnisetteState::default()
    }

    pub fn is_provisioned(&self) -> bool {
        self.adi_pb.is_some()
    }

    pub fn get_md_lu(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.keychain_identifier);
        hasher.finalize().into()
    }

    pub fn get_device_id(&self) -> String {
        Uuid::from_bytes(self.keychain_identifier).to_string()
    }
}

#[cfg(test)]
mod audit_tests {
    use super::AnisetteState;

    #[test]
    fn anisette_state_rejects_malformed_keychain_identifier_without_panic() {
        let plist_15_bytes = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>keychain_identifier</key>
    <data>MTIzNDU2Nzg5MDEyMzQ1</data>
    <key>adi_pb</key>
    <data>AQID</data>
</dict>
</plist>"#;
        assert!(
            plist::from_bytes::<AnisetteState>(plist_15_bytes.as_bytes()).is_err(),
            "15-byte keychain_identifier must return Err rather than panicking"
        );

        let plist_17_bytes = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>keychain_identifier</key>
    <data>MTIzNDU2Nzg5MDEyMzQ1Njc=</data>
</dict>
</plist>"#;
        assert!(
            plist::from_bytes::<AnisetteState>(plist_17_bytes.as_bytes()).is_err(),
            "17-byte keychain_identifier must return Err"
        );

        let plist_string_15 = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>keychain_identifier</key>
    <string>123456789012345</string>
</dict>
</plist>"#;
        assert!(
            plist::from_bytes::<AnisetteState>(plist_string_15.as_bytes()).is_err(),
            "15-byte string keychain_identifier must return Err"
        );
    }
}
