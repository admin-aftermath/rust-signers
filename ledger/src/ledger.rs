use crate::constants::*;
use crate::device::SuiDevice;
use crate::errors::AppError;
use crate::path::build_bip32_key_payload;
use crate::types::*;
use base64::{Engine as _, engine::general_purpose};
use ledger_lib::info::Model;
use ledger_lib::transport::TcpInfo;
use ledger_lib::{Device, Filters, LedgerHandle, LedgerInfo, LedgerProvider, Transport};
use sui_sdk_types::Ed25519PublicKey;

// Global state for Ledger connection
pub type LedgerConnection = (LedgerHandle, ledger_lib::LedgerInfo);

pub enum ConnectionType {
    Auto,
    Tcp(u16),
}

/// A key id as the JSON-RPC protocol carries it.
///
/// Every Ledger derives keys along the same paths, so a path alone cannot say which device holds a
/// key. `<path>@<address prefix>` adds the leading hex digits of the key's Sui address: the signer
/// asks each connected Ledger for its key at `path` and uses the one whose address matches. A bare
/// `<path>` (the form older versions issued) only resolves while exactly one Ledger is connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyId<'a> {
    pub path: &'a str,
    pub fingerprint: Option<&'a str>,
}

/// How many hex digits of the Sui address a reported key id carries.
const FINGERPRINT_LEN: usize = 8;

impl<'a> KeyId<'a> {
    /// Split a key id into its path and, when it has one, its fingerprint: at least
    /// [`FINGERPRINT_LEN`] hex digits, with or without a leading `0x`.
    pub fn parse(key_id: &'a str) -> Result<Self, AppError> {
        let Some((path, fingerprint)) = key_id.rsplit_once('@') else {
            return Ok(Self {
                path: key_id,
                fingerprint: None,
            });
        };
        let fingerprint = fingerprint.strip_prefix("0x").unwrap_or(fingerprint);
        // A Sui address is 64 hex digits; anything shorter than the reported prefix could match
        // a device by chance.
        if !(FINGERPRINT_LEN..=64).contains(&fingerprint.len())
            || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(AppError::InvalidKeyId(key_id.to_string()));
        }
        Ok(Self {
            path,
            fingerprint: Some(fingerprint),
        })
    }

    /// Whether a key with this Sui address is the one the key id names.
    pub fn names(&self, sui_address: &str) -> bool {
        self.fingerprint.is_none_or(|fingerprint| {
            address_hex(sui_address).starts_with(&fingerprint.to_ascii_lowercase())
        })
    }
}

fn address_hex(sui_address: &str) -> String {
    sui_address
        .strip_prefix("0x")
        .unwrap_or(sui_address)
        .to_ascii_lowercase()
}

/// Rewrite a key's id from its bare path to the device-specific `<path>@<address prefix>` form.
pub fn with_device_key_id(mut key: PublicKeyResponse) -> PublicKeyResponse {
    let address = address_hex(&key.sui_address);
    let fingerprint = &address[..FINGERPRINT_LEN.min(address.len())];
    key.key_id = format!("{}@{fingerprint}", key.key_id);
    key
}

/// The Ledgers to use: those connected over USB, or, when there are none, those found over
/// Bluetooth. Bluetooth is only scanned as a fallback so that a plugged-in Ledger is never held
/// up by, or confused with, others in range. Local TCP listeners (the emulator's transport) are
/// never looked for here: only [`ConnectionType::Tcp`] reaches one.
async fn list_devices(provider: &mut LedgerProvider) -> Result<Vec<LedgerInfo>, AppError> {
    let usb = provider.list(Filters::Hid).await?;
    if !usb.is_empty() {
        return Ok(usb);
    }
    // Bluetooth being off or unavailable just means there is nothing to find there.
    Ok(provider.list(Filters::Ble).await.unwrap_or_default())
}

/// Connect to every Ledger that can be reached: the emulator for [`ConnectionType::Tcp`], and
/// otherwise each Ledger [`list_devices`] finds. Devices that cannot be opened are skipped; none
/// at all is [`AppError::DeviceNotFound`].
pub async fn get_connections(
    connection_type: ConnectionType,
) -> Result<Vec<LedgerConnection>, AppError> {
    if let ConnectionType::Tcp(port) = connection_type {
        let connection = get_tcp_connection(port).await.map_err(|_| {
            AppError::DeviceConnection("Failed to connect to Ledger device over TCP".to_string())
        })?;
        return Ok(vec![connection]);
    }

    let mut provider = LedgerProvider::init().await;

    // Give the provider worker thread time to initialize
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let devices = list_devices(&mut provider).await?;
    let mut connections = Vec::with_capacity(devices.len());
    let mut first_error = None;
    for info in devices {
        match provider.connect(info.clone()).await {
            Ok(ledger) => connections.push((ledger, info)),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }

    match (connections.is_empty(), first_error) {
        (false, _) => Ok(connections),
        (true, Some(e)) => Err(AppError::DeviceConnection(format!(
            "Failed to connect to Ledger device: {e}"
        ))),
        (true, None) => Err(AppError::DeviceNotFound),
    }
}

/// The connection to the Ledger holding the key `key_id` names.
///
/// Each connected device is asked (silently, nothing shows on its screen) for its key at the
/// path, and [`choose`] picks among the answers.
pub async fn select_connection(
    connections: Vec<LedgerConnection>,
    key_id: &str,
) -> Result<LedgerConnection, AppError> {
    let key = KeyId::parse(key_id)?;
    // Reject a malformed path up front, so it is not mistaken for a key that is not connected.
    build_bip32_key_payload(key.path)?;

    let mut connections = connections;
    let mut answers = Vec::with_capacity(connections.len());
    for connection in &mut connections {
        answers.push(
            get_public_key(key.path, &mut connection.0)
                .await
                .map(|candidate| candidate.sui_address),
        );
    }
    let chosen = choose(&key, key_id, answers)?;
    Ok(connections.swap_remove(chosen))
}

/// Which device holds the key `key` names, given each device's answer for its address at the
/// key's path (an error when the device is locked or has no Sui app open).
///
/// With a fingerprint, the device whose address matches. Without one, the only device that
/// answered; several distinct ones is an error rather than a guess. When no device fits and one
/// could not answer, its error is returned, since it may be the one that holds the key; "not
/// connected" is kept for when every connected device answered and none matched.
fn choose(
    key: &KeyId,
    key_id: &str,
    answers: Vec<Result<String, AppError>>,
) -> Result<usize, AppError> {
    let mut answered: Vec<(usize, String)> = Vec::new();
    let mut first_error = None;
    for (index, answer) in answers.into_iter().enumerate() {
        match answer {
            // One device can be listed more than once; the same key is the same device.
            Ok(address) if answered.iter().any(|(_, seen)| *seen == address) => {}
            Ok(address) => answered.push((index, address)),
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }

    if key.fingerprint.is_some() {
        return match answered.iter().find(|(_, address)| key.names(address)) {
            Some((index, _)) => Ok(*index),
            None => {
                Err(first_error.unwrap_or_else(|| AppError::KeyNotConnected(key_id.to_string())))
            }
        };
    }
    match answered.as_slice() {
        [(index, _)] => Ok(*index),
        [] => Err(first_error.unwrap_or(AppError::DeviceNotFound)),
        several => Err(AppError::MultipleDevices(several.len())),
    }
}

pub async fn get_connection(
    connection_type: ConnectionType,
) -> Result<(LedgerHandle, ledger_lib::LedgerInfo), AppError> {
    if let ConnectionType::Tcp(port) = connection_type {
        return get_tcp_connection(port).await.map_err(|_| {
            AppError::DeviceConnection("Failed to connect to Ledger device over TCP".to_string())
        });
    }

    let mut provider = LedgerProvider::init().await;

    // Give the provider worker thread time to initialize
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let devices = list_devices(&mut provider).await?;

    if devices.is_empty() {
        return Err(AppError::DeviceNotFound);
    }

    let hardware_device_info = devices[0].clone(); // Store hardware info
    let ledger = provider.connect(devices[0].clone()).await.map_err(|e| {
        AppError::DeviceConnection(format!("Failed to connect to Ledger device: {e}"))
    })?;

    // Return the working connection with hardware info
    Ok((ledger, hardware_device_info))
}

pub async fn get_tcp_connection(port: u16) -> Result<LedgerConnection, anyhow::Error> {
    let mut provider = LedgerProvider::init().await;

    // Give the provider worker thread time to initialize
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let ledger_info = LedgerInfo {
        model: Model::NanoSPlus,
        conn: TcpInfo {
            addr: format!("127.0.0.1:{}", port).parse().unwrap(),
        }
        .into(),
    };

    let ledger = provider.connect(ledger_info.clone()).await.map_err(|e| {
        AppError::DeviceConnection(format!("Failed to connect to Ledger device: {e}"))
    })?;

    // Return the working connection with hardware info
    Ok((ledger, ledger_info))
}

pub async fn get_public_key(
    derivation_path: &str,
    ledger: &mut LedgerHandle,
) -> Result<PublicKeyResponse, AppError> {
    // Get public key using Sui trait with chunking protocol (no display on device)
    let response_data = ledger.sui_get_public_key(derivation_path, false).await?;

    if response_data.is_empty() {
        return Err(AppError::PublicKeyFailed(
            "Empty response from Ledger device".to_string(),
        ));
    }

    // Parse Sui response format: [key_size][public_key][address_size][address]
    let key_size = response_data[0] as usize;

    if response_data.len() < 1 + key_size {
        return Err(AppError::PublicKeyFailed(
            "Invalid response from Ledger device".to_string(),
        ));
    }

    // Extract public key
    let public_key_bytes = &response_data[1..1 + key_size];

    let public_key_b64 = general_purpose::STANDARD.encode(public_key_bytes);

    // Create Ed25519PublicKey from raw bytes and derive address
    let pubkey_array: [u8; 32] = public_key_bytes
        .try_into()
        .map_err(|_| AppError::PublicKeyFailed("Invalid public key length".to_string()))?;
    let ed25519_pubkey = Ed25519PublicKey::new(pubkey_array);

    // Derive Sui address
    let sui_address = ed25519_pubkey.derive_address();

    let response = PublicKeyResponse {
        key_id: derivation_path.to_string(),
        public_key: PublicKey::Ed25519(public_key_b64),
        sui_address: sui_address.to_string(),
    };

    Ok(response)
}

pub async fn sign_transaction(
    derivation_path: String,
    transaction_bytes: &str,
    connection: &mut LedgerConnection,
) -> Result<SignatureResponse, AppError> {
    let ledger = &mut connection.0;
    // Parse derivation path
    let path_data = build_bip32_key_payload(&derivation_path)?;

    // Decode transaction bytes from base64
    let tx_bytes = general_purpose::STANDARD
        .decode(transaction_bytes)
        .map_err(|e| {
            AppError::InvalidTransaction(format!("Invalid base64 transaction bytes: {e}"))
        })?;

    // Prepare transaction data with intent
    let mut message_with_intent = vec![0x00, 0x00, 0x00]; // TransactionData intent
    message_with_intent.extend_from_slice(&tx_bytes);

    let pub_key_response = ledger.sui_get_public_key(&derivation_path, false).await?;

    if pub_key_response.is_empty() {
        return Err(AppError::PublicKeyFailed(
            "Empty public key response from Ledger device".to_string(),
        ));
    }

    // Parse Sui response format: [key_size][public_key][address_size][address]
    let key_size = pub_key_response[0] as usize;
    if pub_key_response.len() < 1 + key_size || key_size != 32 {
        return Err(AppError::PublicKeyFailed(
            "Invalid public key response from Ledger device".to_string(),
        ));
    }

    // let public_key_bytes = &pub_key_response[1..1 + key_size];

    // Transaction payload with length prefix (like TypeScript)
    let raw_txn = message_with_intent;

    let mut hash_size = vec![0u8; 4];
    hash_size[..4].copy_from_slice(&(raw_txn.len() as u32).to_le_bytes()); // Little-endian like TypeScript
    let mut payload_txn = hash_size;
    payload_txn.extend_from_slice(&raw_txn);

    // Build payloads array: [transaction_payload, bip32_key_payload]
    let payloads = vec![payload_txn, path_data];

    let signature_data = ledger
        .send_chunks(
            SUI_APP_CLA,
            SIGN_TRANSACTION_INS,
            0x00, // P1
            0x00, // P2
            payloads,
        )
        .await?;

    let pub_key_for_sig = ledger.sui_get_public_key(&derivation_path, false).await?;
    if pub_key_for_sig.is_empty() {
        return Err(AppError::PublicKeyFailed(
            "Empty public key response for signature assembly".to_string(),
        ));
    }

    // Parse public key from response
    let key_size = pub_key_for_sig[0] as usize;
    if pub_key_for_sig.len() < 1 + key_size || key_size != 32 {
        return Err(AppError::PublicKeyFailed(
            "Invalid public key response for signature assembly".to_string(),
        ));
    }

    let public_key_for_sig = &pub_key_for_sig[1..1 + key_size];
    let pubkey_array: [u8; 32] = public_key_for_sig
        .try_into()
        .map_err(|_| AppError::PublicKeyFailed("Invalid public key length".to_string()))?;
    let ed25519_pubkey = Ed25519PublicKey::new(pubkey_array);
    let mut sui_signature = vec![0x00]; // Ed25519 flag
    sui_signature.extend_from_slice(&signature_data); // Raw signature from Ledger
    sui_signature.extend_from_slice(ed25519_pubkey.inner()); // Public key bytes
    Ok(SignatureResponse {
        signature: general_purpose::STANDARD.encode(&sui_signature),
    })
}

pub async fn get_device_info(connection: &mut LedgerConnection) -> Result<DeviceInfo, AppError> {
    let ledger = &mut connection.0;
    let hardware_info = &mut connection.1;

    // Get general device info
    let extended_timeout = std::time::Duration::from_secs(10);
    let app_info = ledger.app_info(extended_timeout).await.map_err(|e| {
        AppError::DeviceInfoFailed(format!("Failed to get device information: {e}"))
    })?;

    let sui_version = ledger
        .sui_get_version()
        .await
        .map_err(|e| AppError::DeviceInfoFailed(format!("Failed to get Sui app version: {e}")))?;

    let sui_version_string = format!("{}.{}.{}", sui_version.0, sui_version.1, sui_version.2);

    // Extract hardware information
    let hardware_model = format!("{:?}", hardware_info.model);

    // For now, provide basic connection information
    // The ledger-lib API doesn't expose detailed connection info through pattern matching
    let connection_type = "Connected".to_string();
    let usb_vendor_id: Option<u16> = None;
    let usb_product_id: Option<u16> = None;
    let usb_path: Option<String> = None;

    let device_info_response = DeviceInfo {
        device_name: app_info.name,
        device_version: app_info.version,
        sui_app_version: sui_version_string,
        sui_app_major: sui_version.0,
        sui_app_minor: sui_version.1,
        sui_app_patch: sui_version.2,
        hardware_model,
        connection_type,
        usb_vendor_id,
        usb_product_id,
        usb_path,
    };

    Ok(device_info_response)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDRESS: &str = "0x5e93a736d04fbb25737aa40bee40171ef79f65fae833749e3c089fe7cc2161f1";

    fn key(key_id: &str) -> PublicKeyResponse {
        PublicKeyResponse {
            key_id: key_id.to_string(),
            public_key: PublicKey::Ed25519(String::new()),
            sui_address: ADDRESS.to_string(),
        }
    }

    #[test]
    fn a_key_id_splits_into_path_and_fingerprint() {
        assert_eq!(
            KeyId::parse("m/44'/784'/0'/0'/1'@5e93a736").unwrap(),
            KeyId {
                path: "m/44'/784'/0'/0'/1'",
                fingerprint: Some("5e93a736"),
            }
        );
        // A leading `0x` is tolerated.
        assert_eq!(
            KeyId::parse("m/44'/784'/0'/0'/1'@0x5e93a736")
                .unwrap()
                .fingerprint,
            Some("5e93a736")
        );
        // The bare path earlier versions issued names no device.
        assert_eq!(
            KeyId::parse("m/44'/784'/0'/0'/1'").unwrap(),
            KeyId {
                path: "m/44'/784'/0'/0'/1'",
                fingerprint: None,
            }
        );
    }

    #[test]
    fn a_fingerprint_must_be_at_least_eight_hex_digits() {
        let path = "m/44'/784'/0'/0'/0'";
        for suffix in ["", "5", "5e93a73", "zzzzzzzz", "0x", "5e93a736 "] {
            let key_id = format!("{path}@{suffix}");
            assert!(
                matches!(KeyId::parse(&key_id), Err(AppError::InvalidKeyId(id)) if id == key_id),
                "{key_id}"
            );
        }
        let too_long = format!("{path}@{}", "a".repeat(65));
        assert!(KeyId::parse(&too_long).is_err());

        let rpc: signer_types::JsonRpcErrorObject =
            (&KeyId::parse(&format!("{path}@5")).unwrap_err()).into();
        assert_eq!(rpc.code, -32602);
    }

    #[test]
    fn a_fingerprint_names_only_the_matching_address() {
        let path = "m/44'/784'/0'/0'/0'";
        let parse = |suffix: &str| format!("{path}@{suffix}");
        assert!(KeyId::parse(&parse("5e93a736")).unwrap().names(ADDRESS));
        assert!(KeyId::parse(&parse("5E93A736")).unwrap().names(ADDRESS));
        // A longer prefix is fine, as long as it is a prefix.
        assert!(KeyId::parse(&parse("5e93a736d04f")).unwrap().names(ADDRESS));
        assert!(!KeyId::parse(&parse("deadbeef")).unwrap().names(ADDRESS));
        // Without a fingerprint there is nothing to tell devices apart by.
        assert!(KeyId::parse(path).unwrap().names(ADDRESS));
    }

    #[test]
    fn a_reported_key_id_round_trips() {
        let reported = with_device_key_id(key("m/44'/784'/0'/0'/0'"));
        assert_eq!(reported.key_id, "m/44'/784'/0'/0'/0'@5e93a736");

        let parsed = KeyId::parse(&reported.key_id).unwrap();
        assert_eq!(parsed.path, "m/44'/784'/0'/0'/0'");
        assert!(parsed.names(&reported.sui_address));
    }

    const OTHER: &str = "0xdeadbeef00000000000000000000000000000000000000000000000000000000";

    fn pick(key_id: &str, answers: Vec<Result<&str, AppError>>) -> Result<usize, AppError> {
        let answers = answers
            .into_iter()
            .map(|answer| answer.map(str::to_string))
            .collect();
        choose(&KeyId::parse(key_id).unwrap(), key_id, answers)
    }

    #[test]
    fn a_fingerprint_picks_the_device_whose_address_matches() {
        let key_id = "m/44'/784'/0'/0'/0'@5e93a736";
        assert_eq!(pick(key_id, vec![Ok(OTHER), Ok(ADDRESS)]).unwrap(), 1);
        // A device that cannot answer does not get in the way of the one that holds the key.
        assert_eq!(
            pick(key_id, vec![Err(AppError::DeviceTimeout), Ok(ADDRESS)]).unwrap(),
            1
        );
        // Every device answered and none holds it: the key is not connected.
        assert!(matches!(
            pick(key_id, vec![Ok(OTHER)]),
            Err(AppError::KeyNotConnected(id)) if id == key_id
        ));
        let rpc: signer_types::JsonRpcErrorObject =
            (&pick(key_id, vec![Ok(OTHER)]).unwrap_err()).into();
        assert_eq!(rpc.code, crate::errors::KEY_NOT_CONNECTED_ERROR_CODE);
    }

    #[test]
    fn a_device_that_cannot_answer_is_not_reported_as_not_connected() {
        // A locked Ledger may be the one holding the key: say why it could not answer.
        let key_id = "m/44'/784'/0'/0'/0'@5e93a736";
        assert!(matches!(
            pick(key_id, vec![Err(AppError::DeviceTimeout)]),
            Err(AppError::DeviceTimeout)
        ));
        assert!(matches!(
            pick(key_id, vec![Ok(OTHER), Err(AppError::DeviceTimeout)]),
            Err(AppError::DeviceTimeout)
        ));
        assert!(matches!(
            pick("m/44'/784'/0'/0'/0'", vec![Err(AppError::DeviceTimeout)]),
            Err(AppError::DeviceTimeout)
        ));
    }

    #[test]
    fn a_bare_path_needs_exactly_one_answering_device() {
        let key_id = "m/44'/784'/0'/0'/0'";
        assert_eq!(pick(key_id, vec![Ok(ADDRESS)]).unwrap(), 0);
        // The same device listed twice is still one device.
        assert_eq!(pick(key_id, vec![Ok(ADDRESS), Ok(ADDRESS)]).unwrap(), 0);
        // An entry that cannot answer is not counted as a second Ledger.
        assert_eq!(
            pick(key_id, vec![Err(AppError::DeviceTimeout), Ok(ADDRESS)]).unwrap(),
            1
        );
        let err = pick(key_id, vec![Ok(ADDRESS), Ok(OTHER)]).unwrap_err();
        assert!(matches!(err, AppError::MultipleDevices(2)));
        let rpc: signer_types::JsonRpcErrorObject = (&err).into();
        assert_eq!(rpc.code, crate::errors::MULTIPLE_DEVICES_ERROR_CODE);
        assert!(matches!(
            pick(key_id, vec![]),
            Err(AppError::DeviceNotFound)
        ));
    }
}
