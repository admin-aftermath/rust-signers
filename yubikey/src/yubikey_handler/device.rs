use super::{slot_number, DeviceMetadata, GeneratedKeyInfo, SmartCard};

use crate::error::SignerError;
use fastcrypto::encoding::{Base64, Encoding, Hex};
use fastcrypto::hash::{Blake2b256, HashFunction, Sha256};
use fastcrypto::secp256r1::Secp256r1PublicKey;
use fastcrypto::traits::ToFromBytes;
use shared_crypto::intent::{Intent, IntentMessage};
use signer_types::*;
use sui_types::crypto::SignatureScheme;
use sui_types::transaction::TransactionData;
use tracing::info;
use yubikey::piv::{generate, sign_data, AlgorithmId, RetiredSlotId, SlotId};
use yubikey::reader::Context;
use yubikey::{MgmKey, PinPolicy, TouchPolicy, YubiKey};

pub struct RealSmartCard {
    device: YubiKey,
}

impl RealSmartCard {
    /// Every YubiKey connected right now, with its serial number, ordered by serial.
    ///
    /// Unlike [`YubiKey::open`], which refuses to choose when it finds more than one device, this
    /// opens all of them so the caller can address each by serial. Readers that are not a YubiKey,
    /// or that another program holds exclusively, are skipped.
    pub fn connected() -> Result<Vec<(u32, Self)>, SignerError> {
        let mut readers = Context::open()?;
        let mut devices: Vec<(u32, Self)> = readers
            .iter()?
            .filter_map(|reader| reader.open().ok())
            .map(|device| (device.serial().0, Self { device }))
            .collect();
        devices.sort_by_key(|(serial, _)| *serial);
        Ok(devices)
    }
}

impl SmartCard for RealSmartCard {
    fn authenticate(&mut self, key: MgmKey) -> Result<(), SignerError> {
        self.device
            .authenticate(key)
            .map_err(|_| SignerError::AuthenticationFailed)
    }

    fn metadata(&mut self, slot: SlotId) -> Result<DeviceMetadata, SignerError> {
        let meta = yubikey::piv::metadata(&mut self.device, slot)?;
        let public_key = meta
            .public
            .ok_or(SignerError::NoPublicKey)?
            .subject_public_key
            .as_bytes()
            .ok_or(SignerError::PublicKeyMalformed)?
            .to_vec();
        Ok(DeviceMetadata { public_key })
    }

    fn generate(
        &mut self,
        slot: SlotId,
        alg: AlgorithmId,
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
    ) -> Result<GeneratedKeyInfo, SignerError> {
        let key = generate(&mut self.device, slot, alg, pin_policy, touch_policy)
            .map_err(|_| SignerError::KeyGenerationFailed)?;
        let public_key = key
            .subject_public_key
            .as_bytes()
            .ok_or(SignerError::PublicKeyMalformed)?
            .to_vec();
        Ok(GeneratedKeyInfo { public_key })
    }

    fn sign_data(
        &mut self,
        digest: &[u8],
        alg: AlgorithmId,
        slot: SlotId,
    ) -> Result<Vec<u8>, SignerError> {
        let sig = sign_data(&mut self.device, digest, alg, slot)
            .map_err(|_| SignerError::SignatureFailed)?;
        Ok(sig.to_vec())
    }

    fn verify_pin(&mut self, pin: &[u8]) -> Result<(), SignerError> {
        self.device
            .verify_pin(pin)
            .map_err(|_| SignerError::AuthenticationFailed)
    }

    fn import_key(
        &mut self,
        slot: SlotId,
        key_data: &[u8],
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
    ) -> Result<GeneratedKeyInfo, SignerError> {
        // 1. Import the private key
        // Using `yubikey::piv::import_key` which is available with "untested" feature or standard in 0.8.0?
        // If "untested" feature enabled, it should work.

        yubikey::piv::import_ecc_key(
            &mut self.device,
            slot,
            AlgorithmId::EccP256,
            key_data,
            touch_policy,
            pin_policy,
        )?;

        // 2. Derive public key to return
        use p256::elliptic_curve::sec1::ToEncodedPoint;

        let secret_key =
            p256::SecretKey::from_slice(key_data).map_err(|_| SignerError::KeyImportFailed)?;
        let public_key_obj = secret_key.public_key();
        let public_key_bytes = public_key_obj.to_encoded_point(false).as_bytes().to_vec();

        Ok(GeneratedKeyInfo {
            public_key: public_key_bytes,
        })
    }
}

pub struct YubiKeyHandler {
    device: Box<dyn SmartCard>,
    /// The device's serial number. Key ids it reports are `<serial>:<slot>` when known.
    serial: Option<u32>,
    verbose: bool,
}

fn slot_description(slot: SlotId) -> &'static str {
    match slot {
        SlotId::Authentication => "authentication slot",
        SlotId::Signature => "signature slot",
        SlotId::KeyManagement => "key management slot",
        SlotId::CardAuthentication => "card authentication slot",
        SlotId::Attestation => "attestation slot",
        SlotId::Management(_) => "management slot",
        SlotId::Retired(retired_slot) => match retired_slot {
            RetiredSlotId::R1 => "slot 1",
            RetiredSlotId::R2 => "slot 2",
            RetiredSlotId::R3 => "slot 3",
            RetiredSlotId::R4 => "slot 4",
            RetiredSlotId::R5 => "slot 5",
            RetiredSlotId::R6 => "slot 6",
            RetiredSlotId::R7 => "slot 7",
            RetiredSlotId::R8 => "slot 8",
            RetiredSlotId::R9 => "slot 9",
            RetiredSlotId::R10 => "slot 10",
            RetiredSlotId::R11 => "slot 11",
            RetiredSlotId::R12 => "slot 12",
            RetiredSlotId::R13 => "slot 13",
            RetiredSlotId::R14 => "slot 14",
            RetiredSlotId::R15 => "slot 15",
            RetiredSlotId::R16 => "slot 16",
            RetiredSlotId::R17 => "slot 17",
            RetiredSlotId::R18 => "slot 18",
            RetiredSlotId::R19 => "slot 19",
            RetiredSlotId::R20 => "slot 20",
        },
    }
}

impl YubiKeyHandler {
    pub fn new_with_device(device: Box<dyn SmartCard>, verbose: bool) -> Self {
        Self {
            device,
            serial: None,
            verbose,
        }
    }

    /// Record the device's serial number, so its key ids name the device.
    pub fn with_serial(mut self, serial: u32) -> Self {
        self.serial = Some(serial);
        self
    }

    pub fn serial(&self) -> Option<u32> {
        self.serial
    }
    pub fn import_key(
        &mut self,
        slot: SlotId,
        key_data: &[u8],
        pin_policy: PinPolicy,
        touch_policy: TouchPolicy,
        force: bool,
    ) -> Result<(), SignerError> {
        self.device.authenticate(MgmKey::default())?;

        // metadata check
        let existing = self.device.metadata(slot).is_ok();

        if existing && !force {
            return Err(SignerError::KeyAlreadyExists);
        }

        if self.verbose {
            println!("Importing Key on {}", slot_description(slot));
        }

        let key_info = self
            .device
            .import_key(slot, key_data, pin_policy, touch_policy)?;

        if self.verbose {
            println!("Key imported successfully");
            info!("Public key info: {:?}", key_info);
        }

        // Perform the same post-import logging as generate_key?
        // Let's print the address immediately to be helpful.

        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key_info.public_key)
            .map_err(|_| SignerError::UnexpectedKeyType)?;
        let binding = vk.to_encoded_point(true);
        let pk_bytes = binding.as_bytes();
        if self.verbose {
            info!("Public key bytes: {:?}", pk_bytes);
        }

        let secp_pk = Secp256r1PublicKey::from_bytes(pk_bytes).unwrap();
        let mut sui_pk = vec![SignatureScheme::Secp256r1.flag()];
        sui_pk.extend(secp_pk.as_ref());

        let mut suiaddress_hash = Blake2b256::new();
        suiaddress_hash.update(sui_pk);
        let sui_address = suiaddress_hash.finalize().digest;

        if self.verbose {
            println!("Sui Address: 0x{}", Hex::encode(sui_address));
        }

        Ok(())
    }

    pub fn generate_key(
        &mut self,
        slot: SlotId,
        mgmt_key: Option<MgmKey>,
        force: bool,
    ) -> Result<(), SignerError> {
        let algorithm = AlgorithmId::EccP256;

        self.device.authenticate(mgmt_key.unwrap_or_default())?;
        let existing_data = self.device.metadata(slot).ok();
        if existing_data.is_some() && !force {
            return Err(SignerError::KeyAlreadyExists);
        }
        if self.verbose {
            println!("Generating Key on {}", slot_description(slot));
        }

        let key_info =
            self.device
                .generate(slot, algorithm, PinPolicy::Once, TouchPolicy::Always)?;
        if self.verbose {
            println!("Key generated successfully");
            info!("Public key info: {:?}", key_info);
        }

        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&key_info.public_key)
            .map_err(|_| SignerError::UnexpectedKeyType)?;
        let binding = vk.to_encoded_point(true);
        let pk_bytes = binding.as_bytes();
        if self.verbose {
            info!("Public key bytes: {:?}", pk_bytes);
        }

        let secp_pk = Secp256r1PublicKey::from_bytes(pk_bytes).unwrap();
        let mut sui_pk = vec![SignatureScheme::Secp256r1.flag()];
        sui_pk.extend(secp_pk.as_ref());

        let mut suiaddress_hash = Blake2b256::new();
        suiaddress_hash.update(sui_pk);
        let sui_address = suiaddress_hash.finalize().digest;

        if self.verbose {
            println!("Sui Address: 0x{}", Hex::encode(sui_address));
        }
        Ok(())
    }

    #[allow(dead_code)]
    pub fn metadata(&mut self, slot: SlotId) -> Result<DeviceMetadata, SignerError> {
        self.device.metadata(slot)
    }

    /// Whether `slot` holds no key at all, so that a new one can go there without destroying
    /// anything. A slot whose key this signer cannot use (RSA, P-384, Ed25519) is not empty.
    ///
    /// A card answers for an empty slot with an error status, which the `yubikey` crate reports as
    /// [`yubikey::Error::GenericError`] along with every other status it has no name for. Failing
    /// to reach the card, or firmware too old to say, is an error: the slot may well hold a key.
    pub fn is_empty(&mut self, slot: SlotId) -> Result<bool, SignerError> {
        use yubikey::Error::{GenericError, NotSupported, PcscError};

        match self.device.metadata(slot) {
            Err(SignerError::YubiKey(GenericError)) => Ok(true),
            Err(e @ SignerError::YubiKey(NotSupported | PcscError { .. })) => Err(e),
            Ok(_) | Err(_) => Ok(false),
        }
    }

    pub fn get_public_key(&mut self, slot: SlotId) -> Result<PublicKeyResponse, SignerError> {
        let metadata = self.device.metadata(slot)?;
        // Metadata now directly contains public key bytes (DeviceMetadata)

        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&metadata.public_key)
            .map_err(|_| SignerError::UnexpectedKeyType)?;
        let binding = vk.to_encoded_point(true);
        let pk_bytes = binding.as_bytes();

        let secp_pk = Secp256r1PublicKey::from_bytes(pk_bytes).unwrap();
        let mut sui_pk = vec![SignatureScheme::Secp256r1.flag()];
        sui_pk.extend(secp_pk.as_ref());

        let mut suiaddress_hash = Blake2b256::new();
        suiaddress_hash.update(sui_pk);
        let sui_address = suiaddress_hash.finalize().digest;

        let key_id = match self.serial {
            Some(serial) => format!("{serial}:{}", slot_number(slot)),
            None => slot_number(slot),
        };

        let public_key_b64 = Base64::encode(pk_bytes);

        Ok(PublicKeyResponse {
            key_id,
            public_key: PublicKey::Secp256r1(public_key_b64),
            sui_address: format!("0x{}", Hex::encode(sui_address)),
        })
    }

    pub fn sign_transaction(
        &mut self,
        slot: SlotId,
        data: &str,
        pin: &str,
    ) -> Result<String, SignerError> {
        let algorithm = AlgorithmId::EccP256;

        // Check if key exists (implicitly by getting metadata)
        let metadata = self.device.metadata(slot)?;

        let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&metadata.public_key)
            .map_err(|_| SignerError::UnexpectedKeyType)?;
        let binding = vk.to_encoded_point(true);
        let pk_bytes = binding.as_bytes();

        let msg: TransactionData =
            bcs::from_bytes(&Base64::decode(data).map_err(|_| SignerError::SignatureFailed)?)
                .map_err(|_| SignerError::SignatureFailed)?;
        let intent_msg = IntentMessage::new(Intent::sui_transaction(), msg);
        let mut hasher = Blake2b256::new();
        hasher.update(bcs::to_bytes(&intent_msg).map_err(|_| SignerError::SignatureFailed)?);
        let digest = hasher.finalize().digest;

        let mut hasher2 = Sha256::default();
        hasher2.update(digest);
        let sha_digest = hasher2.finalize().digest;

        self.device.verify_pin(pin.as_bytes())?;

        if self.verbose {
            eprintln!("[*] Please touch your yubikey....");
        }

        let sig_bytes = self.device.sign_data(&sha_digest, algorithm, slot)?;
        let sig = p256::ecdsa::Signature::from_der(&sig_bytes)
            .map_err(|_| SignerError::SignatureFailed)?;
        let normalized_sig = sig.normalize_s().unwrap_or(sig);

        let mut flag = vec![SignatureScheme::Secp256r1.flag()];
        flag.extend(normalized_sig.to_bytes());
        flag.extend(pk_bytes);

        let serialized_sig = Base64::encode(&flag);
        if self.verbose {
            println!(
                "Serialized signature (`flag || sig || pk` in Base64): {:?}",
                serialized_sig
            );
        }
        Ok(serialized_sig)
    }
}
