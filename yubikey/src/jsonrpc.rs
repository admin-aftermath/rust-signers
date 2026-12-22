use crate::error::{AppError, SignerError};
use crate::yubikey_handler::{from_slot_input, resolve_pin, select_device, KeyId, YubiKeyHandler};
use crate::yubikey_signer::secp256r1_key_bytes;
use bip39::{Language, Mnemonic, MnemonicType, Seed};
use serde_json::{to_value, Value};
use signer_types::*;
use std::io::{BufRead, Write};
use sui_keys::key_derive::derive_key_pair_from_path;
use sui_types::crypto::SignatureScheme;
use yubikey::piv::SlotId;
use yubikey::{PinPolicy, TouchPolicy};

/// Answer the one request `buf_reader` holds on `out`. `open_devices` is only called once the
/// request has been read, so that its failure is reported under the request's id.
pub(crate) fn process_call_command<R: BufRead, W: Write>(
    open_devices: impl FnOnce() -> Result<Vec<YubiKeyHandler>, AppError>,
    buf_reader: R,
    out: &mut W,
) -> Result<(), AppError> {
    let JsonRpcRequest {
        jsonrpc: _,
        method,
        params,
        id,
    } = match read_json_line(buf_reader) {
        Ok(resp) => resp,
        Err(e) => {
            let app_err = AppError::Deserialize {
                target: "JsonRpcRequest",
                source: e,
            };
            return_error(out, (&app_err).into(), None);
            return Err(app_err);
        }
    };

    if method.is_empty() {
        let error = AppError::JsonRpcMethodRequired;
        return_error(out, (&error).into(), Some(id));
        return Err(error);
    }

    match open_devices().and_then(|mut handlers| handle_call(&mut handlers, &method, params)) {
        Ok(result) => {
            let response = JsonRpcSuccess {
                jsonrpc: "2.0".to_string(),
                result: to_value(result)?,
                id,
            };
            writeln!(out, "{response}").expect("Failed to write response");
            Ok(())
        }
        Err(error) => {
            return_error(out, (&error).into(), Some(id));
            Err(error)
        }
    }
}

/// Route a request to the connected YubiKey(s) it concerns: `keys` lists every device's keys, and
/// every other method goes to the one device its `key_id` names (see [`KeyId`]).
pub(crate) fn handle_call(
    handlers: &mut [YubiKeyHandler],
    method: &str,
    params: Value,
) -> Result<JsonRpcResult, AppError> {
    match method {
        "keys" => {
            let mut keys = vec![];
            for handler in handlers {
                if let JsonRpcResult::KeysResponse(response) =
                    handle_request(handler, method, Value::Null)?
                {
                    keys.extend(response.keys);
                }
            }
            Ok(KeysResponse { keys }.into())
        }
        "sign" | "public_key" | "create_key" => {
            let params = match (method, params) {
                // The Sui CLI sends `public_key` its key id as a bare string.
                ("public_key", Value::String(key_id)) => serde_json::json!({ "key_id": key_id }),
                (_, params) => params,
            };
            let serial = match params.get("key_id").and_then(Value::as_str) {
                Some(key_id) => KeyId::parse(key_id)?.serial,
                None => None,
            };
            handle_request(select_device(handlers, serial)?, method, params)
        }
        _ => Err(AppError::JsonRpcInvalidMethod),
    }
}

pub(crate) fn handle_request(
    handler: &mut YubiKeyHandler,
    method: &str,
    params: Value,
) -> Result<JsonRpcResult, AppError> {
    match method {
        "sign" => {
            let args: SignParams =
                serde_json::from_value(params).map_err(|e| AppError::Deserialize {
                    target: "SignParams",
                    source: e,
                })?;
            let slot = KeyId::parse(&args.key_id)?.slot;

            let pin = resolve_pin(None, handler.serial())?;
            let signature = handler.sign_transaction(slot, &args.msg, &pin)?;

            Ok(SignatureResponse { signature }.into())
        }
        "keys" => {
            let mut keys = vec![];
            for i in 1..=20 {
                if let Ok(slot_id) = from_slot_input(i) {
                    let slot = SlotId::Retired(slot_id);
                    if let Ok(resp) = handler.get_public_key(slot) {
                        keys.push(resp);
                    }
                }
            }
            Ok(KeysResponse { keys }.into())
        }
        "public_key" => {
            let args: PublicKeyParams =
                serde_json::from_value(params).map_err(|e| AppError::Deserialize {
                    target: "PublicKeyParams",
                    source: e,
                })?;
            let slot = KeyId::parse(&args.key_id)?.slot;
            Ok(handler.get_public_key(slot)?.into())
        }
        "create_key" => {
            let args = match params {
                Value::Null => CreateKeyParams::default(),
                value => serde_json::from_value::<CreateKeyParams>(value).map_err(|e| {
                    AppError::Deserialize {
                        target: "CreateKeyParams",
                        source: e,
                    }
                })?,
            };

            // YubiKeys cannot be exported, nor does a yubikey automatically back up your PIV slot key, therefore they are non-recoverable
            if matches!(args.mode, ProvisionMode::RecoverableAssumed) {
                return Err(AppError::ProvisionModeNotSupported);
            }

            for i in 1..=20 {
                if let Ok(slot_id) = from_slot_input(i) {
                    let slot = SlotId::Retired(slot_id);
                    if handler.is_empty(slot)? {
                        return Ok(match args.mode {
                            ProvisionMode::MnemonicBacked => {
                                let mnemonic =
                                    Mnemonic::new(MnemonicType::Words12, Language::English);
                                let seed = Seed::new(&mnemonic, "");
                                let (_address, kp) = derive_key_pair_from_path(
                                    seed.as_bytes(),
                                    None,
                                    &SignatureScheme::Secp256r1,
                                )
                                .map_err(|_| SignerError::KeyDerivationFailed)?;
                                handler.import_key(
                                    slot,
                                    &secp256r1_key_bytes(kp)?,
                                    PinPolicy::Once,
                                    TouchPolicy::Always,
                                    false,
                                )?;
                                CreateKeyResponse::from_public_key_response(
                                    handler.get_public_key(slot)?,
                                    Some(mnemonic),
                                )
                            }
                            ProvisionMode::NonRecoverable => {
                                handler.generate_key(slot, None, false)?;
                                CreateKeyResponse::from_public_key_response(
                                    handler.get_public_key(slot)?,
                                    None,
                                )
                            }
                            ProvisionMode::RecoverableAssumed => unreachable!(),
                        }
                        .into());
                    }
                }
            }
            Err(SignerError::NoAvailableSlots.into())
        }
        _ => Err(AppError::JsonRpcInvalidMethod),
    }
}

fn read_json_line<R: BufRead>(mut buf_reader: R) -> Result<JsonRpcRequest, serde_json::Error> {
    let mut input = String::new();
    buf_reader
        .read_line(&mut input)
        .expect("Failed to read line");
    serde_json::from_str(&input)
}

fn return_error<W: Write>(out: &mut W, error: JsonRpcErrorObject, id: Option<u64>) {
    writeln!(
        out,
        "{}",
        JsonRpcFailure {
            jsonrpc: "2.0".to_string(),
            error,
            id,
        }
    )
    .expect("Failed to write response");
}
