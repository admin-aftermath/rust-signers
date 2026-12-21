use crate::errors::{AppError, AppResult};
use crate::ledger;
use crate::path::get_derivation_path;
use crate::types::*;
use serde_json::{Value, json};
use signer_types::JsonRpcErrorObject;
use std::{
    io::{BufRead, Write, stdout},
    panic,
};

const SIGNER_VERSION: &str = env!("LEDGER_SIGNER_VERSION");
const SIGNER_GIT_REF: &str = env!("LEDGER_SIGNER_GIT_REF");
const SIGNER_GIT_SHA: &str = env!("LEDGER_SIGNER_GIT_SHA");

pub fn set_panic_hook(id: u64) {
    panic::set_hook(Box::new(move |info| {
        let payload = if let Some(payload) = info.payload().downcast_ref::<String>().or(info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .as_ref())
        {
            // If the payload is a String, use it directly
            payload.clone()
        } else {
            // Otherwise, use a default message
            "unknown panic".to_string()
        };

        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown location".to_string());

        let json = json!({
            "jsonrpc": "2.0",
            "error": {
                "code": 1,
                "message": format!("Panic occurred: {}", payload),
                "data": {
                    "payload": payload,
                    "location": location,
                }
            },
            "id": id,
        });

        let _ = writeln!(stdout(), "{json}");
    }));
}

pub fn check_subcommand() {
    let subcommand = std::env::args().nth(1);
    let subcommand = subcommand.as_deref();
    // return version on version
    if subcommand == Some("--version") {
        println!(
            "ledger-signer {} ({} {})",
            SIGNER_VERSION, SIGNER_GIT_REF, SIGNER_GIT_SHA
        );
        std::process::exit(0);
    }

    if subcommand != Some("call") {
        return_error(
            JsonRpcErrorObject {
                code: -32601,
                message: "Invalid subcommand. Use 'call' to invoke the CLI.".to_string(),
            },
            0,
        );
        std::process::exit(1);
    }
}

pub async fn run_cli<R: BufRead>(
    buf_reader: R,
    ledger_conn_type: ledger::ConnectionType,
) -> Result<Value, (AppError, u64)> {
    let JsonRpcRequest {
        jsonrpc: _,
        method,
        params,
        id,
    } = read_json_line(buf_reader).map_err(|e| {
        (
            AppError::SerializationError(format!("Unable to deserialize request: {e}")),
            0,
        )
    })?;

    if method.is_empty() {
        return Err((AppError::JsonRpcMethodNotFound("<empty>".to_string()), id));
    }

    serde_json::to_value(JsonRpcSuccess {
        jsonrpc: "2.0".to_string(),
        result: handle_request(&method, params, ledger_conn_type)
            .await
            .map_err(|e| (e, id))?,
        id,
    })
    .map_err(|e| {
        (
            AppError::SerializationError(format!("Failed to serialize response: {e}")),
            id,
        )
    })
}

pub async fn handle_request(
    method: &str,
    params: Value,
    ledger_conn_type: ledger::ConnectionType,
) -> AppResult<Value> {
    match method {
        "create_key" => Err(AppError::CreateKeyUnsupportedUseExisting),
        "sign_hashed" => Err(AppError::UnsupportedMethod("sign_hashed".to_string())),
        "sign" => {
            let args: SignParams = serde_json::from_value(params).map_err(|e| {
                AppError::SerializationError(format!("Failed to deserialize sign params: {e}"))
            })?;
            if args.key_id.is_empty() {
                Err(AppError::InvalidDerivationPath(
                    "key id is required".to_string(),
                ))
            } else if args.msg.is_empty() {
                Err(AppError::InvalidTransaction(
                    "base64 encoded message to sign is required".to_string(),
                ))
            } else {
                let path = ledger::KeyId::parse(&args.key_id)?.path.to_string();
                let connections = ledger::get_connections(ledger_conn_type).await?;
                let mut ledger_conn = ledger::select_connection(connections, &args.key_id).await?;
                Ok(serde_json::to_value(
                    ledger::sign_transaction(path, &args.msg, &mut ledger_conn).await?,
                )
                .map_err(|e| {
                    AppError::SerializationError(format!(
                        "Unable to serialize sign transaction response: {e}"
                    ))
                })?)
            }
        }
        "keys" => {
            // Every connected Ledger's keys. A device that cannot answer (locked, or no Sui app
            // open) is left out; its error is only reported when no device answered at all.
            let mut keys = vec![];
            let mut first_error = None;
            for mut ledger_conn in ledger::get_connections(ledger_conn_type).await? {
                match device_keys(&mut ledger_conn.0).await {
                    // One device can be listed more than once; report each key once.
                    Ok(device_keys) => {
                        for key in device_keys {
                            if !keys
                                .iter()
                                .any(|k: &PublicKeyResponse| k.key_id == key.key_id)
                            {
                                keys.push(key);
                            }
                        }
                    }
                    Err(e) => {
                        first_error.get_or_insert(e);
                    }
                }
            }
            if keys.is_empty()
                && let Some(e) = first_error
            {
                return Err(e);
            }
            Ok(serde_json::to_value(KeysResponse { keys }).map_err(|e| {
                AppError::SerializationError(format!("Failed to serialize keys response: {e}"))
            })?)
        }
        "public_key" => {
            let key_id = public_key_id(params)?;
            let path = ledger::KeyId::parse(&key_id)?.path;
            let connections = ledger::get_connections(ledger_conn_type).await?;
            let mut ledger_conn = ledger::select_connection(connections, &key_id).await?;
            Ok(serde_json::to_value(ledger::with_device_key_id(
                ledger::get_public_key(path, &mut ledger_conn.0).await?,
            ))
            .map_err(|e| {
                AppError::SerializationError(format!(
                    "Failed to serialize public key response: {e}"
                ))
            })?)
        }
        _ => Err(AppError::JsonRpcMethodNotFound(method.to_string())),
    }
}

/// The key id a `public_key` request names. The Sui CLI sends it as a bare string
/// (`"params": "<key id>"`); `{"key_id": "<key id>"}` is accepted as well.
fn public_key_id(params: Value) -> AppResult<String> {
    match params {
        Value::String(key_id) => Ok(key_id),
        params => serde_json::from_value::<PublicKeyParams>(params)
            .map(|args| args.key_id)
            .map_err(|e| {
                AppError::SerializationError(format!(
                    "Failed to deserialize public_key params: {e}"
                ))
            }),
    }
}

/// The first ten keys of one Ledger, each with its device-specific key id.
async fn device_keys(ledger: &mut ledger_lib::LedgerHandle) -> AppResult<Vec<PublicKeyResponse>> {
    let mut keys = vec![];
    for i in 0..10 {
        let derivation_path = get_derivation_path(i);
        let key = ledger::get_public_key(&derivation_path, ledger).await?;
        keys.push(ledger::with_device_key_id(key));
    }
    Ok(keys)
}

pub fn return_error(error: JsonRpcErrorObject, id: u64) {
    println!(
        "{}",
        json!({
            "jsonrpc": "2.0",
            "error": error,
            "id": id,
        })
    );
}

pub fn read_json_line<R: BufRead>(mut buf_reader: R) -> Result<JsonRpcRequest, serde_json::Error> {
    let mut input = String::new();
    buf_reader.read_line(&mut input).unwrap();
    serde_json::from_str(&input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_key_takes_its_key_id_as_a_string_or_an_object() {
        let key_id = "m/44'/784'/0'/0'/0'";
        // The shape the Sui CLI sends for `sui external-keys add-existing <key id>`.
        assert_eq!(public_key_id(json!(key_id)).unwrap(), key_id);
        assert_eq!(public_key_id(json!({ "key_id": key_id })).unwrap(), key_id);
        assert!(matches!(
            public_key_id(json!(null)),
            Err(AppError::SerializationError(_))
        ));
    }
}
