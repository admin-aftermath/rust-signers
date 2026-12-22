# Yubikey Signer

EXPERIMENTAL: This is an experimental implementation of a Yubikey signer for Sui. It is not yet ready for production use. Not recommended for use in production.

Yubikey external signer support requires Sui CLI version 1.66.2 or newer.

## Install the Signer

You can install `yubikey-signer` with `suiup`, from the GitHub Releases page, or build it from source.

### Install with `suiup`

```bash
suiup install yubikey-signer
```

### Install from releases

Download the latest `yubikey-signer` binary from the [releases page](https://github.com/MystenLabs/rust-signers/releases) and ensure it is available on your `PATH`.

### Build from source

Make sure you have Rust installed on your system, which you can do using [rustup](https://rustup.rs/).

```bash
git clone git@github.com:MystenLabs/rust-signers.git
cd rust-signers
cargo install --path yubikey # installs `yubikey-signer` binary
```

## Yubikey CLI Commands

```
Usage: yubikey-signer <COMMAND>

Commands:
  generate-key  Generate Key. Defaults to Retired Slot 1. Use --slot to choose a specific Retired Slot (1-20).
  import        Import a key from a mnemonic phrase
  sign          Sign a transaction digest
  call          JSON-RPC mode for integration with Sui CLI (reads from stdin)
  address       Prints the Sui Address for the key in the given slot (default R1)
  slot          Prints slot information
  devices       Lists the connected YubiKeys and the keys on each
  help          Print this message or the help of the given subcommand(s)

Options:
      --serial <SERIAL>  Serial number of the YubiKey to use. Required when more than one is connected
  -h, --help             Print help
  -V, --version          Print version
```

`cargo run sign --data "<Base64 TX Bytes"` -> Must Generate key before on R1 Slot

## Add A Key to Sui CLI

First, ensure your YubiKey is connected.

If you already have a key on the YubiKey, list the available keys and add the key you want to use:

```bash
sui external-keys list-keys yubikey-signer
# ╭────────────────────────────────────────────────────────────────────────────────────────────────────────────╮
# │ keyId     │ ...                                                                                          │
# │ suiAddress│ 0x...                                                                                        │
# ...

sui external-keys add-existing [key id] yubikey-signer
```

`[key id]` is the `keyId` from `list-keys` (`<serial>:<slot>`), or just the slot number while one
YubiKey is connected. Either way the key is stored under its `<serial>:<slot>` id.

You can also ask Sui CLI to create a new key through the signer. YubiKey supports two explicit provision modes:

```bash
# Generate a non-recoverable key directly on the YubiKey.
# This uses the first available retired slot and does not produce a backup, useful for testing or in certain multi-signature scenarios.
sui external-keys generate --provision-mode non-recoverable yubikey-signer

# Generate a mnemonic, import the derived secp256r1 key into the YubiKey,
# and return the mnemonic so it can be backed up immediately.
sui external-keys generate --provision-mode mnemonic-backed yubikey-signer
```

`recoverable-assumed` is not supported by `yubikey-signer`. YubiKey-generated PIV private keys cannot be exported, and the YubiKey does not automatically back them up. A plain `sui external-keys generate yubikey-signer` uses the Sui CLI default provision mode and will fail without a supported `--provision-mode` option.

To create a key in a specific retired slot before adding it to Sui CLI, use the standalone signer command:

```bash
yubikey-signer generate-key --slot 1
```

## Use the Key

Set your new key as active, then perform a sign operation:

```bash
sui client switch --address [sui-address]
sui client transfer --object-id [object-id] --to [to address]
# Touch your YubiKey to confirm
```

## Multiple YubiKeys

Any number of YubiKeys can be connected at once, on any USB port or hub. Each is identified by its
serial number (printed on the device), so key ids take the form `<serial>:<slot>`, e.g.
`12345678:1`:

- `sui external-keys list-keys yubikey-signer` (the `keys` method) lists the keys of every
  connected YubiKey, each under its `<serial>:<slot>` id. Keys of a type Sui cannot use here
  (anything but P-256) are left out.
- Signing with a `<serial>:<slot>` key id uses that YubiKey, whichever others are connected. If it
  is not connected, or another program is using it, the signer fails with error code `-32014`. The
  same code is returned when no YubiKey is connected at all.
- A bare slot such as `1`, the key id earlier versions issued, still works while exactly one
  YubiKey is connected. With several connected it fails with error code `-32015` instead of
  guessing; re-add the key under its `<serial>:<slot>` id to fix that. Sui CLI gives a key a new
  alias each time it is added.
- `sui external-keys generate yubikey-signer` has no way to name a YubiKey, so with several connected
  it fails with error code `-32015`. Create the key with `yubikey-signer` and then add it, here for
  slot 1 of YubiKey `12345678`:

  ```bash
  yubikey-signer --serial 12345678 generate-key --slot 1
  sui external-keys add-existing 12345678:1 yubikey-signer
  ```

`yubikey-signer devices` prints the connected YubiKeys and their keys. The other subcommands
(`generate-key`, `import`, `sign`, `address`, `slot`) take `--serial <SERIAL>` to choose a device
when more than one is connected.

## Import a Key

You can import a key from a standard 12 or 24 word mnemonic phrase. This supports standard BIP-32 derivation paths.

**Import**

You can specify the specific slot, force overwrite, and set security policies.

```bash
yubikey-signer import \
  --words "word1 word2 ..." \
  --slot 2 \
  --force \
  --pin-policy once \
  --touch-policy cached \
  --derivation-path "m/44'/784'/0'/0/0"
```

## Using a non-default pin

By default, the signer will attempt to use pinentry to prompt for the pin, naming the YubiKey by its serial number, then fallback to the default pin for YubiKeys, which is "123456". Optionally, you can also set the `YUBIKEY_PIN` environment variable to the pin you have set on your YubiKey.

```bash
YUBIKEY_PIN="your-pin-here" [sui command]
```
