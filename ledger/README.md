# Ledger Rust Signer

Ledger external signer support requires Sui CLI version 1.66.2 or newer.

## Install the Signer

You can install `ledger-signer` with `suiup`, from the GitHub Releases page, or build it from source.

### Install with `suiup`

```bash
suiup install ledger-signer
```

### Install from releases

Download the latest `ledger-signer` binary from the [releases page](https://github.com/MystenLabs/rust-signers/releases) and ensure it is available on your `PATH`.

### Build from source

Make sure you have Rust installed on your system, which you can do using [rustup](https://rustup.rs/).

```bash
git clone git@github.com:MystenLabs/rust-signers.git
cd rust-signers
cargo install --path ledger # installs `ledger-signer` binary
```

## Add A Key

First connect, unlock, and open the Sui app on your Ledger device. Ensure your Ledger firmware and Sui app are up to date.

Then run:

```bash

sui external-keys list-keys ledger-signer
# ╭────────────────────────────────────────────────────────────────────────────────────────────────────────────╮
# │ ╭───────────┬────────────────────────────────────────────────────────────────────────────────────────────╮ │
# │ │ keyId     │  **m/44'/784'/0'/0'/0'@9776b332**                                                              │ │
# │ │ isIndexed │  false                                                                                     │ │
# │ │ key       │ ╭─────────────────┬──────────────────────────────────────────────────────────────────────╮ │ │
# │ │           │ │ alias           │                                                                      │ │ │
# │ │           │ │ suiAddress      │  **0x9776b3322d1df8ff5ff573b8f8389cea550e16a6a8e3ce6c9ed9950a81a40b0e**  │ │ │
# ...
sui external-keys add-existing "m/44'/784'/0'/0'/0'@9776b332" ledger-signer
# OR
sui external-keys generate ledger-signer
```

With the ledger signer you can use any valid derivation path with add-existing, not all paths will be present in the list-keys
output. A key added by its bare path is stored under its `<path>@<address prefix>` id (see below).

## Multiple Ledgers

Any number of Ledgers can be connected at once, on any USB port or hub. Ledgers connected
over USB are used; Bluetooth is only scanned when none is connected over USB. Every Ledger derives its
keys along the same paths, so a path alone cannot say which device holds a key. Key ids therefore
take the form `<path>@<address prefix>`, e.g. `m/44'/784'/0'/0'/0'@9776b332`, where the suffix is
the first eight hex digits of the key's Sui address:

- `sui external-keys list-keys ledger-signer` (the `keys` method) lists the first ten keys of every
  connected Ledger, each under its `<path>@<address prefix>` id. A Ledger that is locked, or does
  not have the Sui app open, cannot answer and is left out.
- Signing with such a key id asks each connected Ledger for its key at that path (nothing is shown
  on the device) and signs on the one whose address matches. If every connected Ledger answers
  and none matches, or no Ledger is connected at all, the signer fails with error code `-32014`.
  If one could not answer (locked, no Sui app open, or in use by another program) it may be the one
  holding the key, so its error is reported instead.
- The address prefix must be at least eight hex digits; anything else is rejected as an invalid
  key id (`-32602`).
- A bare path such as `m/44'/784'/0'/0'/0'`, the key id earlier versions issued, still works while
  exactly one Ledger is connected. With several it fails with error code `-32015` instead of
  guessing, even if all but one are locked or cannot be opened; re-add the key under its
  `<path>@<address prefix>` id to fix that. Sui CLI gives a key a new alias each time it is added.
- Over Bluetooth, finding the Ledgers, connecting to them and reading their keys may take 12 seconds
  in all, after which the request fails. Confirming a transaction on the device is not timed by this.

## Use the Key

Set your new key as active, then perform a sign operation:

```bash
sui client switch --address [sui-address]
sui client transfer --object-id [object-id] --to [to address]
# confirm on your ledger
```
