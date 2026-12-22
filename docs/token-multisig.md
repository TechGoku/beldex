# Privacy tokens and multisig wallets

Multisig wallets cannot spend or administer privacy tokens yet. BDX in a multisig
wallet works as before.

## Why

A multisig wallet splits its spend key among its members and signs native BDX
inputs in rounds. Privacy tokens add two signatures that need the whole spend
key, and neither has a multisig mode yet:

- every token input carries a ZY_sig (CLSAG-GGX);
- registering, minting and updating a token carry the owner's signature.

A member's wallet would make both with its own key share: the result fails the
wallet's own check or is rejected by the network.

## What the wallet does

| Operation in a multisig wallet | Result |
| --- | --- |
| BDX transfer, BDX sweep (`sweep_all` without `all_assets`), co-signing a BDX transfer | Works as before |
| Token transfer, token sweep, `sweep_all ... all_assets` while holding tokens | Refused |
| `register_privacy_token`, `mint_token`, `burn_token`, `update_token` | Refused |
| Signing a multisig tx set that spends, creates or administers a token | Refused |
| Receiving tokens | Shown in the balance, with a warning that they can't be spent from this wallet |

The refusal is `Privacy tokens are not supported in multisig wallets yet`. In the
wallet RPC, it is error code `-1010` (`TOKENS_UNSUPPORTED_IN_MULTISIG`), and
`get_balance` sets `multisig_tokens_unspendable` when the wallet holds tokens.

## Don't send tokens or token ownership to a multisig wallet

On chain, a multisig address looks like any other address, so a sender cannot
tell. Until multisig token signing exists:

- don't send tokens to an address that belongs to a multisig wallet;
- don't register a token with a multisig wallet's address as its owner.

## Recovering tokens held by a multisig wallet

Tokens that already reached a multisig wallet can be moved by turning the
multisig wallet into an ordinary wallet. **This puts the whole spend key in one
place and ends the multisig custody of everything in the wallet, BDX included.**

For an M-of-N wallet, any M members are enough:

1. On a computer that is offline, each of the M members runs `seed` in their
   multisig wallet. This prints the member's multisig seed as a hex string (the
   wallet RPC returns the same string from `query_key` with `key_type`
   `mnemonic`). Don't use `encrypted_seed`.
2. One person runs `beldex-wallet-cli --generate-from-multisig-keys <new wallet>`
   on that offline computer and enters:
   - the multisig type `M/N`;
   - the multisig wallet's address;
   - its secret view key (`viewkey` in any member's wallet);
   - for an N/N wallet, each member's secret spend key (`spendkey`); for an M/N
     wallet with M < N, the M multisig seeds from step 1.

   The wallet adds up the distinct multisig keys. It creates the new wallet only
   if the result matches the multisig wallet's spend key.
3. Connect the new wallet to a daemon, let it sync, and move all the tokens and
   all the BDX to a fresh wallet. Don't keep using the recovered wallet, and
   don't use the multisig wallet again.
4. Delete the multisig seeds you printed in step 1.

Funds are lost only if fewer than M members' keys survive. That is also the
condition that would lose the wallet's BDX.
