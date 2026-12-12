# BIP360 vector provenance

Every file in this list is a verbatim copy of an authoritative BIP360 reference
vector file. It is not a self-generated pin.

- Source repository: `bitcoin/bips`.
- Commit: `c1adae92e056679a24d0849d46a9909e5f3cbf93`.
- Source directory: `bip-0360/ref-impl/common/tests/data/`.
- BIP header at that commit: BIP 360 version 0.13.0, status Draft, license
  BSD-3-Clause.

| File | Upstream file | SHA-256 | Git blob |
| :-- | :-- | :-- | :-- |
| `bip360-p2mr-spending.json` | `p2mr_spending.json` | `99f1e3eaf672f1b19370503ac037edd191a54d95692a3aa67e0dc552794ed49e` | `77330a1c33e163eb81d6321660c29fd069db3720` |
| `bip360-p2mr-construction.json` | `p2mr_construction.json` | `ff5aa68096f02e2178c7101335a748aa5ca0ebe435e5fea8867157576d8b9ddf` | `f6da2c5480d89a756e1a36249998e7344ba110bd` |
| `bip360-p2mr-pqc-construction.json` | `p2mr_pqc_construction.json` | `a576c784a52dcd0cf93437c2783dffd34a622cff2c4dfbc61d319eeccc16f758` | `06f626f6c15fe071830d74df609248efe8288850` |

The module `script_p2mr_spend_rules` in `crates/consensus/tests.rs` reads these
files.

Do not regenerate these files from the implementation in this crate. If a
vector must change, record the new upstream commit and the new digests in this
file. Do this in the commit that imports the new files.
