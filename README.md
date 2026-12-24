# light-enforcer

A light BIP300 enforcer for [SideBoost](../sideboost-core): it lets a
SideBoost node follow ECX without running a full ECX node.

## What it is

SideBoost is a sidechain of ECX (slot 83). Its coins come in through
deposits on ECX and leave through withdrawal bundles that ECX miners vote
on, so every SideBoost node has to know what happens to slot 83 on ECX.
Normally that takes a full ECX node (hundreds of GB) plus
`bip300301_enforcer`, which tracks every sidechain.

`light-enforcer` replaces both with one small program. It:

1. **connects to ECX mainnet** by itself (or betanet, with `--network`),
   finding peers through its DNS seeds;
2. **downloads all the headers** (about 80 MB), checking proof of work and
   difficulty (Bitcoin's adjustment, the reset at ECX's fork and, on
   mainnet, its dampened adjustment every 288 blocks after it), and follows
   the chain with the most work;
3. **downloads the blocks from ECX's fork from Bitcoin** (mainnet: height
   973,728) on, **keeps only what concerns slot 83** (its activation,
   deposits and withdrawal bundles) and discards everything else;
4. **serves the chain up to its tip**, as a full enforcer does, trusting
   its blocks as fully valid.

It answers the SideBoost node exactly as a full enforcer would, so the node
needs no changes: you only point it at the light enforcer. A SideBoost node
on it credits a deposit at the same ECX block as one on a full enforcer:
once SideBoost's own rule is met, 3 ECX blocks on top of the deposit's
(4 confirmations).

## Using it

### 1. Build

Needs Rust 1.88 or later.

```bash
cargo build --release
```

The binary is `target/release/light-enforcer`.

### 2. Start it

```bash
target/release/light-enforcer
```

No settings are needed. On the first start it syncs the headers (about 2
minutes), then scans the blocks (a few minutes); later starts resume in
seconds. Stop it with Ctrl-C: it saves its progress.

It's ready once it serves a tip, ECX's tip:

```bash
curl -s -X POST -d '{}' http://127.0.0.1:50051/cusf.mainchain.v1.ValidatorService/GetChainTip
```

(Before that it answers `Validator is not synced`.)

### 3. Point SideBoost at it

Start the SideBoost node with the light enforcer as its enforcer:

```bash
sideboostd -enforcer=127.0.0.1:50051
```

That's the full enforcer's port, so a node already configured for one needs
nothing else (but don't run both on the same machine on the same port).

### Options

| Option | Default | |
|---|---|---|
| `--confirmations N` | 0 | serve only blocks with more than N confirmations (0: up to the tip, as a full enforcer) |
| `--connect host:port` | DNS seeds | follow only these ECX nodes (repeatable), e.g. your own |
| `--max-peers` | 8 | peers to keep when finding them |
| `--serve-addr` | `127.0.0.1:50051` | where SideBoost reaches it |
| `--data-dir` | `~/.light-enforcer/<network>` | where it keeps headers and scan results |
| `--scan-start-height` | the network's fork | first block downloaded (mainnet 973,728, betanet 967,680) |
| `--network` | `mainnet` | or `betanet`, or `regtest`, for tests |
| `--assume-slot-active` | off | report deposits to slot 83 before it is active (see below) |

More detail in the logs with `RUST_LOG=debug`. The defaults for the start
height, the confirmations and the slot are constants in
[`src/params.rs`](src/params.rs) (`SCAN_START_HEIGHT`,
`DEFAULT_CONFIRMATIONS`, `SIDEBOOST_SLOT`).

## Status

Checked against ECX mainnet's headers (synced from genesis to the tip,
height 986,011, through the fork's reset and 42 of its dampened
retargets, rejecting none) and against a full bip300301_enforcer v1.1.0
on ECX regtest (see "Tests"). Its BIP300 rules are v1.1.0's, the first
release with aggregated deposits (v1.0.1 numbers deposits differently;
SideBoost doesn't use either numbering). Like v1.1.0, it rejects a block
whose body doesn't match its Merkle root or witness commitment, or whose
commitment lacks the coinbase's witness reserved value.

## What to know

- **It can't mine.** Proposing withdrawal bundles to ECX and voting for them
  are done by ECX miners with a full enforcer. A SideBoost node on a light
  enforcer only logs a debug message when it tries.
- **It sees ECX as a full enforcer does**, so SideBoost nodes agree on
  which blocks are valid whichever enforcer each uses. `--confirmations`
  above 0 makes its view lag: a node on it then rejects (reversibly) blocks
  crediting deposits it doesn't see yet, and a miner on it would see its
  blocks orphaned. Leave it at 0 to mine.
- **Trust is SPV.** It assumes the chain with the most proof of work follows
  ECX's rules. Peers can't fake headers without the hashrate; they can
  withhold blocks, so it asks several and drops slow ones. A deposit only
  counts on SideBoost with 3 ECX blocks on top, so faking one takes 4
  blocks' worth of ECX proof of work.

## Testing before slot 83 activates: `--assume-slot-active`

To try SideBoost with real ECX deposits before slot 83 is active, this
reports the slot's deposits as if it were. Off by default; it changes
nothing about which ECX blocks it follows. A full bip300301_enforcer built
from the `assume-slot-active` branch (on v1.1.0) has the same option
(`--assume-slot-active=83`, hidden) and reports the same deposits, so
SideBoost nodes on either agree. Know what it means:

- **Every SideBoost node of the network must use it** (on either enforcer).
  A node behind an enforcer without it sees none of these deposits, and
  stops at the first block crediting one (`bad-deposit-unconfirmed`).
- **The coins can't come back.** Before activation the treasury output
  (`OP_DRIVECHAIN <83> OP_TRUE`) is anyone-can-spend on ECX, so deposit tiny
  amounts. ECX rejects bundles for an inactive slot, so withdrawals never
  pay out; after activation, nothing deposited before is in the treasury.
  So a SideBoost chain credited this way is for testing only, and is
  dropped at activation.

Before activation, a deposit is a transaction's only treasury output for the
slot, worth at least 1 sat and followed by a deposit address (`OP_RETURN`),
and it deposits that output's value. Only reported: what the transaction
spends doesn't matter (one spending an earlier deposit's output counts all
its value, so make each deposit its own output), and a later sweep doesn't
take it back. These deposits are unnumbered (0). At activation the slot's
rules become the full enforcer's, and its deposits are numbered from 0, as
without the option. The scan is redone when the option is switched.

## How it works

| File | |
|---|---|
| [`src/params.rs`](src/params.rs) | networks (mainnet, betanet, regtest) and the settings |
| [`src/chain.rs`](src/chain.rs) | header chain: checks, most-work chain |
| [`src/p2p.rs`](src/p2p.rs), [`src/node.rs`](src/node.rs) | peers, header sync, block downloads |
| [`src/bip300.rs`](src/bip300.rs) | BIP300 for one slot: its events in a block |
| [`src/scanner.rs`](src/scanner.rs) | scans the trusted chain, handles reorgs, saves results |
| [`src/server.rs`](src/server.rs) | the API SideBoost calls |

For slot 83 it follows the enforcer's rules (v1.1.0):
proposals and activation (M1, M2; before activation, treasury outputs are
ordinary outputs), bundles proposed (M3) and bundles that expire, and the
treasury, with aggregated deposits:

- A deposit (M5) needn't spend the treasury output. If it does, or there is
  none yet, its output is the new treasury output; otherwise its own
  treasury output waits for a transaction of the same block that spends it
  with the treasury output into one (a consolidation, which is no deposit).
  A deposit is what its output adds to the treasury outputs it spends.
- A payout (M6) spends the treasury output and maybe deposits of its block;
  its M6ID is over all the treasury it spends.
- Deposits are numbered in their own sequence, payouts by the treasury
  outputs so far, as v1.1.0 numbers them (SideBoost no longer uses either:
  it numbers deposits itself).

Bundle votes (M4) aren't counted, since a payout is seen when it happens.
Rules that only make blocks invalid (one M1 and one M3 per block, a deposit
left unconsolidated) aren't enforced: blocks are assumed valid. Saved scans
under the earlier rules are redone.

It serves three calls, in the JSON form of the Connect protocol as
SideBoost's client makes them (POST `/cusf.mainchain.v1.<Service>/<Method>`):
`ValidatorService/GetChainTip`, `GetBlockHeaderInfo` and `GetTwoWayPegData`
(slot 83 only). Anything else is answered as unimplemented.

## Tests

```bash
cargo test
tests/compare_with_enforcer.py
```

The second starts an ECX regtest node, a full `bip300301_enforcer` that
mines on it, and the light enforcer, then checks that both answer the same
through slot 83's activation, deposits (chained, and two beside the treasury
in one block), a bundle paid out, one expiring, a reorganization and a
restart. It needs the ECX build (release `ecash-v1.2.0-core32.1`) and the
enforcer's (v1.1.0), from `ECX_BITCOIND` and `BIP300301_ENFORCER` or next
to this repository.

## License

MIT, see [COPYING](COPYING).
