// Copyright (c) 2026 The SideBoost developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

//! BIP300 for a single sidechain slot: the slot's events in a block, and its
//! state after it.
//!
//! This follows bip300301_enforcer's `connect_block` for the one slot (its
//! v1.1.0, after #696: aggregated deposits, numbered apart from the
//! treasury), so that the events (deposits, and withdrawal bundles
//! submitted, failed or paid out, with their sequence numbers) are the ones a
//! full enforcer reports for it. Blocks are assumed valid, so what a full
//! enforcer would reject a block for is only logged. Everything about other
//! slots is discarded; that is what makes this light: proposals and
//! activations of the slot are followed (M1, M2), bundles are seen proposed
//! (M3), paid out (M6) or expiring, and the treasury moves (M5, M6), but
//! bundle votes (M4) aren't counted, since they would need every slot's
//! bundles.
//!
//! <https://github.com/LayerTwo-Labs/bip300_bip301_specifications/blob/master/bip300.md>

use bitcoin::{
    Amount, Block, OutPoint, ScriptBuf, Transaction, TxOut, Txid,
    hashes::{Hash as _, sha256d},
    opcodes::all::{OP_PUSHBYTES_1, OP_PUSHNUM_1, OP_RETURN},
    script::Instruction,
};
use serde::{Deserialize, Serialize};

use crate::params::Thresholds;

const M1_TAG: [u8; 4] = [0xD5, 0xE0, 0xC4, 0xAF];
const M2_TAG: [u8; 4] = [0xD6, 0xE1, 0xC5, 0xDF];
const M3_TAG: [u8; 4] = [0xD4, 0x5A, 0xA9, 0x43];

/// A withdrawal bundle's ID, in consensus (txid) byte order
pub type M6id = [u8; 32];

/// What a slot's events need of the network
#[derive(Clone, Copy, Debug)]
pub struct Rules {
    pub slot: u8,
    pub op_drivechain: u8,
    pub thresholds: Thresholds,
    /// Report the slot's deposits before it is active (`--assume-slot-active`),
    /// as if it were. Nothing guards its treasury outputs then: anyone can
    /// spend them, and they can never be withdrawn.
    pub assume_active: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Ctip {
    pub outpoint: OutPoint,
    pub value: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Proposal {
    #[serde(with = "hex32")]
    pub description_hash: [u8; 32],
    pub vote_count: u32,
    pub height: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingBundle {
    #[serde(with = "hex32")]
    pub m6id: M6id,
    pub proposal_height: u32,
}

/// The slot after a block
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SlotState {
    /// Whether a sidechain is active in the slot
    pub active: bool,
    /// The treasury output (the consolidated one)
    pub ctip: Option<Ctip>,
    /// Treasury outputs so far: the next payout's sequence number
    pub treasury_count: u64,
    /// Deposits so far: the next one's sequence number
    #[serde(default)]
    pub deposit_count: u64,
    /// Bundles waiting for votes, oldest first
    pub pending: Vec<PendingBundle>,
    /// Proposals for the slot, oldest first
    pub proposals: Vec<Proposal>,
}

/// An event of the slot, as the enforcer reports it
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    /// M5: a deposit, in the treasury output it created
    Deposit {
        sequence: u64,
        outpoint: OutPoint,
        #[serde(with = "hex::serde")]
        address: Vec<u8>,
        value: u64,
    },
    /// M3: a bundle proposed
    BundleSubmitted {
        #[serde(with = "hex32")]
        m6id: M6id,
    },
    /// A bundle expired without paying out
    BundleFailed {
        #[serde(with = "hex32")]
        m6id: M6id,
    },
    /// M6: a bundle paid out, in this transaction
    BundleSucceeded {
        #[serde(with = "hex32")]
        m6id: M6id,
        sequence: u64,
        #[serde(with = "hex::serde")]
        transaction: Vec<u8>,
    },
}

/// The slot's message in a coinbase output: `OP_RETURN <tag ‖ body>`, one
/// push and nothing else
enum Message {
    M1 { description_hash: [u8; 32] },
    M2 { description_hash: [u8; 32] },
    M3 { m6id: M6id },
}

fn parse_message(script: &ScriptBuf, slot: u8) -> Option<Message> {
    let mut instructions = script.instructions();
    let Some(Ok(Instruction::Op(OP_RETURN))) = instructions.next() else {
        return None;
    };
    let Some(Ok(Instruction::PushBytes(data))) = instructions.next() else {
        return None;
    };
    if instructions.next().is_some() {
        return None;
    }
    let data = data.as_bytes();
    if data.len() < 5 || data[4] != slot {
        return None;
    }
    let (tag, body) = (&data[..4], &data[5..]);
    if tag == M1_TAG {
        Some(Message::M1 {
            description_hash: sha256d::Hash::hash(body).to_byte_array(),
        })
    } else if tag == M2_TAG && body.len() == 32 {
        Some(Message::M2 {
            description_hash: body.try_into().expect("32 bytes"),
        })
    } else if tag == M3_TAG && body.len() == 32 {
        Some(Message::M3 {
            m6id: body.try_into().expect("32 bytes"),
        })
    } else {
        None
    }
}

/// Whether `script` is the slot's treasury script:
/// `OP_DRIVECHAIN OP_PUSHBYTES_1 <slot> OP_TRUE`
fn is_treasury(script: &ScriptBuf, rules: &Rules) -> bool {
    script.as_bytes()
        == [
            rules.op_drivechain,
            OP_PUSHBYTES_1.to_u8(),
            rules.slot,
            OP_PUSHNUM_1.to_u8(),
        ]
}

/// A deposit's address: an `OP_RETURN <address>` output, one push
fn deposit_address(output: &TxOut) -> Option<Vec<u8>> {
    let mut instructions = output.script_pubkey.instructions();
    let Some(Ok(Instruction::Op(OP_RETURN))) = instructions.next() else {
        return None;
    };
    let Some(Ok(Instruction::PushBytes(address))) = instructions.next() else {
        return None;
    };
    instructions.next().is_none().then(|| address.as_bytes().to_vec())
}

/// BIP300's M6ID of a bundle payout `tx` spending a treasury of
/// `old_treasury` sats: the txid of the tx without inputs, its treasury
/// output (index 0) replaced by `OP_RETURN <fee, 8 bytes BE>`
pub fn compute_m6id(tx: &Transaction, old_treasury: u64) -> Option<M6id> {
    let (treasury, payouts) = tx.output.split_first()?;
    let total = payouts.iter().try_fold(treasury.value.to_sat(), |total, output| {
        total.checked_add(output.value.to_sat())
    })?;
    let fee = old_treasury.checked_sub(total)?;
    let mut blinded = tx.clone();
    blinded.input.clear();
    blinded.output[0] = TxOut {
        value: Amount::ZERO,
        script_pubkey: ScriptBuf::new_op_return(fee.to_be_bytes()),
    };
    Some(blinded.compute_txid().to_byte_array())
}

/// The slot's events in `block`, at `height`, and its state after it,
/// given its state before (`state`).
pub fn connect_block(rules: &Rules, height: u32, block: &Block, mut state: SlotState) -> (Vec<Event>, SlotState) {
    let thresholds = &rules.thresholds;
    let block_hash = block.block_hash();
    let mut events = Vec::new();
    let Some(coinbase) = block.txdata.first() else {
        tracing::warn!(%block_hash, "Block without a coinbase");
        return (events, state);
    };

    // Coinbase messages, in output order
    for output in &coinbase.output {
        match parse_message(&output.script_pubkey, rules.slot) {
            None => (),
            Some(Message::M1 { description_hash }) => {
                // A known proposal is ignored, so its votes can't be reset
                if !state.proposals.iter().any(|p| p.description_hash == description_hash) {
                    tracing::info!(height, slot = rules.slot, "Sidechain proposed for the slot");
                    state.proposals.push(Proposal {
                        description_hash,
                        vote_count: 0,
                        height,
                    });
                }
            }
            Some(Message::M2 { description_hash }) => {
                let Some(pos) = state
                    .proposals
                    .iter()
                    .position(|p| p.description_hash == description_hash)
                else {
                    continue;
                };
                let proposal = &mut state.proposals[pos];
                // Only ACKs in later blocks count
                if proposal.height == height {
                    continue;
                }
                proposal.vote_count += 1;
                let age = height.saturating_sub(proposal.height);
                let activates = if state.active {
                    proposal.vote_count > thresholds.used_sidechain_slot_activation_threshold
                        && age <= thresholds.used_sidechain_slot_proposal_max_age
                } else {
                    proposal.vote_count > thresholds.unused_sidechain_slot_activation_threshold
                        && age <= thresholds.unused_sidechain_slot_proposal_max_age
                };
                if activates {
                    tracing::info!(height, slot = rules.slot, "Sidechain activated in the slot");
                    // Assumed active before: its treasury starts again (as a
                    // full enforcer's does), its sequence numbers go on
                    if rules.assume_active && !state.active {
                        state.ctip = None;
                    }
                    // A replaced sidechain leaves its treasury and bundles
                    state.active = true;
                    state.proposals.remove(pos);
                }
            }
            Some(Message::M3 { m6id }) => {
                if !state.active || state.pending.iter().any(|b| b.m6id == m6id) {
                    tracing::warn!(%block_hash, m6id = hex::encode(m6id), "Bundle proposed for an inactive slot, or again");
                    continue;
                }
                state.pending.push(PendingBundle {
                    m6id,
                    proposal_height: height,
                });
                events.push(Event::BundleSubmitted { m6id });
            }
        }
    }

    // Proposals that can no longer activate
    let active = state.active;
    state.proposals.retain(|proposal| {
        let (max_age, threshold) = if active {
            (
                thresholds.used_sidechain_slot_proposal_max_age,
                thresholds.used_sidechain_slot_activation_threshold,
            )
        } else {
            (
                thresholds.unused_sidechain_slot_proposal_max_age,
                thresholds.unused_sidechain_slot_activation_threshold,
            )
        };
        let age = height.saturating_sub(proposal.height);
        let max_fails = max_age.saturating_sub(threshold);
        let fails = age.saturating_sub(proposal.vote_count);
        !(age > max_age || (age > max_fails && fails >= max_fails))
    });

    // Bundles that expired
    state.pending.retain(|bundle| {
        let expired = height.saturating_sub(bundle.proposal_height) > thresholds.withdrawal_bundle_max_age;
        if expired {
            events.push(Event::BundleFailed { m6id: bundle.m6id });
        }
        !expired
    });

    // Treasury moves: only once the slot is active, since before that its
    // OP_DRIVECHAIN outputs are ordinary ones (unless assumed active)
    if state.active {
        let mut unconsolidated = Vec::new();
        for tx in &block.txdata[1..] {
            events.extend(connect_tx(&block_hash, rules, tx, &mut state, &mut unconsolidated));
        }
        if !unconsolidated.is_empty() {
            tracing::warn!(%block_hash, "Deposits left unconsolidated");
        }
    } else if rules.assume_active {
        for tx in &block.txdata[1..] {
            events.extend(connect_tx_assumed_active(&block_hash, rules, tx, &mut state));
        }
    }
    (events, state)
}

/// A transaction's deposit (M5) or payout (M6), if it moves the treasury,
/// with aggregated deposits: a deposit needn't spend the treasury output. If
/// it doesn't, and there is one, its own treasury output waits
/// (`unconsolidated`) for a transaction of the same block that spends both
/// into one: a consolidation (or a payout). The treasury output is replaced
/// by an output of a transaction spending it, or by a first deposit's.
fn connect_tx(
    block_hash: &bitcoin::BlockHash,
    rules: &Rules,
    tx: &Transaction,
    state: &mut SlotState,
    unconsolidated: &mut Vec<Ctip>,
) -> Option<Event> {
    let txid: Txid = tx.compute_txid();
    let spends = |outpoint: &OutPoint| tx.input.iter().any(|input| input.previous_output == *outpoint);
    let spends_treasury = state.ctip.as_ref().is_some_and(|ctip| spends(&ctip.outpoint));
    let spent_deposits: Vec<Ctip> = unconsolidated.iter().filter(|ctip| spends(&ctip.outpoint)).cloned().collect();
    let mut treasury_outputs = tx
        .output
        .iter()
        .enumerate()
        .filter(|(_, output)| is_treasury(&output.script_pubkey, rules));
    let Some((vout, output)) = treasury_outputs.next() else {
        if spends_treasury || !spent_deposits.is_empty() {
            tracing::warn!(%block_hash, %txid, "Treasury spent without a new treasury output");
        }
        return None;
    };
    if treasury_outputs.next().is_some() {
        tracing::warn!(%block_hash, %txid, "Several treasury outputs");
        return None;
    }
    let new = Ctip {
        outpoint: OutPoint {
            txid,
            vout: vout as u32,
        },
        value: output.value.to_sat(),
    };
    let value_in = state.ctip.as_ref().filter(|_| spends_treasury).map_or(0, |ctip| ctip.value)
        + spent_deposits.iter().map(|ctip| ctip.value).sum::<u64>();
    let had_treasury = state.ctip.is_some();
    let event = match new.value.cmp(&value_in) {
        std::cmp::Ordering::Less => {
            // M6: spends the treasury output, and maybe deposits of the
            // block, nothing else, with the new treasury output first
            let only_treasury_inputs = tx.input.iter().all(|input| {
                state.ctip.as_ref().is_some_and(|ctip| ctip.outpoint == input.previous_output)
                    || spent_deposits.iter().any(|ctip| ctip.outpoint == input.previous_output)
            });
            if !spends_treasury || !only_treasury_inputs || vout != 0 {
                tracing::warn!(%block_hash, %txid, "Malformed bundle payout");
                return None;
            }
            let Some(m6id) = compute_m6id(tx, value_in) else {
                tracing::warn!(%block_hash, %txid, "Bundle payout pays out more than the treasury");
                return None;
            };
            match state.pending.iter().position(|bundle| bundle.m6id == m6id) {
                Some(pos) => {
                    state.pending.remove(pos);
                }
                None => {
                    tracing::warn!(%block_hash, %txid, m6id = hex::encode(m6id), "Payout of a bundle that isn't pending")
                }
            }
            let sequence = state.treasury_count;
            state.ctip = Some(new.clone());
            state.treasury_count += 1;
            Some(Event::BundleSucceeded {
                m6id,
                sequence,
                transaction: bitcoin::consensus::serialize(tx),
            })
        }
        std::cmp::Ordering::Equal if spent_deposits.is_empty() => {
            tracing::warn!(%block_hash, %txid, "Treasury output of unchanged value");
            return None;
        }
        ordering => {
            // M5 if it adds value, else a consolidation of deposits
            let deposit = if ordering == std::cmp::Ordering::Greater {
                // The address follows the treasury output
                let Some(address) = tx.output.get(vout + 1).and_then(deposit_address) else {
                    tracing::warn!(%block_hash, %txid, "Deposit without an address");
                    return None;
                };
                let sequence = state.deposit_count;
                state.deposit_count += 1;
                Some(Event::Deposit {
                    sequence,
                    outpoint: new.outpoint,
                    address,
                    value: new.value - value_in,
                })
            } else {
                None
            };
            if spends_treasury || !had_treasury {
                state.ctip = Some(new.clone());
                state.treasury_count += 1;
            }
            deposit
        }
    };
    unconsolidated.retain(|ctip| !spent_deposits.contains(ctip));
    if !spends_treasury && had_treasury && !matches!(event, Some(Event::BundleSucceeded { .. })) {
        unconsolidated.push(new);
    }
    event
}

/// A transaction's deposit before the slot is active, assumed active
/// (`--assume-slot-active`): nothing guards the treasury output then, so it
/// may be swept, or not spent by the next deposit, and no payout can come
/// out of it. A deposit is what a new treasury output adds to the one it
/// spends (all its value if it spends none).
fn connect_tx_assumed_active(
    block_hash: &bitcoin::BlockHash,
    rules: &Rules,
    tx: &Transaction,
    state: &mut SlotState,
) -> Option<Event> {
    let txid: Txid = tx.compute_txid();
    let mut treasury_outputs = tx
        .output
        .iter()
        .enumerate()
        .filter(|(_, output)| is_treasury(&output.script_pubkey, rules));
    let spends_ctip = state
        .ctip
        .as_ref()
        .is_some_and(|ctip| tx.input.iter().any(|input| input.previous_output == ctip.outpoint));
    let Some((vout, new_ctip)) = treasury_outputs.next() else {
        if spends_ctip {
            tracing::info!(%block_hash, %txid, "Treasury swept, as the slot isn't active");
            state.ctip = None;
        }
        return None;
    };
    if treasury_outputs.next().is_some() {
        tracing::warn!(%block_hash, %txid, "Several treasury outputs");
        return None;
    }
    let old_value = match &state.ctip {
        Some(ctip) if spends_ctip => ctip.value,
        _ => 0,
    };
    let new_value = new_ctip.value.to_sat();
    let outpoint = OutPoint {
        txid,
        vout: vout as u32,
    };
    if new_value <= old_value {
        tracing::info!(%block_hash, %txid, "Treasury moved without a deposit, as the slot isn't active");
        state.ctip = Some(Ctip {
            outpoint,
            value: new_value,
        });
        return None;
    }
    let Some(address) = tx.output.get(vout + 1).and_then(deposit_address) else {
        tracing::warn!(%block_hash, %txid, "Deposit without an address");
        return None;
    };
    let event = Event::Deposit {
        sequence: state.deposit_count,
        outpoint,
        address,
        value: new_value - old_value,
    };
    state.ctip = Some(Ctip {
        outpoint,
        value: new_value,
    });
    state.treasury_count += 1;
    state.deposit_count += 1;
    Some(event)
}

/// `[u8; 32]` as hex
mod hex32 {
    use serde::{Deserialize as _, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(bytes: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 32], D::Error> {
        let mut res = [0; 32];
        hex::decode_to_slice(String::deserialize(deserializer)?, &mut res).map_err(D::Error::custom)?;
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::{
        Amount, Block, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut, Txid,
        Witness, absolute::LockTime, block::Header, block::Version, hashes::Hash as _, script::PushBytesBuf,
        transaction,
    };

    use super::{Event, M1_TAG, M2_TAG, M3_TAG, Rules, SlotState, compute_m6id, connect_block};
    use crate::params::Thresholds;

    const SLOT: u8 = 83;
    const RULES: Rules = Rules {
        slot: SLOT,
        op_drivechain: 0xb7,
        thresholds: Thresholds::SHORT,
        assume_active: false,
    };
    const ASSUMED: Rules = Rules {
        assume_active: true,
        ..RULES
    };

    fn op_return(data: Vec<u8>) -> TxOut {
        TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(PushBytesBuf::try_from(data).unwrap()),
        }
    }

    fn message(tag: [u8; 4], slot: u8, body: &[u8]) -> TxOut {
        op_return([&tag[..], &[slot], body].concat())
    }

    fn treasury(value: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(value),
            script_pubkey: ScriptBuf::from_bytes(vec![0xb7, 0x01, SLOT, 0x51]),
        }
    }

    fn payout(value: u64) -> TxOut {
        TxOut {
            value: Amount::from_sat(value),
            script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
        }
    }

    fn tx(inputs: Vec<OutPoint>, output: Vec<TxOut>) -> Transaction {
        Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: inputs
                .into_iter()
                .map(|previous_output| TxIn {
                    previous_output,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                })
                .collect(),
            output,
        }
    }

    fn outpoint(n: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_byte_array([n; 32]),
            vout: 0,
        }
    }

    fn block(coinbase_outputs: Vec<TxOut>, txs: Vec<Transaction>) -> Block {
        let coinbase = tx(vec![OutPoint::null()], [vec![payout(0)], coinbase_outputs].concat());
        Block {
            header: Header {
                version: Version::TWO,
                prev_blockhash: bitcoin::BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 0,
                bits: CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            },
            txdata: [vec![coinbase], txs].concat(),
        }
    }

    /// The slot activated at height 1 from a proposal at height 0
    fn activated() -> SlotState {
        let description = b"SideBoost".to_vec();
        let hash = bitcoin::hashes::sha256d::Hash::hash(&description).to_byte_array();
        let (_, mut state) = connect_block(
            &RULES,
            0,
            &block(vec![message(M1_TAG, SLOT, &description)], vec![]),
            SlotState::default(),
        );
        for height in 1..=6 {
            assert!(!state.active);
            (_, state) = connect_block(
                &RULES,
                height,
                &block(vec![message(M2_TAG, SLOT, &hash)], vec![]),
                state,
            );
        }
        assert!(state.active);
        assert!(state.proposals.is_empty());
        state
    }

    #[test]
    fn activation() {
        let description = b"SideBoost".to_vec();
        let hash = bitcoin::hashes::sha256d::Hash::hash(&description).to_byte_array();
        // An ACK in the proposal's own block doesn't count
        let both = block(
            vec![message(M1_TAG, SLOT, &description), message(M2_TAG, SLOT, &hash)],
            vec![],
        );
        let (_, state) = connect_block(&RULES, 0, &both, SlotState::default());
        assert_eq!(state.proposals[0].vote_count, 0);
        // Other slots' messages are ignored
        let other = block(vec![message(M1_TAG, SLOT + 1, &description)], vec![]);
        let (_, state) = connect_block(&RULES, 1, &other, state);
        assert_eq!(state.proposals.len(), 1);
        // Five ACKs aren't enough, six are
        let ack = block(vec![message(M2_TAG, SLOT, &hash)], vec![]);
        let mut state = state;
        for height in 2..7 {
            (_, state) = connect_block(&RULES, height, &ack, state);
        }
        assert_eq!((state.active, state.proposals[0].vote_count), (false, 5));
        (_, state) = connect_block(&RULES, 7, &ack, state);
        assert!(state.active);

        // A proposal without ACKs fails once it can't reach the threshold
        let (_, mut state) = connect_block(
            &RULES,
            0,
            &block(vec![message(M1_TAG, SLOT, &description)], vec![]),
            SlotState::default(),
        );
        let empty = block(vec![], vec![]);
        for height in 1..6 {
            (_, state) = connect_block(&RULES, height, &empty, state);
            assert_eq!(state.proposals.len(), 1);
        }
        (_, state) = connect_block(&RULES, 6, &empty, state);
        assert!(state.proposals.is_empty());
    }

    #[test]
    fn treasury_before_activation_is_ignored() {
        let deposit = tx(vec![outpoint(1)], vec![treasury(1000), op_return(b"addr".to_vec())]);
        let (events, state) = connect_block(&RULES, 0, &block(vec![], vec![deposit]), SlotState::default());
        assert!(events.is_empty());
        assert_eq!(state.ctip, None);
    }

    #[test]
    fn deposits_before_activation_if_assumed_active() {
        let deposit = tx(vec![outpoint(1)], vec![treasury(1000), op_return(b"addr".to_vec())]);
        let first_ctip = OutPoint {
            txid: deposit.compute_txid(),
            vout: 0,
        };
        let (events, state) = connect_block(&ASSUMED, 0, &block(vec![], vec![deposit]), SlotState::default());
        assert_eq!(
            events,
            vec![Event::Deposit {
                sequence: 0,
                outpoint: first_ctip,
                address: b"addr".to_vec(),
                value: 1000
            }]
        );
        assert!(!state.active);

        // One beside the treasury, not spending it, deposits all its value
        let beside = tx(vec![outpoint(2)], vec![treasury(700), op_return(b"b".to_vec())]);
        let (events, state) = connect_block(&ASSUMED, 1, &block(vec![], vec![beside.clone()]), state);
        assert!(matches!(events[..], [Event::Deposit { sequence: 1, value: 700, .. }]));
        let ctip = state.ctip.clone().unwrap().outpoint;
        assert_eq!(ctip.txid, beside.compute_txid());

        // Moved to a smaller output: no payout, no event
        let smaller = tx(vec![ctip], vec![treasury(100), op_return(b"c".to_vec())]);
        let (events, state) = connect_block(&ASSUMED, 2, &block(vec![], vec![smaller.clone()]), state);
        assert!(events.is_empty());
        assert_eq!(state.ctip.as_ref().unwrap().value, 100);
        assert_eq!(state.treasury_count, 2);

        // Swept: the next deposit starts from nothing
        let ctip = state.ctip.clone().unwrap().outpoint;
        let sweep = tx(vec![ctip], vec![payout(100)]);
        let again = tx(vec![outpoint(3)], vec![treasury(50), op_return(b"d".to_vec())]);
        let (events, state) = connect_block(&ASSUMED, 3, &block(vec![], vec![sweep, again]), state);
        assert!(matches!(events[..], [Event::Deposit { sequence: 2, value: 50, .. }]));
        assert_eq!(state.treasury_count, 3);

        // Once active, its treasury starts again: the first deposit spends
        // nothing, as a full enforcer has it, and numbers go on
        let description = b"SideBoost".to_vec();
        let hash = bitcoin::hashes::sha256d::Hash::hash(&description).to_byte_array();
        let (_, mut state) = connect_block(&ASSUMED, 4, &block(vec![message(M1_TAG, SLOT, &description)], vec![]), state);
        for height in 5..=10 {
            (_, state) = connect_block(&ASSUMED, height, &block(vec![message(M2_TAG, SLOT, &hash)], vec![]), state);
        }
        assert!(state.active);
        assert_eq!(state.ctip, None);
        let real = tx(vec![outpoint(4)], vec![treasury(2000), op_return(b"e".to_vec())]);
        let (events, state) = connect_block(&ASSUMED, 11, &block(vec![], vec![real]), state);
        assert!(matches!(events[..], [Event::Deposit { sequence: 3, value: 2000, .. }]));
        // And from then on the slot's rules are the full enforcer's: a
        // deposit beside the treasury output waits for consolidation
        let beside = tx(vec![outpoint(5)], vec![treasury(3000), op_return(b"f".to_vec())]);
        let consolidation = tx(
            vec![state.ctip.clone().unwrap().outpoint, at(&beside, 0)],
            vec![treasury(5000)],
        );
        let (events, state) = connect_block(&ASSUMED, 12, &block(vec![], vec![beside, consolidation]), state);
        assert!(matches!(events[..], [Event::Deposit { sequence: 4, value: 3000, .. }]));
        assert_eq!(state.ctip.as_ref().unwrap().value, 5000);
    }

    fn at(tx: &Transaction, vout: u32) -> OutPoint {
        OutPoint {
            txid: tx.compute_txid(),
            vout,
        }
    }

    /// Aggregated deposits, as bip300301_enforcer has them since v1.1.0
    #[test]
    fn deposits_and_bundles() {
        let state = activated();

        // The first deposit is the treasury output
        let first = tx(
            vec![outpoint(1)],
            vec![treasury(1000), op_return(b"addr".to_vec()), payout(5)],
        );
        let (events, state) = connect_block(&RULES, 7, &block(vec![], vec![first.clone()]), state);
        assert_eq!(
            events,
            vec![Event::Deposit {
                sequence: 0,
                outpoint: at(&first, 0),
                address: b"addr".to_vec(),
                value: 1000
            }]
        );
        assert_eq!(state.ctip, Some(super::Ctip { outpoint: at(&first, 0), value: 1000 }));
        assert_eq!((state.treasury_count, state.deposit_count), (1, 1));

        // Two deposits beside it, each its own treasury output and number,
        // and their consolidation with it, which is no deposit
        let a = tx(vec![outpoint(2)], vec![treasury(3000), op_return(b"a".to_vec())]);
        let b = tx(vec![outpoint(3)], vec![payout(1), treasury(700), op_return(b"b".to_vec())]);
        let consolidation = tx(vec![at(&first, 0), at(&a, 0), at(&b, 1)], vec![treasury(4700)]);
        let (events, state) = connect_block(
            &RULES,
            8,
            &block(vec![], vec![a.clone(), b.clone(), consolidation.clone()]),
            state,
        );
        assert_eq!(
            events,
            vec![
                Event::Deposit {
                    sequence: 1,
                    outpoint: at(&a, 0),
                    address: b"a".to_vec(),
                    value: 3000
                },
                Event::Deposit {
                    sequence: 2,
                    outpoint: at(&b, 1),
                    address: b"b".to_vec(),
                    value: 700
                },
            ]
        );
        assert_eq!(state.ctip, Some(super::Ctip { outpoint: at(&consolidation, 0), value: 4700 }));
        assert_eq!((state.treasury_count, state.deposit_count), (2, 3));

        // A deposit spending the treasury output replaces it at once; one
        // without an address is none
        let no_address = tx(vec![at(&consolidation, 0)], vec![treasury(9000)]);
        let (events, state) = connect_block(&RULES, 9, &block(vec![], vec![no_address]), state);
        assert!(events.is_empty());
        let chained = tx(
            vec![outpoint(4), at(&consolidation, 0)],
            vec![payout(1), treasury(5200), op_return(b"c".to_vec())],
        );
        let (events, state) = connect_block(&RULES, 9, &block(vec![], vec![chained.clone()]), state);
        assert!(matches!(events[..], [Event::Deposit { sequence: 3, value: 500, .. }]));
        assert_eq!(state.ctip.as_ref().unwrap().outpoint, at(&chained, 1));
        assert_eq!((state.treasury_count, state.deposit_count), (3, 4));

        // A bundle paying 1,000 sats with a 200-sat fee, paid out from the
        // treasury and a deposit of the same block, proposed: its M6ID is
        // over all the treasury it spends
        let d = tx(vec![outpoint(5)], vec![treasury(300), op_return(b"d".to_vec())]);
        let m6 = tx(vec![at(&chained, 1), at(&d, 0)], vec![treasury(4300), payout(1000)]);
        let m6id = compute_m6id(&m6, 5500).unwrap();
        let other_m6id = [7; 32];
        let m3 = |m6id: [u8; 32]| message(M3_TAG, SLOT, &m6id);
        let (events, state) = connect_block(&RULES, 10, &block(vec![m3(m6id), m3(other_m6id)], vec![]), state);
        assert_eq!(
            events,
            vec![
                Event::BundleSubmitted { m6id },
                Event::BundleSubmitted { m6id: other_m6id }
            ]
        );
        // Proposed again, it's ignored
        let (events, state) = connect_block(&RULES, 11, &block(vec![m3(m6id)], vec![]), state);
        assert!(events.is_empty());
        assert_eq!(state.pending.len(), 2);

        // Paid out: the deposit, then the payout, numbered by the treasury
        let (events, state) = connect_block(&RULES, 12, &block(vec![], vec![d.clone(), m6.clone()]), state);
        assert_eq!(
            events,
            vec![
                Event::Deposit {
                    sequence: 4,
                    outpoint: at(&d, 0),
                    address: b"d".to_vec(),
                    value: 300
                },
                Event::BundleSucceeded {
                    m6id,
                    sequence: 3,
                    transaction: bitcoin::consensus::serialize(&m6)
                },
            ]
        );
        assert_eq!(state.ctip, Some(super::Ctip { outpoint: at(&m6, 0), value: 4300 }));
        assert_eq!((state.treasury_count, state.deposit_count), (4, 5));
        assert_eq!(state.pending.len(), 1);

        // The other expires after 10 blocks
        let (events, state) = connect_block(&RULES, 20, &block(vec![], vec![]), state);
        assert!(events.is_empty());
        let (events, state) = connect_block(&RULES, 21, &block(vec![], vec![]), state);
        assert_eq!(events, vec![Event::BundleFailed { m6id: other_m6id }]);
        assert!(state.pending.is_empty());

        // A block leaving a deposit unconsolidated (invalid, so only logged):
        // the deposit is reported, the treasury output stays
        let e = tx(vec![outpoint(6)], vec![treasury(50), op_return(b"e".to_vec())]);
        let (events, state) = connect_block(&RULES, 22, &block(vec![], vec![e]), state);
        assert!(matches!(events[..], [Event::Deposit { sequence: 5, value: 50, .. }]));
        assert_eq!(state.ctip.as_ref().unwrap().outpoint, at(&m6, 0));
    }

    /// The txid of the payout blinded: no inputs, and the fee in place of
    /// the treasury output
    #[test]
    fn m6id_is_bip300s() {
        let m6 = tx(vec![outpoint(1)], vec![treasury(400), payout(1000)]);
        let mut blinded = m6.clone();
        blinded.input.clear();
        blinded.output[0] = TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::new_op_return(100u64.to_be_bytes()),
        };
        assert_eq!(compute_m6id(&m6, 1500), Some(blinded.compute_txid().to_byte_array()));
        // More than the treasury
        assert_eq!(compute_m6id(&m6, 1300), None);
    }

    #[test]
    fn state_roundtrips_as_json() {
        let mut state = activated();
        state.pending.push(super::PendingBundle {
            m6id: [1; 32],
            proposal_height: 3,
        });
        let json = serde_json::to_string(&state).unwrap();
        assert_eq!(serde_json::from_str::<SlotState>(&json).unwrap(), state);
    }
}
