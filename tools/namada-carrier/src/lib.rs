//! Offline MASP output construction. No transaction signing, broadcasting,
//! public memo or spending-key interface.
use masp_primitives::{
    asset_type::AssetType,
    consensus::{BlockHeight, TestNetwork, TEST_NETWORK},
    memo::MemoBytes,
    sapling::PaymentAddress,
    transaction::builder::Builder,
};

const PREFIX: &[u8] = b"\xffSPORE";

fn valid(p: &[u8]) -> bool {
    matches!((p.first(), p.len()), (Some(1), 74) | (Some(2), 106))
        && p[1] == 0
        && p[66..74] != [0; 8]
}

fn encode(p: &[u8]) -> Result<MemoBytes, &'static str> {
    if !valid(p) {
        return Err("invalid E2 pointer");
    }
    let mut data = [0u8; 512];
    data[..6].copy_from_slice(PREFIX);
    data[6] = p.len() as u8;
    data[7..7 + p.len()].copy_from_slice(p);
    MemoBytes::from_bytes(&data).map_err(|_| "invalid memo")
}

/// Extract a candidate from a wallet-decrypted note. Authenticate the E2
/// sender separately before accepting any message.
pub fn decode(memo: &MemoBytes) -> Option<&[u8]> {
    let raw = memo.as_array();
    let end = 7 + raw[6] as usize;
    let p = &raw[7..end];
    (raw.starts_with(PREFIX) && valid(p) && raw[end..].iter().all(|b| *b == 0)).then_some(p)
}

/// Start a testnet builder for a single-asset payment. The caller supplies
/// the resolved asset and values. No spends or proofs are constructed.
pub fn outputs(
    height: BlockHeight,
    asset: AssetType,
    recipient: PaymentAddress,
    value: u64,
    change: Option<(PaymentAddress, u64)>,
    pointer: &[u8],
) -> Result<Builder<TestNetwork>, &'static str> {
    if value == 0 {
        return Err("empty payment");
    }
    let mut builder: Builder<TestNetwork> = Builder::new(TEST_NETWORK, height);
    builder
        .add_sapling_output(None, recipient, asset, value, encode(pointer)?)
        .map_err(|_| "recipient output rejected")?;
    if let Some((address, amount)) = change {
        if amount == 0 || address == recipient {
            return Err("invalid change");
        }
        builder
            .add_sapling_output(None, address, asset, amount, MemoBytes::empty())
            .map_err(|_| "change output rejected")?;
    }
    Ok(builder)
}

/// Results for one confirmed MASP transaction. Pointers are unauthenticated
/// candidates until the E2 receiver verifies the pinned sender and deadline.
#[derive(Default)]
pub struct Scan {
    pub received_notes: usize,
    pub pointers: Vec<Vec<u8>>,
}

/// Scan one transaction with the recipient's external incoming viewing key.
/// The caller checks chain inclusion and supplies the inclusion height. Split
/// payments may repeat a memo, so emit each distinct pointer only once per tx.
pub fn scan_outputs<P: Clone>(
    height: BlockHeight,
    key: &masp_primitives::sapling::note_encryption::PreparedIncomingViewingKey,
    outputs: &[masp_primitives::transaction::components::sapling::OutputDescription<P>],
) -> Scan {
    use masp_primitives::sapling::note_encryption::try_sapling_note_decryption;
    let mut result = Scan::default();
    let mut seen = std::collections::HashSet::new();
    for output in outputs {
        let Some((note, _, memo)) = try_sapling_note_decryption(&TEST_NETWORK, height, key, output)
        else {
            continue;
        };
        if note.value == 0 {
            continue;
        }
        result.received_notes += 1;
        if let Some(pointer) = decode(&memo) {
            if seen.insert(pointer.to_vec()) {
                result.pointers.push(pointer.to_vec());
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use group::GroupEncoding;
    use masp_primitives::{
        sapling::{
            note_encryption::{
                sapling_note_encryption, try_sapling_note_decryption, PreparedIncomingViewingKey,
            },
            Rseed,
        },
        transaction::components::sapling::{fees::OutputView, OutputDescription},
        zip32::{ExtendedSpendingKey, Scope},
    };
    #[test]
    fn shielded_roundtrip() {
        let height = BlockHeight::from_u32(100);
        let asset = AssetType::new(b"fixture").unwrap();
        let wallet = |b| ExtendedSpendingKey::master(&[b; 32]).to_diversifiable_full_viewing_key();
        let bob = wallet(1);
        let alice = wallet(2);
        let dest = bob.default_address().1;
        let change = alice.default_address().1;
        for (version, len) in [(1, 74), (2, 106)] {
            let mut p = vec![0; len];
            p[0] = version;
            p[66] = 1;
            let b = outputs(height, asset, dest, 1, Some((change, 2)), &p).unwrap();
            assert!(b.transparent_outputs().is_empty());
            assert_eq!(b.sapling_outputs().len(), 2);
            assert_eq!(b.sapling_outputs()[0].address(), dest);
            assert_eq!(b.sapling_outputs()[1].address(), change);
            // Exercise note encryption separately from proof generation. The fixture
            // contains no valid proof and cannot be broadcast.
            let note = dest
                .create_note(asset, 1, Rseed::AfterZip212([version; 32]))
                .unwrap();
            let cmu = note.cmu();
            let ne = sapling_note_encryption::<TestNetwork>(None, note, dest, encode(&p).unwrap());
            let output = OutputDescription {
                cv: Default::default(),
                cmu,
                ephemeral_key: ne.epk().to_bytes().into(),
                enc_ciphertext: ne.encrypt_note_plaintext(),
                out_ciphertext: [0; 80],
                zkproof: (),
            };
            let scan = |key| {
                scan_outputs(
                    height,
                    &PreparedIncomingViewingKey::new(&key),
                    &[output.clone(), output.clone()],
                )
            };
            let incoming = scan(bob.to_ivk(Scope::External));
            assert_eq!(incoming.received_notes, 2);
            assert_eq!(incoming.pointers, vec![p.clone()]);
            let unrelated = scan(alice.to_ivk(Scope::External));
            assert_eq!(unrelated.received_notes, 0);
            assert!(unrelated.pointers.is_empty());
            let decrypt = |key| {
                try_sapling_note_decryption(
                    &TEST_NETWORK,
                    height,
                    &PreparedIncomingViewingKey::new(&key),
                    &output,
                )
            };
            let (_, _, memo) = decrypt(bob.to_ivk(Scope::External)).unwrap();
            assert_eq!(decode(&memo), Some(p.as_slice()));
            assert!(decrypt(alice.to_ivk(Scope::External)).is_none());
            assert_eq!(decode(&MemoBytes::empty()), None);
            p[66] = 0;
            assert!(encode(&p).is_err());
        }
    }

    #[cfg(feature = "proof-test")]
    #[test]
    #[ignore = "requires local MASP parameters in MASP_PARAMS_DIR"]
    fn proven_output_roundtrip() {
        use masp_primitives::{
            consensus::BranchId,
            transaction::{
                components::{
                    amount::U64Sum, sapling::builder::RngBuildParams, transparent::TxOut,
                },
                fees::fixed::FeeRule,
                Transaction, TransparentAddress,
            },
        };
        use masp_proofs::{
            bellman::groth16::{prepare_verifying_key, Proof, VerifyingKey},
            jubjub::ExtendedPoint,
            prover::LocalTxProver,
            sapling::SaplingVerificationContext,
        };
        use rand::rngs::OsRng;
        let dir = std::path::PathBuf::from(std::env::var_os("MASP_PARAMS_DIR").unwrap());
        let prover = LocalTxProver::new(
            &dir.join("masp-spend.params"),
            &dir.join("masp-output.params"),
            &dir.join("masp-convert.params"),
        );
        let height = BlockHeight::from_u32(100);
        let asset = AssetType::new(b"fixture").unwrap();
        let wallet = |b| ExtendedSpendingKey::master(&[b; 32]).to_diversifiable_full_viewing_key();
        let bob = wallet(1);
        let alice = wallet(2);
        let mut pointer = [0; 106];
        pointer[0] = 2;
        pointer[66] = 1;
        pointer[74..].fill(42);
        let mut builder = outputs(
            height,
            asset,
            bob.default_address().1,
            1,
            Some((alice.default_address().1, 2)),
            &pointer,
        )
        .unwrap();
        // Synthetic input only. This fixture has no ledger funds or wrapper.
        builder
            .add_transparent_input(TxOut {
                asset_type: asset,
                value: 3,
                address: TransparentAddress([7; 20]),
            })
            .unwrap();
        let (tx, _) = builder
            .build(
                &prover,
                &FeeRule::non_standard(U64Sum::zero()),
                &mut OsRng,
                &mut RngBuildParams::new(OsRng),
            )
            .unwrap();
        let mut raw = Vec::new();
        tx.write(&mut raw).unwrap();
        assert!(!raw.windows(PREFIX.len()).any(|s| s == PREFIX));
        assert!(!raw.windows(pointer.len()).any(|s| s == pointer));
        let parsed = Transaction::read(&raw[..], BranchId::MASP).unwrap();
        let outputs = &parsed.sapling_bundle().unwrap().shielded_outputs;
        let params = std::fs::File::open(dir.join("masp-output.params")).unwrap();
        let vk = prepare_verifying_key(&VerifyingKey::read(params).unwrap());
        let mut verifier = SaplingVerificationContext::new(true);
        for output in outputs {
            assert!(verifier.check_output(
                output.cv,
                output.cmu,
                ExtendedPoint::from_bytes(&output.ephemeral_key.0).unwrap(),
                Proof::read(&output.zkproof[..]).unwrap(),
                &vk,
            ));
        }
        let scan = |key| scan_outputs(height, &PreparedIncomingViewingKey::new(&key), outputs);
        let received = scan(bob.to_ivk(Scope::External));
        assert_eq!(received.received_notes, 1);
        assert_eq!(received.pointers, vec![pointer.to_vec()]);
        let change = scan(alice.to_ivk(Scope::External));
        assert_eq!(change.received_notes, 1);
        assert!(change.pointers.is_empty());
        assert_eq!(scan(wallet(3).to_ivk(Scope::External)).received_notes, 0);
    }
}
