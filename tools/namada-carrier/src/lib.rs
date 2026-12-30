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
}
