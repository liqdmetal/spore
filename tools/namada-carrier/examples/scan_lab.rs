//! Read a local lab height, viewing key and MASP section from a private pipe.
//! Emit only length-prefixed candidate pointers. Inclusion is checked upstream.
use masp_primitives::{
    consensus::{BlockHeight, BranchId},
    sapling::note_encryption::PreparedIncomingViewingKey,
    transaction::Transaction,
    zip32::{ExtendedFullViewingKey, Scope},
};
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut height = [0; 4];
    input.read_exact(&mut height)?;
    let key = ExtendedFullViewingKey::read(&mut input)?.to_diversifiable_full_viewing_key();
    let ivk = PreparedIncomingViewingKey::new(&key.to_ivk(Scope::External));
    let tx = Transaction::read(&mut input, BranchId::MASP)?;
    if let Some(bundle) = tx.sapling_bundle() {
        let result = spore_namada_carrier::scan_outputs(
            BlockHeight::from_u32(u32::from_le_bytes(height)),
            &ivk,
            &bundle.shielded_outputs,
        );
        let mut output = io::stdout().lock();
        for p in result.pointers {
            output.write_all(&[p.len() as u8])?;
            output.write_all(&p)?;
        }
    }
    Ok(())
}
