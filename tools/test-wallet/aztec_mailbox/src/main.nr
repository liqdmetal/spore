use aztec::macros::aztec;

#[aztec]
pub contract SporeMailbox {
    use aztec::{
        macros::{events::event, functions::external},
        messages::delivery::MessageDelivery,
        protocol::address::AztecAddress,
    };

    #[event]
    pub struct Envelope {
        pointer: [Field; 4],
    }

    #[external("private")]
    fn deliver(recipient: AztecAddress, pointer: [u8; 106]) {
        let message = self.emit(Envelope { pointer: aztec_wire::pack(pointer) });
        message.deliver_to(recipient, MessageDelivery::onchain_constrained());
    }
}
