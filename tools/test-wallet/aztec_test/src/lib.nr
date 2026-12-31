use aztec::test::helpers::test_environment::TestEnvironment;
use spore_mailbox::SporeMailbox;

#[test]
unconstrained fn deliver_v2() {
    let mut env = TestEnvironment::new();
    let alice = env.create_light_account();
    let bob = env.create_light_account();
    let observer = env.create_light_account();
    let addr = env.deploy("@spore_mailbox/SporeMailbox").without_initializer();
    let mut data = [0u8; 106];
    data[0] = 2;
    data[66] = 1;
    data[105] = 255;
    env.call_private(alice, SporeMailbox::at(addr).deliver(bob, data));
    let selector = SporeMailbox::Envelope::get_event_type_id();
    let events = private_events(selector, addr, bob);
    assert_eq(events.len(), 1);
    assert_eq(events.get(0), BoundedVec::from_array(aztec_wire::pack(data)));
    assert_eq(private_events(selector, addr, observer).len(), 0);
}

use aztec::{
    event::{event_interface::EventInterface, EventSelector},
    protocol::address::AztecAddress,
};

#[oracle(aztec_txe_getPrivateEvents)]
unconstrained fn private_events(
    selector: EventSelector,
    contract_address: AztecAddress,
    scope: AztecAddress,
) -> BoundedVec<BoundedVec<Field, 10>, 5> {}
