program spore_mailbox.aleo {
    @noupgrade
    constructor() {}

    record Envelope {
        owner: address,
        pointer: [u8; 106],
    }

    fn deliver(private recipient: address, private pointer: [u8; 106]) -> Envelope {
        assert(pointer[0] == 1u8 || pointer[0] == 2u8);
        assert_eq(pointer[1], 0u8);
        let live: bool = false;
        for i: u32 in 66u32..74u32 {
            live = live || pointer[i] != 0u8;
        }
        assert(live);
        for i: u32 in 74u32..106u32 {
            assert(pointer[0] == 2u8 || pointer[i] == 0u8);
        }
        return Envelope { owner: recipient, pointer };
    }
}
