import spore_mailbox.aleo;
program test_spore_mailbox.aleo {
    @noupgrade
    constructor() {}

    @test
    fn test_delivery() {
        let data: [u8; 106] = [0u8; 106];
        data[0] = 2u8;
        data[26] = 254u8;
        data[27] = 128u8;
        data[66] = 1u8;
        data[105] = 255u8;
        let item: spore_mailbox.aleo::Envelope = spore_mailbox.aleo::deliver(std::ctx::signer(), data);
        assert_eq(item.owner, std::ctx::signer());
        assert_eq(item.pointer, data);
    }

    @test
    fn test_v1() {
        let data: [u8; 106] = [0u8; 106];
        data[0] = 1u8;
        data[1] = 0u8;
        data[66] = 1u8;
        data[105] = 0u8;
        let item: spore_mailbox.aleo::Envelope = spore_mailbox.aleo::deliver(std::ctx::signer(), data);
        assert_eq(item.pointer, data);
    }

    @test
    @should_fail
    fn test_bad_padding() {
        let data: [u8; 106] = [0u8; 106];
        data[0] = 1u8;
        data[1] = 0u8;
        data[66] = 1u8;
        data[105] = 1u8;
        let item: spore_mailbox.aleo::Envelope = spore_mailbox.aleo::deliver(std::ctx::signer(), data);
        assert_eq(item.pointer, data);
    }

    @test
    @should_fail
    fn test_bad_version() {
        let data: [u8; 106] = [0u8; 106];
        data[0] = 3u8;
        data[1] = 0u8;
        data[66] = 1u8;
        data[105] = 0u8;
        let item: spore_mailbox.aleo::Envelope = spore_mailbox.aleo::deliver(std::ctx::signer(), data);
        assert_eq(item.pointer, data);
    }

    @test
    @should_fail
    fn test_zero_deadline() {
        let data: [u8; 106] = [0u8; 106];
        data[0] = 2u8;
        data[1] = 0u8;
        data[66] = 0u8;
        data[105] = 0u8;
        let item: spore_mailbox.aleo::Envelope = spore_mailbox.aleo::deliver(std::ctx::signer(), data);
        assert_eq(item.pointer, data);
    }

    @test
    @should_fail
    fn test_reserved() {
        let data: [u8; 106] = [0u8; 106];
        data[0] = 2u8;
        data[1] = 1u8;
        data[66] = 1u8;
        data[105] = 0u8;
        let item: spore_mailbox.aleo::Envelope = spore_mailbox.aleo::deliver(std::ctx::signer(), data);
        assert_eq(item.pointer, data);
    }
}
