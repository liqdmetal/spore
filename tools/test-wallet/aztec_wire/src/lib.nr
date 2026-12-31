// Payload for an encrypted private event. Never emit these fields publicly.
pub fn pack(data: [u8; 106]) -> [Field; 4] {
    assert((data[0] == 1) | (data[0] == 2));
    assert(data[1] == 0);
    let mut deadline = 0u8;
    for i in 66..74 {
        deadline = deadline | data[i];
    }
    assert(deadline != 0);
    for i in 74..106 {
        assert((data[0] == 2) | (data[i] == 0));
    }
    let mut result = [0; 4];
    for i in 0..106 {
        let j = i / 27;
        result[j] = result[j] * 256 + data[i] as Field;
    }
    result
}

#[test]
fn v2_go_vector() {
    let mut data = [0u8; 106];
    data[0] = 2;
    data[26] = 254;
    data[27] = 128;
    data[66] = 1;
    data[105] = 255;
    assert(pack(data) == [
        2 * 0x10000000000000000000000000000000000000000000000000000 + 254,
        128 * 0x10000000000000000000000000000000000000000000000000000,
        0x10000000000000000000000000000,
        255,
    ]);
}

#[test]
fn v1() {
    let mut data = [0u8; 106];
    data[0] = 1;
    data[73] = 1;
    assert(pack(data)[3] == 0);
}

#[test(should_fail)]
fn reject_padding() {
    let mut data = [0u8; 106];
    data[0] = 1;
    data[1] = 0;
    data[66] = 1;
    data[105] = 1;
    let _ = pack(data);
}

#[test(should_fail)]
fn reject_reserved() {
    let mut data = [0u8; 106];
    data[0] = 1;
    data[1] = 1;
    data[66] = 1;
    data[105] = 0;
    let _ = pack(data);
}

#[test(should_fail)]
fn reject_version() {
    let mut data = [0u8; 106];
    data[0] = 3;
    data[1] = 0;
    data[66] = 1;
    data[105] = 0;
    let _ = pack(data);
}

#[test(should_fail)]
fn reject_deadline() {
    let mut data = [0u8; 106];
    data[0] = 1;
    data[1] = 0;
    data[66] = 0;
    data[105] = 0;
    let _ = pack(data);
}
