pub fn print_instruction(
    addr: usize,
    bytes: &[u8],
    mnemonic: &str,
    operands: &str,
    comment: Option<&str>,
) {
    const MAX_INLINE: usize = 8;
    let first = &bytes[..bytes.len().min(MAX_INLINE)];
    let hex_col = first
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ");

    let mut line = if operands.is_empty() {
        format!("{:08X}:  {:<24} {}", addr, hex_col, mnemonic)
    } else {
        format!(
            "{:08X}:  {:<24} {:<16} {}",
            addr, hex_col, mnemonic, operands
        )
    };

    if let Some(c) = comment {
        line = format!("{:<66} ; {}", line, c);
    }
    println!("{}", line);

    for (i, chunk) in bytes.chunks(MAX_INLINE).enumerate().skip(1) {
        let cont = chunk
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(" ");
        println!("{:08X}:  {}", addr + i * MAX_INLINE, cont);
    }
}

pub fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

pub fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    data.get(off..off + 2)
        .map(|s| u16::from_be_bytes([s[0], s[1]]))
}

pub fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    data.get(off..off + 4)
        .map(|s| u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

pub fn read_uleb128(data: &[u8], cursor: &mut usize) -> Option<u32> {
    let mut res = 0u32;
    let mut shift = 0;
    for _ in 0..5 {
        let b = *data.get(*cursor)?;
        *cursor += 1;
        res |= ((b & 0x7F) as u32) << shift;
        if (b & 0x80) == 0 {
            return Some(res);
        }
        shift += 7;
    }
    None
}
