use crate::dex_pool::DexPool;
use crate::fmt::{print_instruction, read_u16_le, read_u32_le, read_uleb128};

pub fn disassemble(data: &[u8]) {
    let pool = DexPool::parse(data);
    let defs_sz = read_u32_le(data, 0x60).unwrap_or(0) as usize;
    let defs_off = read_u32_le(data, 0x64).unwrap_or(0) as usize;
    println!(
        "; DEX class_defs: {} entries at offset 0x{:08X}\n",
        defs_sz, defs_off
    );

    for i in 0..defs_sz {
        let def_off = defs_off + i * 32;
        let Some(cls_idx) = read_u32_le(data, def_off) else {
            break;
        };
        let Some(cd_off) = read_u32_le(data, def_off + 24) else {
            break;
        };
        if cd_off == 0 {
            continue;
        }
        let mut cur = cd_off as usize;
        let sf = read_uleb128(data, &mut cur).unwrap_or(0);
        let inf = read_uleb128(data, &mut cur).unwrap_or(0);
        let dm = read_uleb128(data, &mut cur).unwrap_or(0);
        let vm = read_uleb128(data, &mut cur).unwrap_or(0);
        for _ in 0..(sf + inf) {
            let _ = read_uleb128(data, &mut cur);
            let _ = read_uleb128(data, &mut cur);
        }
        let mut m_idx = 0u32;
        for m in 0..(dm + vm) {
            if m == dm {
                m_idx = 0;
            }
            m_idx += read_uleb128(data, &mut cur).unwrap_or(0);
            let _ = read_uleb128(data, &mut cur);
            let code_off = read_uleb128(data, &mut cur).unwrap_or(0) as usize;
            if code_off != 0 {
                println!(
                    "; --- {} | {} (code @ 0x{:08X}) ---",
                    pool.ty(cls_idx as usize),
                    pool.method(data, m_idx as usize),
                    code_off
                );
                disassemble_code_item(data, &pool, code_off);
                println!();
            }
        }
    }
}

fn disassemble_code_item(data: &[u8], pool: &DexPool, code_off: usize) {
    let regs = read_u16_le(data, code_off).unwrap_or(0);
    let ins = read_u16_le(data, code_off + 2).unwrap_or(0);
    let outs = read_u16_le(data, code_off + 4).unwrap_or(0);
    let units_total = read_u32_le(data, code_off + 12).unwrap_or(0) as usize;
    println!(
        "; regs={}, ins={}, outs={}, units={}",
        regs, ins, outs, units_total
    );

    let mut pc = code_off + 16;
    let end_pc = pc + units_total * 2;

    while pc + 2 <= end_pc && pc + 2 <= data.len() {
        let u0 = read_u16_le(data, pc).unwrap();
        let op = (u0 & 0xFF) as u8;
        let hi = (u0 >> 8) as u8;

        if op == 0x00 && hi != 0x00 {
            let (units, mnem, ops) = match u0 {
                0x0100 => {
                    let sz = read_u16_le(data, pc + 2).unwrap_or(0) as usize;
                    (4 + sz * 2, ".packed-switch", format!("{} entries", sz))
                }
                0x0200 => {
                    let sz = read_u16_le(data, pc + 2).unwrap_or(0) as usize;
                    (2 + sz * 4, ".sparse-switch", format!("{} entries", sz))
                }
                0x0300 => {
                    let w = read_u16_le(data, pc + 2).unwrap_or(0) as usize;
                    let sz = read_u32_le(data, pc + 4).unwrap_or(0) as usize;
                    (
                        4 + (sz * w + 1) / 2,
                        ".array-data",
                        format!("width={}, count={}", w, sz),
                    )
                }
                _ => (1, ".word", format!("0x{:04X}", u0)),
            };
            let end = (pc + units * 2).min(data.len());
            print_instruction(pc, &data[pc..end], mnem, &ops, None);
            pc += units * 2;
            continue;
        }

        let u1 = read_u16_le(data, pc + 2).unwrap_or(0);
        let u2 = read_u16_le(data, pc + 4).unwrap_or(0);
        let (units, mnem, ops, cmt) = decode_op(data, pool, pc, op, hi, u0, u1, u2);
        let end = (pc + units * 2).min(data.len());
        print_instruction(pc, &data[pc..end], mnem, &ops, cmt.as_deref());
        pc += units * 2;
    }
}

fn decode_op(
    data: &[u8],
    pool: &DexPool,
    pc: usize,
    op: u8,
    hi: u8,
    u0: u16,
    u1: u16,
    u2: u16,
) -> (usize, &'static str, String, Option<String>) {
    let mnem = MNEMONICS[op as usize];
    match op {
        0x00 | 0x0E => (1, mnem, String::new(), None),
        0x01 | 0x04 | 0x07 | 0x21 | 0x7B..=0x8F | 0xB0..=0xCF => {
            (1, mnem, format!("v{}, v{}", hi & 0xF, hi >> 4), None)
        }
        0x02 | 0x05 | 0x08 => (2, mnem, format!("v{}, v{}", hi, u1), None),
        0x03 | 0x06 | 0x09 => (3, mnem, format!("v{}, v{}", u1, u2), None),
        0x0A..=0x0D | 0x0F..=0x11 | 0x1D | 0x1E | 0x27 => (1, mnem, format!("v{}", hi), None),
        0x12 => (
            1,
            mnem,
            format!("v{}, #{}", hi & 0xF, (hi as i8) >> 4),
            None,
        ),
        0x13 | 0x16 => (2, mnem, format!("v{}, #{}", hi, u1 as i16), None),
        0x14 | 0x17 => (
            3,
            mnem,
            format!("v{}, #0x{:X}", hi, read_u32_le(data, pc + 2).unwrap_or(0)),
            None,
        ),
        0x15 => (
            2,
            mnem,
            format!("v{}, #0x{:08X}", hi, (u1 as u32) << 16),
            None,
        ),
        0x19 => (
            2,
            mnem,
            format!("v{}, #0x{:016X}", hi, (u1 as u64) << 48),
            None,
        ),
        0x18 => {
            let v = (read_u32_le(data, pc + 2).unwrap_or(0) as u64)
                | ((read_u32_le(data, pc + 6).unwrap_or(0) as u64) << 32);
            (5, mnem, format!("v{}, #0x{:016X}", hi, v), None)
        }
        0x1A => (
            2,
            mnem,
            format!("v{}, string@0x{:04X}", hi, u1),
            Some(format!("{:?}", pool.string(u1 as usize))),
        ),
        0x1B => {
            let idx = read_u32_le(data, pc + 2).unwrap_or(0);
            (
                3,
                mnem,
                format!("v{}, string@0x{:08X}", hi, idx),
                Some(format!("{:?}", pool.string(idx as usize))),
            )
        }
        0x1C | 0x1F | 0x22 => (
            2,
            mnem,
            format!("v{}, type@0x{:04X}", hi, u1),
            Some(pool.ty(u1 as usize).into()),
        ),
        0x60..=0x6D => (
            2,
            mnem,
            format!("v{}, field@0x{:04X}", hi, u1),
            Some(pool.field(u1 as usize)),
        ),
        0x20 | 0x23 => (
            2,
            mnem,
            format!("v{}, v{}, type@0x{:04X}", hi & 0xF, hi >> 4, u1),
            Some(pool.ty(u1 as usize).into()),
        ),
        0x52..=0x5F => (
            2,
            mnem,
            format!("v{}, v{}, field@0x{:04X}", hi & 0xF, hi >> 4, u1),
            Some(pool.field(u1 as usize)),
        ),
        0x24 | 0x6E..=0x72 => {
            let regs = [
                u2 & 0xF,
                (u2 >> 4) & 0xF,
                (u2 >> 8) & 0xF,
                (u2 >> 12) & 0xF,
                (hi & 0xF) as u16,
            ];
            let list = regs[..((hi >> 4) as usize).min(5)]
                .iter()
                .map(|r| format!("v{}", r))
                .collect::<Vec<_>>()
                .join(", ");
            let (kind, cmt) = if op == 0x24 {
                ("type", pool.ty(u1 as usize).into())
            } else {
                ("method", pool.method(data, u1 as usize))
            };
            (
                3,
                mnem,
                format!("{{{}}}, {}@0x{:04X}", list, kind, u1),
                Some(cmt),
            )
        }
        0x25 | 0x74..=0x78 => {
            let cnt = hi as u16;
            let rng = if cnt == 0 {
                String::new()
            } else {
                format!("v{}..v{}", u2, u2.saturating_add(cnt - 1))
            };
            let (kind, cmt) = if op == 0x25 {
                ("type", pool.ty(u1 as usize).into())
            } else {
                ("method", pool.method(data, u1 as usize))
            };
            (
                3,
                mnem,
                format!("{{{}}}, {}@0x{:04X}", rng, kind, u1),
                Some(cmt),
            )
        }
        0x26 | 0x2B | 0x2C => {
            let rel = (read_u32_le(data, pc + 2).unwrap_or(0) as i32) as isize * 2;
            (
                3,
                mnem,
                format!("v{}, 0x{:08X} ({:+})", hi, pc.wrapping_add_signed(rel), rel),
                None,
            )
        }
        0x28 => {
            let rel = (hi as i8) as isize * 2;
            (
                1,
                mnem,
                format!("0x{:08X} ({:+})", pc.wrapping_add_signed(rel), rel),
                None,
            )
        }
        0x29 => {
            let rel = (u1 as i16) as isize * 2;
            (
                2,
                mnem,
                format!("0x{:08X} ({:+})", pc.wrapping_add_signed(rel), rel),
                None,
            )
        }
        0x2A => {
            let rel = (read_u32_le(data, pc + 2).unwrap_or(0) as i32) as isize * 2;
            (
                3,
                mnem,
                format!("0x{:08X} ({:+})", pc.wrapping_add_signed(rel), rel),
                None,
            )
        }
        0x2D..=0x31 | 0x44..=0x51 | 0x90..=0xAF => (
            2,
            mnem,
            format!("v{}, v{}, v{}", hi, u1 & 0xFF, u1 >> 8),
            None,
        ),
        0x32..=0x37 => {
            let rel = (u1 as i16) as isize * 2;
            (
                2,
                mnem,
                format!(
                    "v{}, v{}, 0x{:08X}",
                    hi & 0xF,
                    hi >> 4,
                    pc.wrapping_add_signed(rel)
                ),
                None,
            )
        }
        0x38..=0x3D => {
            let rel = (u1 as i16) as isize * 2;
            (
                2,
                mnem,
                format!("v{}, 0x{:08X}", hi, pc.wrapping_add_signed(rel)),
                None,
            )
        }
        0xD0..=0xD7 => (
            2,
            mnem,
            format!("v{}, v{}, #{}", hi & 0xF, hi >> 4, u1 as i16),
            None,
        ),
        0xD8..=0xE2 => (
            2,
            mnem,
            format!("v{}, v{}, #{}", hi, u1 & 0xFF, (u1 >> 8) as i8),
            None,
        ),
        0xFA | 0xFB => (
            4,
            mnem,
            format!(
                "method@0x{:04X}, proto@0x{:04X}",
                u1,
                read_u16_le(data, pc + 6).unwrap_or(0)
            ),
            Some(pool.method(data, u1 as usize)),
        ),
        0xFC | 0xFD => (3, mnem, format!("call_site@0x{:04X}", u1), None),
        0xFE => (
            2,
            mnem,
            format!("v{}, method_handle@0x{:04X}", hi, u1),
            None,
        ),
        0xFF => (2, mnem, format!("v{}, proto@0x{:04X}", hi, u1), None),
        _ => (1, ".word", format!("0x{:04X}", u0), None),
    }
}

const MNEMONICS: [&str; 256] = [
    "nop",
    "move",
    "move/from16",
    "move/16",
    "move-wide",
    "move-wide/from16",
    "move-wide/16",
    "move-object",
    "move-object/from16",
    "move-object/16",
    "move-result",
    "move-result-wide",
    "move-result-object",
    "move-exception",
    "return-void",
    "return",
    "return-wide",
    "return-object",
    "const/4",
    "const/16",
    "const",
    "const/high16",
    "const-wide/16",
    "const-wide/32",
    "const-wide",
    "const-wide/high16",
    "const-string",
    "const-string/jumbo",
    "const-class",
    "monitor-enter",
    "monitor-exit",
    "check-cast",
    "instance-of",
    "array-length",
    "new-instance",
    "new-array",
    "filled-new-array",
    "filled-new-array/range",
    "fill-array-data",
    "throw",
    "goto",
    "goto/16",
    "goto/32",
    "packed-switch",
    "sparse-switch",
    "cmpl-float",
    "cmpg-float",
    "cmpl-double",
    "cmpg-double",
    "cmp-long",
    "if-eq",
    "if-ne",
    "if-lt",
    "if-ge",
    "if-gt",
    "if-le",
    "if-eqz",
    "if-nez",
    "if-ltz",
    "if-gez",
    "if-gtz",
    "if-lez",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "aget",
    "aget-wide",
    "aget-object",
    "aget-boolean",
    "aget-byte",
    "aget-char",
    "aget-short",
    "aput",
    "aput-wide",
    "aput-object",
    "aput-boolean",
    "aput-byte",
    "aput-char",
    "aput-short",
    "iget",
    "iget-wide",
    "iget-object",
    "iget-boolean",
    "iget-byte",
    "iget-char",
    "iget-short",
    "iput",
    "iput-wide",
    "iput-object",
    "iput-boolean",
    "iput-byte",
    "iput-char",
    "iput-short",
    "sget",
    "sget-wide",
    "sget-object",
    "sget-boolean",
    "sget-byte",
    "sget-char",
    "sget-short",
    "sput",
    "sput-wide",
    "sput-object",
    "sput-boolean",
    "sput-byte",
    "sput-char",
    "sput-short",
    "invoke-virtual",
    "invoke-super",
    "invoke-direct",
    "invoke-static",
    "invoke-interface",
    "unused",
    "invoke-virtual/range",
    "invoke-super/range",
    "invoke-direct/range",
    "invoke-static/range",
    "invoke-interface/range",
    "unused",
    "unused",
    "neg-int",
    "not-int",
    "neg-long",
    "not-long",
    "neg-float",
    "neg-double",
    "int-to-long",
    "int-to-float",
    "int-to-double",
    "long-to-int",
    "long-to-float",
    "long-to-double",
    "float-to-int",
    "float-to-long",
    "float-to-double",
    "double-to-int",
    "double-to-long",
    "double-to-float",
    "int-to-byte",
    "int-to-char",
    "int-to-short",
    "add-int",
    "sub-int",
    "mul-int",
    "div-int",
    "rem-int",
    "and-int",
    "or-int",
    "xor-int",
    "shl-int",
    "shr-int",
    "ushr-int",
    "add-long",
    "sub-long",
    "mul-long",
    "div-long",
    "rem-long",
    "and-long",
    "or-long",
    "xor-long",
    "shl-long",
    "shr-long",
    "ushr-long",
    "add-float",
    "sub-float",
    "mul-float",
    "div-float",
    "rem-float",
    "add-double",
    "sub-double",
    "mul-double",
    "div-double",
    "rem-double",
    "add-int/2addr",
    "sub-int/2addr",
    "mul-int/2addr",
    "div-int/2addr",
    "rem-int/2addr",
    "and-int/2addr",
    "or-int/2addr",
    "xor-int/2addr",
    "shl-int/2addr",
    "shr-int/2addr",
    "ushr-int/2addr",
    "add-long/2addr",
    "sub-long/2addr",
    "mul-long/2addr",
    "div-long/2addr",
    "rem-long/2addr",
    "and-long/2addr",
    "or-long/2addr",
    "xor-long/2addr",
    "shl-long/2addr",
    "shr-long/2addr",
    "ushr-long/2addr",
    "add-float/2addr",
    "sub-float/2addr",
    "mul-float/2addr",
    "div-float/2addr",
    "rem-float/2addr",
    "add-double/2addr",
    "sub-double/2addr",
    "mul-double/2addr",
    "div-double/2addr",
    "rem-double/2addr",
    "add-int/lit16",
    "rsub-int",
    "mul-int/lit16",
    "div-int/lit16",
    "rem-int/lit16",
    "and-int/lit16",
    "or-int/lit16",
    "xor-int/lit16",
    "add-int/lit8",
    "rsub-int/lit8",
    "mul-int/lit8",
    "div-int/lit8",
    "rem-int/lit8",
    "and-int/lit8",
    "or-int/lit8",
    "xor-int/lit8",
    "shl-int/lit8",
    "shr-int/lit8",
    "ushr-int/lit8",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "unused",
    "invoke-polymorphic",
    "invoke-polymorphic/range",
    "invoke-custom",
    "invoke-custom/range",
    "const-method-handle",
    "const-method-type",
];
