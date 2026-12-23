use crate::fmt::{print_instruction, read_u16_le, read_u32_le};
use crate::pe_cli::CliMetadata;

pub fn disassemble(data: &[u8]) {
    let Some(meta) = CliMetadata::parse(data) else {
        eprintln!("Invalid or unsupported .NET PE/CLI metadata.");
        return;
    };
    println!(
        "; .NET CLI MethodDefs: {} entries\n",
        meta.method_defs.len()
    );

    for (i, &(rva, name_off)) in meta.method_defs.iter().enumerate() {
        if rva == 0 {
            continue;
        }
        let Some(hdr_off) = meta.rva_to_off(rva) else {
            continue;
        };
        let Some(&flags) = data.get(hdr_off) else {
            continue;
        };
        let (code_off, code_sz, max_stack, locals_tok) = match flags & 0x03 {
            0x02 => (hdr_off + 1, (flags >> 2) as usize, 8, 0),
            0x03 => {
                let stack = read_u16_le(data, hdr_off + 2).unwrap_or(0);
                let sz = read_u32_le(data, hdr_off + 4).unwrap_or(0) as usize;
                let loc = read_u32_le(data, hdr_off + 8).unwrap_or(0);
                (hdr_off + 12, sz, stack, loc)
            }
            _ => continue,
        };
        let owner = meta.owner_of_method(i + 1);
        let name = meta.get_str(name_off);
        println!(
            "; --- {}::{} (code @ 0x{:08X}, stack={}, locals=0x{:X}) ---",
            owner, name, code_off, max_stack, locals_tok
        );
        disassemble_body(data, &meta, code_off, code_sz);
        println!();
    }
}

fn disassemble_body(data: &[u8], meta: &CliMetadata, start: usize, len: usize) {
    let mut pc = start;
    let end = (start + len).min(data.len());

    while pc < end {
        let op = data[pc];
        if op == 0xFE {
            let sub = *data.get(pc + 1).unwrap_or(&0);
            let (mnem, kind) = decode_fe(sub);
            let (step, ops, cmt) = decode_operand(data, meta, pc, 2, kind);
            print_instruction(
                pc,
                &data[pc..(pc + step).min(end)],
                mnem,
                &ops,
                cmt.as_deref(),
            );
            pc += step;
            continue;
        }
        let (mnem, kind) = CIL_OPS[op as usize];
        let (step, ops, cmt) = decode_operand(data, meta, pc, 1, kind);
        print_instruction(
            pc,
            &data[pc..(pc + step).min(end)],
            mnem,
            &ops,
            cmt.as_deref(),
        );
        pc += step;
    }
}

fn decode_operand(
    data: &[u8],
    meta: &CliMetadata,
    pc: usize,
    pfx: usize,
    kind: u8,
) -> (usize, String, Option<String>) {
    let arg = pc + pfx;
    match kind {
        0 => (pfx, String::new(), None),
        1 => (
            pfx + 1,
            format!("#{}", *data.get(arg).unwrap_or(&0) as i8),
            None,
        ),
        2 => (pfx + 1, format!("{}", *data.get(arg).unwrap_or(&0)), None),
        3 => (
            pfx + 2,
            format!("{}", read_u16_le(data, arg).unwrap_or(0)),
            None,
        ),
        4 => (
            pfx + 4,
            format!("#0x{:X}", read_u32_le(data, arg).unwrap_or(0)),
            None,
        ),
        5 => {
            let lo = read_u32_le(data, arg).unwrap_or(0) as u64;
            let hi = read_u32_le(data, arg + 4).unwrap_or(0) as u64;
            (pfx + 8, format!("#0x{:016X}", (hi << 32) | lo), None)
        }
        6 => (
            pfx + 4,
            format!("{}f", f32::from_bits(read_u32_le(data, arg).unwrap_or(0))),
            None,
        ),
        7 => {
            let lo = read_u32_le(data, arg).unwrap_or(0) as u64;
            let hi = read_u32_le(data, arg + 4).unwrap_or(0) as u64;
            (
                pfx + 8,
                format!("{}d", f64::from_bits((hi << 32) | lo)),
                None,
            )
        }
        8 => {
            let rel = (*data.get(arg).unwrap_or(&0) as i8) as isize;
            let next = pc + pfx + 1;
            (
                pfx + 1,
                format!("0x{:08X} ({:+})", next.wrapping_add_signed(rel), rel),
                None,
            )
        }
        9 => {
            let rel = (read_u32_le(data, arg).unwrap_or(0) as i32) as isize;
            let next = pc + pfx + 4;
            (
                pfx + 4,
                format!("0x{:08X} ({:+})", next.wrapping_add_signed(rel), rel),
                None,
            )
        }
        10 => {
            let tok = read_u32_le(data, arg).unwrap_or(0);
            (
                pfx + 4,
                format!("0x{:08X}", tok),
                Some(meta.describe_token(tok)),
            )
        }
        11 => {
            let cnt = read_u32_le(data, arg).unwrap_or(0) as usize;
            (pfx + 4 + cnt * 4, format!("{} targets", cnt), None)
        }
        _ => (pfx, String::new(), None),
    }
}

fn decode_fe(sub: u8) -> (&'static str, u8) {
    match sub {
        0x00 => ("arglist", 0),
        0x01 => ("ceq", 0),
        0x02 => ("cgt", 0),
        0x03 => ("cgt.un", 0),
        0x04 => ("clt", 0),
        0x05 => ("clt.un", 0),
        0x06 => ("ldftn", 10),
        0x07 => ("ldvirtftn", 10),
        0x09 => ("ldarg", 3),
        0x0A => ("ldarga", 3),
        0x0B => ("starg", 3),
        0x0C => ("ldloc", 3),
        0x0D => ("ldloca", 3),
        0x0E => ("stloc", 3),
        0x0F => ("localloc", 0),
        0x11 => ("endfilter", 0),
        0x12 => ("unaligned.", 2),
        0x13 => ("volatile.", 0),
        0x14 => ("tail.", 0),
        0x15 => ("initobj", 10),
        0x16 => ("constrained.", 10),
        0x17 => ("cpblk", 0),
        0x18 => ("initblk", 0),
        0x1A => ("rethrow", 0),
        0x1C => ("sizeof", 10),
        0x1D => ("refanytype", 0),
        0x1E => ("readonly.", 0),
        _ => ("fe.unknown", 0),
    }
}

const CIL_OPS: [(&str, u8); 256] = [
    ("nop", 0),
    ("break", 0),
    ("ldarg.0", 0),
    ("ldarg.1", 0),
    ("ldarg.2", 0),
    ("ldarg.3", 0),
    ("ldloc.0", 0),
    ("ldloc.1", 0),
    ("ldloc.2", 0),
    ("ldloc.3", 0),
    ("stloc.0", 0),
    ("stloc.1", 0),
    ("stloc.2", 0),
    ("stloc.3", 0),
    ("ldarg.s", 2),
    ("ldarga.s", 2),
    ("starg.s", 2),
    ("ldloc.s", 2),
    ("ldloca.s", 2),
    ("stloc.s", 2),
    ("ldnull", 0),
    ("ldc.i4.m1", 0),
    ("ldc.i4.0", 0),
    ("ldc.i4.1", 0),
    ("ldc.i4.2", 0),
    ("ldc.i4.3", 0),
    ("ldc.i4.4", 0),
    ("ldc.i4.5", 0),
    ("ldc.i4.6", 0),
    ("ldc.i4.7", 0),
    ("ldc.i4.8", 0),
    ("ldc.i4.s", 1),
    ("ldc.i4", 4),
    ("ldc.i8", 5),
    ("ldc.r4", 6),
    ("ldc.r8", 7),
    ("unused", 0),
    ("dup", 0),
    ("pop", 0),
    ("jmp", 10),
    ("call", 10),
    ("calli", 10),
    ("ret", 0),
    ("br.s", 8),
    ("brfalse.s", 8),
    ("brtrue.s", 8),
    ("beq.s", 8),
    ("bge.s", 8),
    ("bgt.s", 8),
    ("ble.s", 8),
    ("blt.s", 8),
    ("bne.un.s", 8),
    ("bge.un.s", 8),
    ("bgt.un.s", 8),
    ("ble.un.s", 8),
    ("blt.un.s", 8),
    ("br", 9),
    ("brfalse", 9),
    ("brtrue", 9),
    ("beq", 9),
    ("bge", 9),
    ("bgt", 9),
    ("ble", 9),
    ("blt", 9),
    ("bne.un", 9),
    ("bge.un", 9),
    ("bgt.un", 9),
    ("ble.un", 9),
    ("blt.un", 9),
    ("switch", 11),
    ("ldind.i1", 0),
    ("ldind.u1", 0),
    ("ldind.i2", 0),
    ("ldind.u2", 0),
    ("ldind.i4", 0),
    ("ldind.u4", 0),
    ("ldind.i8", 0),
    ("ldind.i", 0),
    ("ldind.r4", 0),
    ("ldind.r8", 0),
    ("ldind.ref", 0),
    ("stind.ref", 0),
    ("stind.i1", 0),
    ("stind.i2", 0),
    ("stind.i4", 0),
    ("stind.i8", 0),
    ("stind.r4", 0),
    ("stind.r8", 0),
    ("add", 0),
    ("sub", 0),
    ("mul", 0),
    ("div", 0),
    ("div.un", 0),
    ("rem", 0),
    ("rem.un", 0),
    ("and", 0),
    ("or", 0),
    ("xor", 0),
    ("shl", 0),
    ("shr", 0),
    ("shr.un", 0),
    ("neg", 0),
    ("not", 0),
    ("conv.i1", 0),
    ("conv.i2", 0),
    ("conv.i4", 0),
    ("conv.i8", 0),
    ("conv.r4", 0),
    ("conv.r8", 0),
    ("conv.u4", 0),
    ("conv.u8", 0),
    ("callvirt", 10),
    ("cpobj", 10),
    ("ldobj", 10),
    ("ldstr", 10),
    ("newobj", 10),
    ("castclass", 10),
    ("isinst", 10),
    ("conv.r.un", 0),
    ("unused", 0),
    ("unused", 0),
    ("unbox", 10),
    ("throw", 0),
    ("ldfld", 10),
    ("ldflda", 10),
    ("stfld", 10),
    ("ldsfld", 10),
    ("ldsflda", 10),
    ("stsfld", 10),
    ("stobj", 10),
    ("conv.ovf.i1.un", 0),
    ("conv.ovf.i2.un", 0),
    ("conv.ovf.i4.un", 0),
    ("conv.ovf.i8.un", 0),
    ("conv.ovf.u1.un", 0),
    ("conv.ovf.u2.un", 0),
    ("conv.ovf.u4.un", 0),
    ("conv.ovf.u8.un", 0),
    ("conv.ovf.i.un", 0),
    ("conv.ovf.u.un", 0),
    ("box", 10),
    ("newarr", 10),
    ("ldlen", 0),
    ("ldelema", 10),
    ("ldelem.i1", 0),
    ("ldelem.u1", 0),
    ("ldelem.i2", 0),
    ("ldelem.u2", 0),
    ("ldelem.i4", 0),
    ("ldelem.u4", 0),
    ("ldelem.i8", 0),
    ("ldelem.i", 0),
    ("ldelem.r4", 0),
    ("ldelem.r8", 0),
    ("ldelem.ref", 0),
    ("stelem.i", 0),
    ("stelem.i1", 0),
    ("stelem.i2", 0),
    ("stelem.i4", 0),
    ("stelem.i8", 0),
    ("stelem.r4", 0),
    ("stelem.r8", 0),
    ("stelem.ref", 0),
    ("ldelem", 10),
    ("stelem", 10),
    ("unbox.any", 10),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("conv.ovf.i1", 0),
    ("conv.ovf.i2", 0),
    ("conv.ovf.i4", 0),
    ("conv.ovf.i8", 0),
    ("conv.ovf.u1", 0),
    ("conv.ovf.u2", 0),
    ("conv.ovf.u4", 0),
    ("conv.ovf.u8", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("refanyval", 10),
    ("ckfinite", 0),
    ("unused", 0),
    ("unused", 0),
    ("mkrefany", 10),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("ldtoken", 10),
    ("conv.u2", 0),
    ("conv.u1", 0),
    ("conv.i", 0),
    ("conv.ovf.i", 0),
    ("conv.ovf.u", 0),
    ("add.ovf", 0),
    ("add.ovf.un", 0),
    ("mul.ovf", 0),
    ("mul.ovf.un", 0),
    ("sub.ovf", 0),
    ("sub.ovf.un", 0),
    ("endfinally", 0),
    ("leave", 9),
    ("leave.s", 8),
    ("stind.i", 0),
    ("conv.u", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("unused", 0),
    ("prefix1", 0),
    ("unused", 0),
];
