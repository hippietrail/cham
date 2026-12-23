use crate::fmt::{print_instruction, read_u16_be, read_u32_be};

enum CpEntry {
    Empty,
    Utf8(String),
    Int(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    Str(u16),
    Member(u16, u16),
    NameType(u16, u16),
    MethodHandle(u8, u16),
    MethodType(u16),
    Dynamic(u16, u16),
}

struct ConstPool(Vec<CpEntry>);

impl ConstPool {
    fn parse(data: &[u8], cur: &mut usize) -> Option<Self> {
        let count = read_u16_be(data, *cur)? as usize;
        *cur += 2;
        let mut pool = Vec::with_capacity(count);
        pool.push(CpEntry::Empty);
        let mut idx = 1;
        while idx < count {
            let tag = *data.get(*cur)?;
            *cur += 1;
            let entry = match tag {
                1 => {
                    let len = read_u16_be(data, *cur)? as usize;
                    *cur += 2;
                    let s = String::from_utf8_lossy(data.get(*cur..*cur + len)?).into_owned();
                    *cur += len;
                    CpEntry::Utf8(s)
                }
                3 => {
                    let v = read_u32_be(data, *cur)? as i32;
                    *cur += 4;
                    CpEntry::Int(v)
                }
                4 => {
                    let v = f32::from_bits(read_u32_be(data, *cur)?);
                    *cur += 4;
                    CpEntry::Float(v)
                }
                5 => {
                    let v = ((read_u32_be(data, *cur)? as u64) << 32
                        | read_u32_be(data, *cur + 4)? as u64) as i64;
                    *cur += 8;
                    pool.push(entry_placeholder(v));
                    idx += 2;
                    continue;
                }
                6 => {
                    let v = f64::from_bits(
                        (read_u32_be(data, *cur)? as u64) << 32
                            | read_u32_be(data, *cur + 4)? as u64,
                    );
                    *cur += 8;
                    pool.push(CpEntry::Double(v));
                    pool.push(CpEntry::Empty);
                    idx += 2;
                    continue;
                }
                7 => {
                    let n = read_u16_be(data, *cur)?;
                    *cur += 2;
                    CpEntry::Class(n)
                }
                8 => {
                    let s = read_u16_be(data, *cur)?;
                    *cur += 2;
                    CpEntry::Str(s)
                }
                9..=11 => {
                    let c = read_u16_be(data, *cur)?;
                    let nt = read_u16_be(data, *cur + 2)?;
                    *cur += 4;
                    CpEntry::Member(c, nt)
                }
                12 => {
                    let n = read_u16_be(data, *cur)?;
                    let d = read_u16_be(data, *cur + 2)?;
                    *cur += 4;
                    CpEntry::NameType(n, d)
                }
                15 => {
                    let k = *data.get(*cur)?;
                    let r = read_u16_be(data, *cur + 1)?;
                    *cur += 3;
                    CpEntry::MethodHandle(k, r)
                }
                16 => {
                    let d = read_u16_be(data, *cur)?;
                    *cur += 2;
                    CpEntry::MethodType(d)
                }
                17 | 18 => {
                    let b = read_u16_be(data, *cur)?;
                    let nt = read_u16_be(data, *cur + 2)?;
                    *cur += 4;
                    CpEntry::Dynamic(b, nt)
                }
                19 | 20 => {
                    *cur += 2;
                    CpEntry::Empty
                }
                _ => return None,
            };
            pool.push(entry);
            idx += 1;
        }
        Some(Self(pool))
    }

    fn utf8(&self, idx: u16) -> &str {
        match self.0.get(idx as usize) {
            Some(CpEntry::Utf8(s)) => s.as_str(),
            _ => "<?>",
        }
    }

    fn describe(&self, idx: u16) -> String {
        match self.0.get(idx as usize) {
            Some(CpEntry::Int(v)) => format!("{}", v),
            Some(CpEntry::Float(v)) => format!("{}f", v),
            Some(CpEntry::Long(v)) => format!("{}L", v),
            Some(CpEntry::Double(v)) => format!("{}d", v),
            Some(CpEntry::Class(n)) => self.utf8(*n).into(),
            Some(CpEntry::Str(s)) => format!("{:?}", self.utf8(*s)),
            Some(CpEntry::Member(c, nt)) => format!("{}.{}", self.describe(*c), self.describe(*nt)),
            Some(CpEntry::NameType(n, d)) => format!("{}:{}", self.utf8(*n), self.utf8(*d)),
            Some(CpEntry::MethodHandle(kind, r)) => {
                let tag = match kind {
                    1 => "getField",
                    2 => "getStatic",
                    3 => "putField",
                    4 => "putStatic",
                    5 => "invokeVirtual",
                    6 => "invokeStatic",
                    7 => "invokeSpecial",
                    8 => "newInvokeSpecial",
                    9 => "invokeInterface",
                    _ => "?",
                };
                format!("{} {}", tag, self.describe(*r))
            }
            Some(CpEntry::MethodType(d)) => self.utf8(*d).into(),
            Some(CpEntry::Dynamic(b, nt)) => format!("bsm#{}:{}", b, self.describe(*nt)),
            _ => format!("#{}", idx),
        }
    }
}

fn entry_placeholder(v: i64) -> CpEntry {
    CpEntry::Long(v)
}

pub fn disassemble(data: &[u8]) {
    let mut cur = 8;
    let Some(cp) = ConstPool::parse(data, &mut cur) else {
        return;
    };
    let _flags = read_u16_be(data, cur).unwrap_or(0);
    let this_cls = read_u16_be(data, cur + 2).unwrap_or(0);
    let super_cls = read_u16_be(data, cur + 4).unwrap_or(0);
    let ifaces = read_u16_be(data, cur + 6).unwrap_or(0) as usize;
    cur += 8 + ifaces * 2;
    println!(
        "; Class: {} (extends {})\n",
        cp.describe(this_cls),
        cp.describe(super_cls)
    );

    for section in 0..2 {
        let count = read_u16_be(data, cur).unwrap_or(0) as usize;
        cur += 2;
        for _ in 0..count {
            let name_idx = read_u16_be(data, cur + 2).unwrap_or(0);
            let desc_idx = read_u16_be(data, cur + 4).unwrap_or(0);
            let attr_cnt = read_u16_be(data, cur + 6).unwrap_or(0) as usize;
            cur += 8;
            for _ in 0..attr_cnt {
                let a_name = read_u16_be(data, cur).unwrap_or(0);
                let a_len = read_u32_be(data, cur + 2).unwrap_or(0) as usize;
                let body = cur + 6;
                if section == 1 && cp.utf8(a_name) == "Code" {
                    let max_stack = read_u16_be(data, body).unwrap_or(0);
                    let max_locals = read_u16_be(data, body + 2).unwrap_or(0);
                    let code_len = read_u32_be(data, body + 4).unwrap_or(0) as usize;
                    let code_start = body + 8;
                    println!(
                        "; --- {}{} (code @ 0x{:08X}, stack={}, locals={}) ---",
                        cp.utf8(name_idx),
                        cp.utf8(desc_idx),
                        code_start,
                        max_stack,
                        max_locals
                    );
                    disassemble_code(data, &cp, code_start, code_len);
                    println!();
                }
                cur = body + a_len;
            }
        }
    }
}

fn disassemble_code(data: &[u8], cp: &ConstPool, start: usize, len: usize) {
    let mut pc = start;
    let end = (start + len).min(data.len());
    while pc < end {
        let op = data[pc];
        let mnem = JVM_MNEMONICS[op as usize];
        let u8a = *data.get(pc + 1).unwrap_or(&0);
        let u16a = read_u16_be(data, pc + 1).unwrap_or(0);
        let (step, ops, cmt) = match op {
            0x10 => (2, format!("#{}", u8a as i8), None),
            0x11 => (3, format!("#{}", u16a as i16), None),
            0x12 => (2, format!("#{}", u8a), Some(cp.describe(u8a as u16))),
            0x13 | 0x14 => (3, format!("#{}", u16a), Some(cp.describe(u16a))),
            0x15..=0x19 | 0x36..=0x3A | 0xA9 => (2, format!("local_{}", u8a), None),
            0x84 => (
                3,
                format!("local_{}, #{}", u8a, *data.get(pc + 2).unwrap_or(&0) as i8),
                None,
            ),
            0x99..=0xA8 | 0xC6 | 0xC7 => {
                let rel = (u16a as i16) as isize;
                (
                    3,
                    format!("0x{:08X} ({:+})", pc.wrapping_add_signed(rel), rel),
                    None,
                )
            }
            0xC8 | 0xC9 => {
                let rel = (read_u32_be(data, pc + 1).unwrap_or(0) as i32) as isize;
                (
                    5,
                    format!("0x{:08X} ({:+})", pc.wrapping_add_signed(rel), rel),
                    None,
                )
            }
            0xAA => {
                let pad = (4 - ((pc - start + 1) % 4)) % 4;
                let base = pc + 1 + pad;
                let lo = read_u32_be(data, base + 4).unwrap_or(0) as i32;
                let hi = read_u32_be(data, base + 8).unwrap_or(0) as i32;
                let cnt = (hi - lo + 1).max(0) as usize;
                (1 + pad + 12 + cnt * 4, format!("{}..{}", lo, hi), None)
            }
            0xAB => {
                let pad = (4 - ((pc - start + 1) % 4)) % 4;
                let base = pc + 1 + pad;
                let npairs = read_u32_be(data, base + 4).unwrap_or(0) as usize;
                (1 + pad + 8 + npairs * 8, format!("{} pairs", npairs), None)
            }
            0xB2..=0xB8 | 0xBB | 0xBD | 0xC0 | 0xC1 => {
                (3, format!("#{}", u16a), Some(cp.describe(u16a)))
            }
            0xB9 => (
                5,
                format!("#{}, count={}", u16a, *data.get(pc + 3).unwrap_or(&0)),
                Some(cp.describe(u16a)),
            ),
            0xBA => (5, format!("#{}", u16a), Some(cp.describe(u16a))),
            0xBC => (2, format!("atype={}", u8a), None),
            0xC4 => {
                let sub = u8a;
                let idx = read_u16_be(data, pc + 2).unwrap_or(0);
                if sub == 0x84 {
                    (
                        6,
                        format!(
                            "iinc local_{}, #{}",
                            idx,
                            read_u16_be(data, pc + 4).unwrap_or(0) as i16
                        ),
                        None,
                    )
                } else {
                    (
                        4,
                        format!("{} local_{}", JVM_MNEMONICS[sub as usize], idx),
                        None,
                    )
                }
            }
            0xC5 => (
                4,
                format!("#{}, dims={}", u16a, *data.get(pc + 3).unwrap_or(&0)),
                Some(cp.describe(u16a)),
            ),
            _ => (1, String::new(), None),
        };
        let end_inst = (pc + step).min(end);
        print_instruction(pc, &data[pc..end_inst], mnem, &ops, cmt.as_deref());
        pc += step;
    }
}

const JVM_MNEMONICS: [&str; 256] = [
    "nop",
    "aconst_null",
    "iconst_m1",
    "iconst_0",
    "iconst_1",
    "iconst_2",
    "iconst_3",
    "iconst_4",
    "iconst_5",
    "lconst_0",
    "lconst_1",
    "fconst_0",
    "fconst_1",
    "fconst_2",
    "dconst_0",
    "dconst_1",
    "bipush",
    "sipush",
    "ldc",
    "ldc_w",
    "ldc2_w",
    "iload",
    "lload",
    "fload",
    "dload",
    "aload",
    "iload_0",
    "iload_1",
    "iload_2",
    "iload_3",
    "lload_0",
    "lload_1",
    "lload_2",
    "lload_3",
    "fload_0",
    "fload_1",
    "fload_2",
    "fload_3",
    "dload_0",
    "dload_1",
    "dload_2",
    "dload_3",
    "aload_0",
    "aload_1",
    "aload_2",
    "aload_3",
    "iaload",
    "laload",
    "faload",
    "daload",
    "aaload",
    "baload",
    "caload",
    "saload",
    "istore",
    "lstore",
    "fstore",
    "dstore",
    "astore",
    "istore_0",
    "istore_1",
    "istore_2",
    "istore_3",
    "lstore_0",
    "lstore_1",
    "lstore_2",
    "lstore_3",
    "fstore_0",
    "fstore_1",
    "fstore_2",
    "fstore_3",
    "dstore_0",
    "dstore_1",
    "dstore_2",
    "dstore_3",
    "astore_0",
    "astore_1",
    "astore_2",
    "astore_3",
    "iastore",
    "lastore",
    "fastore",
    "dastore",
    "aastore",
    "bastore",
    "castore",
    "sastore",
    "pop",
    "pop2",
    "dup",
    "dup_x1",
    "dup_x2",
    "dup2",
    "dup2_x1",
    "dup2_x2",
    "swap",
    "iadd",
    "ladd",
    "fadd",
    "dadd",
    "isub",
    "lsub",
    "fsub",
    "dsub",
    "imul",
    "lmul",
    "fmul",
    "dmul",
    "idiv",
    "ldiv",
    "fdiv",
    "ddiv",
    "irem",
    "lrem",
    "frem",
    "drem",
    "ineg",
    "lneg",
    "fneg",
    "dneg",
    "ishl",
    "lshl",
    "ishr",
    "lshr",
    "iushr",
    "lushr",
    "iand",
    "land",
    "ior",
    "lor",
    "ixor",
    "lxor",
    "iinc",
    "i2l",
    "i2f",
    "i2d",
    "l2i",
    "l2f",
    "l2d",
    "f2i",
    "f2l",
    "f2d",
    "d2i",
    "d2l",
    "d2f",
    "i2b",
    "i2c",
    "i2s",
    "lcmp",
    "fcmpl",
    "fcmpg",
    "dcmpl",
    "dcmpg",
    "ifeq",
    "ifne",
    "iflt",
    "ifge",
    "ifgt",
    "ifle",
    "if_icmpeq",
    "if_icmpne",
    "if_icmplt",
    "if_icmpge",
    "if_icmpgt",
    "if_icmple",
    "if_acmpeq",
    "if_acmpne",
    "goto",
    "jsr",
    "ret",
    "tableswitch",
    "lookupswitch",
    "ireturn",
    "lreturn",
    "freturn",
    "dreturn",
    "areturn",
    "return",
    "getstatic",
    "putstatic",
    "getfield",
    "putfield",
    "invokevirtual",
    "invokespecial",
    "invokestatic",
    "invokeinterface",
    "invokedynamic",
    "new",
    "newarray",
    "anewarray",
    "arraylength",
    "athrow",
    "checkcast",
    "instanceof",
    "monitorenter",
    "monitorexit",
    "wide",
    "multianewarray",
    "ifnull",
    "ifnonnull",
    "goto_w",
    "jsr_w",
    "breakpoint",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep",
    "impdep1",
    "impdep2",
];
