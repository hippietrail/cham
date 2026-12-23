use crate::fmt::{read_u16_le, read_u32_le};

struct Section {
    vaddr: u32,
    vsize: u32,
    raw_ptr: u32,
    raw_size: u32,
}

pub struct CliMetadata<'a> {
    data: &'a [u8],
    sections: Vec<Section>,
    strings_off: usize,
    us_off: usize,
    us_size: usize,
    type_refs: Vec<(u32, u32)>,
    type_defs: Vec<(u32, u32, u32)>,
    pub method_defs: Vec<(u32, u32)>,
    member_refs: Vec<(u32, u32)>,
}

impl<'a> CliMetadata<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.get(0..2) != Some(b"MZ") {
            return None;
        }
        let pe_off = read_u32_le(data, 0x3C)? as usize;
        if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
            return None;
        }
        let num_sec = read_u16_le(data, pe_off + 6)? as usize;
        let opt_sz = read_u16_le(data, pe_off + 20)? as usize;
        let opt_off = pe_off + 24;
        let magic = read_u16_le(data, opt_off)?;
        let dd_off = match magic {
            0x010B => opt_off + 96,
            0x020B => opt_off + 112,
            _ => return None,
        };
        let clr_rva = read_u32_le(data, dd_off + 14 * 8)?;
        let clr_sz = read_u32_le(data, dd_off + 14 * 8 + 4)?;
        if clr_rva == 0 || clr_sz < 72 {
            return None;
        }

        let sec_off = opt_off + opt_sz;
        let mut sections = Vec::with_capacity(num_sec);
        for i in 0..num_sec {
            let o = sec_off + i * 40;
            sections.push(Section {
                vsize: read_u32_le(data, o + 8)?,
                vaddr: read_u32_le(data, o + 12)?,
                raw_size: read_u32_le(data, o + 16)?,
                raw_ptr: read_u32_le(data, o + 20)?,
            });
        }

        let mut meta = Self {
            data,
            sections,
            strings_off: 0,
            us_off: 0,
            us_size: 0,
            type_refs: Vec::new(),
            type_defs: Vec::new(),
            method_defs: Vec::new(),
            member_refs: Vec::new(),
        };

        let clr_off = meta.rva_to_off(clr_rva)?;
        let meta_rva = read_u32_le(data, clr_off + 8)?;
        let meta_off = meta.rva_to_off(meta_rva)?;
        if data.get(meta_off..meta_off + 4) != Some(b"BSJB") {
            return None;
        }

        let ver_len = read_u32_le(data, meta_off + 12)? as usize;
        let mut cur = meta_off + 16 + ver_len + 2;
        let streams = read_u16_le(data, cur)? as usize;
        cur += 2;

        let mut tilde_off = 0usize;
        for _ in 0..streams {
            let s_off = read_u32_le(data, cur)? as usize;
            let s_sz = read_u32_le(data, cur + 4)? as usize;
            cur += 8;
            let end = data[cur..].iter().position(|&b| b == 0)?;
            let name = &data[cur..cur + end];
            cur += (end + 4) & !3;
            match name {
                b"#Strings" => meta.strings_off = meta_off + s_off,
                b"#US" => {
                    meta.us_off = meta_off + s_off;
                    meta.us_size = s_sz;
                }
                b"#~" | b"#-" => tilde_off = meta_off + s_off,
                _ => {}
            }
        }
        if tilde_off != 0 {
            meta.parse_tables(tilde_off)?;
        }
        Some(meta)
    }

    pub fn rva_to_off(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let span = s.vsize.max(s.raw_size);
            if rva >= s.vaddr && rva < s.vaddr + span {
                return Some((s.raw_ptr + (rva - s.vaddr)) as usize);
            }
        }
        None
    }

    fn parse_tables(&mut self, off: usize) -> Option<()> {
        let heap_sizes = *self.data.get(off + 6)?;
        let str_w = if (heap_sizes & 0x01) != 0 { 4 } else { 2 };
        let guid_w = if (heap_sizes & 0x02) != 0 { 4 } else { 2 };
        let blob_w = if (heap_sizes & 0x04) != 0 { 4 } else { 2 };
        let valid = (read_u32_le(self.data, off + 8)? as u64)
            | ((read_u32_le(self.data, off + 12)? as u64) << 32);

        let mut cur = off + 24;
        let mut rows = [0u32; 64];
        for t in 0..64 {
            if (valid & (1u64 << t)) != 0 {
                rows[t] = read_u32_le(self.data, cur)?;
                cur += 4;
            }
        }

        let idx_w = |tables: &[usize], bits: u32| -> usize {
            let max = tables.iter().map(|&t| rows[t]).max().unwrap_or(0);
            if max < (1 << (16 - bits)) { 2 } else { 4 }
        };
        let read_idx = |c: &mut usize, w: usize| -> Option<u32> {
            let v = if w == 2 {
                read_u16_le(self.data, *c)? as u32
            } else {
                read_u32_le(self.data, *c)?
            };
            *c += w;
            Some(v)
        };

        let res_scope_w = idx_w(&[0x00, 0x1A, 0x23, 0x01], 2);
        let td_ext_w = idx_w(&[0x02, 0x01, 0x1B], 2);
        let field_w = if rows[0x04] < 0x10000 { 2 } else { 4 };
        let method_w = if rows[0x06] < 0x10000 { 2 } else { 4 };
        let param_w = if rows[0x08] < 0x10000 { 2 } else { 4 };
        let mr_parent_w = idx_w(&[0x02, 0x01, 0x1A, 0x06, 0x1B], 3);

        for t in 0..64 {
            for _ in 0..rows[t] {
                match t {
                    0x00 => cur += 2 + str_w + guid_w * 3,
                    0x01 => {
                        let scope = read_idx(&mut cur, res_scope_w)?;
                        let name = read_idx(&mut cur, str_w)?;
                        let ns = read_idx(&mut cur, str_w)?;
                        self.type_refs.push((ns, name));
                        let _ = scope;
                    }
                    0x02 => {
                        cur += 4;
                        let name = read_idx(&mut cur, str_w)?;
                        let ns = read_idx(&mut cur, str_w)?;
                        cur += td_ext_w + field_w;
                        let m_list = read_idx(&mut cur, method_w)?;
                        self.type_defs.push((ns, name, m_list));
                    }
                    0x04 => cur += 2 + str_w + blob_w,
                    0x06 => {
                        let rva = read_u32_le(self.data, cur)?;
                        cur += 8;
                        let name = read_idx(&mut cur, str_w)?;
                        cur += blob_w + param_w;
                        self.method_defs.push((rva, name));
                    }
                    0x08 => cur += 4 + str_w,
                    0x09 => cur += 2 + idx_w(&[0x02, 0x01, 0x1B], 2),
                    0x0A => {
                        let parent = read_idx(&mut cur, mr_parent_w)?;
                        let name = read_idx(&mut cur, str_w)?;
                        cur += blob_w;
                        self.member_refs.push((parent, name));
                    }
                    _ => return Some(()),
                }
            }
        }
        Some(())
    }

    pub fn get_str(&self, off: u32) -> &str {
        let start = self.strings_off + off as usize;
        let Some(slice) = self.data.get(start..) else {
            return "<?>";
        };
        let end = slice.iter().position(|&b| b == 0).unwrap_or(0);
        std::str::from_utf8(&slice[..end]).unwrap_or("<?>")
    }

    pub fn type_def_name(&self, idx1: usize) -> String {
        let Some(&(ns, name, _)) = self.type_defs.get(idx1.wrapping_sub(1)) else {
            return "<?>".into();
        };
        let nss = self.get_str(ns);
        if nss.is_empty() {
            self.get_str(name).into()
        } else {
            format!("{}.{}", nss, self.get_str(name))
        }
    }

    pub fn type_ref_name(&self, idx1: usize) -> String {
        let Some(&(ns, name)) = self.type_refs.get(idx1.wrapping_sub(1)) else {
            return "<?>".into();
        };
        let nss = self.get_str(ns);
        if nss.is_empty() {
            self.get_str(name).into()
        } else {
            format!("{}.{}", nss, self.get_str(name))
        }
    }

    pub fn owner_of_method(&self, m_idx1: usize) -> String {
        let mut owner = String::new();
        for (i, &(_, _, first_m)) in self.type_defs.iter().enumerate() {
            if (first_m as usize) <= m_idx1 {
                owner = self.type_def_name(i + 1);
            }
        }
        owner
    }

    pub fn describe_token(&self, tok: u32) -> String {
        let table = tok >> 24;
        let idx = (tok & 0x00FF_FFFF) as usize;
        match table {
            0x01 => self.type_ref_name(idx),
            0x02 => self.type_def_name(idx),
            0x06 => self.method_defs.get(idx.wrapping_sub(1)).map_or_else(
                || format!("MethodDef#{}", idx),
                |&(_, n)| format!("{}::{}", self.owner_of_method(idx), self.get_str(n)),
            ),
            0x0A => self.member_refs.get(idx.wrapping_sub(1)).map_or_else(
                || format!("MemberRef#{}", idx),
                |&(p, n)| {
                    let cls = match p & 0x07 {
                        0 => self.type_def_name((p >> 3) as usize),
                        1 => self.type_ref_name((p >> 3) as usize),
                        _ => format!("owner@0x{:X}", p),
                    };
                    format!("{}::{}", cls, self.get_str(n))
                },
            ),
            0x70 => self.read_user_string(idx),
            _ => format!("token@0x{:08X}", tok),
        }
    }

    fn read_user_string(&self, off: usize) -> String {
        if self.us_off == 0 || off >= self.us_size {
            return format!("US@0x{:X}", off);
        }
        let mut p = self.us_off + off;
        let b0 = *self.data.get(p).unwrap_or(&0) as usize;
        let len = if (b0 & 0x80) == 0 {
            p += 1;
            b0
        } else {
            let b1 = *self.data.get(p + 1).unwrap_or(&0) as usize;
            p += 2;
            ((b0 & 0x3F) << 8) | b1
        };
        let chars = len.saturating_sub(1) / 2;
        let u16s: Vec<u16> = (0..chars)
            .filter_map(|i| read_u16_le(self.data, p + i * 2))
            .collect();
        format!("{:?}", String::from_utf16_lossy(&u16s))
    }
}
