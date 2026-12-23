use crate::fmt::{read_u16_le, read_u32_le, read_uleb128};

pub struct DexPool {
    strings: Vec<String>,
    types: Vec<u32>,
    protos: Vec<(u32, u32)>,
    fields: Vec<(u16, u16, u32)>,
    methods: Vec<(u16, u16, u32)>,
}

impl DexPool {
    pub fn parse(data: &[u8]) -> Self {
        let str_sz = read_u32_le(data, 0x38).unwrap_or(0) as usize;
        let str_off = read_u32_le(data, 0x3C).unwrap_or(0) as usize;
        let mut strings = Vec::with_capacity(str_sz);
        for i in 0..str_sz {
            let mut cur = read_u32_le(data, str_off + i * 4).unwrap_or(0) as usize;
            let _ = read_uleb128(data, &mut cur);
            let start = cur;
            while cur < data.len() && data[cur] != 0 {
                cur += 1;
            }
            strings.push(String::from_utf8_lossy(data.get(start..cur).unwrap_or(&[])).into_owned());
        }

        let t_sz = read_u32_le(data, 0x40).unwrap_or(0) as usize;
        let t_off = read_u32_le(data, 0x44).unwrap_or(0) as usize;
        let types = (0..t_sz)
            .filter_map(|i| read_u32_le(data, t_off + i * 4))
            .collect();

        let p_sz = read_u32_le(data, 0x48).unwrap_or(0) as usize;
        let p_off = read_u32_le(data, 0x4C).unwrap_or(0) as usize;
        let protos = (0..p_sz)
            .filter_map(|i| {
                Some((
                    read_u32_le(data, p_off + i * 12 + 4)?,
                    read_u32_le(data, p_off + i * 12 + 8)?,
                ))
            })
            .collect();

        let f_sz = read_u32_le(data, 0x50).unwrap_or(0) as usize;
        let f_off = read_u32_le(data, 0x54).unwrap_or(0) as usize;
        let fields = (0..f_sz)
            .filter_map(|i| {
                let o = f_off + i * 8;
                Some((
                    read_u16_le(data, o)?,
                    read_u16_le(data, o + 2)?,
                    read_u32_le(data, o + 4)?,
                ))
            })
            .collect();

        let m_sz = read_u32_le(data, 0x58).unwrap_or(0) as usize;
        let m_off = read_u32_le(data, 0x5C).unwrap_or(0) as usize;
        let methods = (0..m_sz)
            .filter_map(|i| {
                let o = m_off + i * 8;
                Some((
                    read_u16_le(data, o)?,
                    read_u16_le(data, o + 2)?,
                    read_u32_le(data, o + 4)?,
                ))
            })
            .collect();

        Self {
            strings,
            types,
            protos,
            fields,
            methods,
        }
    }

    pub fn string(&self, idx: usize) -> &str {
        self.strings.get(idx).map(|s| s.as_str()).unwrap_or("<?>")
    }

    pub fn ty(&self, idx: usize) -> &str {
        self.types
            .get(idx)
            .map(|&s| self.string(s as usize))
            .unwrap_or("<?>")
    }

    pub fn field(&self, idx: usize) -> String {
        self.fields.get(idx).map_or_else(
            || "field@<?>".into(),
            |&(c, t, n)| {
                format!(
                    "{}->{}:{}",
                    self.ty(c as usize),
                    self.string(n as usize),
                    self.ty(t as usize)
                )
            },
        )
    }

    pub fn method(&self, data: &[u8], idx: usize) -> String {
        let Some(&(c, p, n)) = self.methods.get(idx) else {
            return "method@<?>".into();
        };
        let (ret, p_off) = self.protos.get(p as usize).copied().unwrap_or((0, 0));
        let mut params = String::new();
        if p_off != 0 {
            let cnt = read_u32_le(data, p_off as usize).unwrap_or(0) as usize;
            for i in 0..cnt {
                if let Some(t) = read_u16_le(data, p_off as usize + 4 + i * 2) {
                    params.push_str(self.ty(t as usize));
                }
            }
        }
        format!(
            "{}->{}({}){}",
            self.ty(c as usize),
            self.string(n as usize),
            params,
            self.ty(ret as usize)
        )
    }
}
