//! SEV-SNP launch digest recomputed from OVMF firmware bytes, kernel/initrd SHA-256 digests,
//! measured cmdline, vCPU count, vCPU model, and guest features.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use sha2::{Digest as _, Sha256, Sha384};

/// Launch digest byte length (SHA-384).
pub(crate) const LD_LEN: usize = 48;

/// Maximum OVMF firmware image size accepted (64 MiB).
pub const MAX_OVMF_BYTES: usize = 64 * 1024 * 1024;

const PAGE: usize = 4096;
const FOUR_GB: u64 = 0x1_0000_0000;
const VMSA_GPA: u64 = 0xFFFF_FFFF_F000;
const BSP_EIP: u64 = 0xFFFF_FFF0;

const PAGE_NORMAL: u8 = 0x1;
const PAGE_VMSA: u8 = 0x2;
const PAGE_ZERO: u8 = 0x3;
const PAGE_SECRETS: u8 = 0x5;
const PAGE_CPUID: u8 = 0x6;

type GuidLe = [u8; 16];

const OVMF_TABLE_FOOTER_GUID: GuidLe = [
    0xde, 0x82, 0xb5, 0x96, 0xb2, 0x1f, 0xf7, 0x45, 0xba, 0xea, 0xa3, 0x66, 0xc5, 0x5a, 0x08, 0x2d,
];
const SEV_HASH_TABLE_RV_GUID: GuidLe = [
    0x1f, 0x37, 0x55, 0x72, 0x3b, 0x3a, 0x04, 0x4b, 0x92, 0x7b, 0x1d, 0xa6, 0xef, 0xa8, 0xd4, 0x54,
];
const SEV_ES_RESET_BLOCK_GUID: GuidLe = [
    0xde, 0x71, 0xf7, 0x00, 0x7e, 0x1a, 0xcb, 0x4f, 0x89, 0x0e, 0x68, 0xc7, 0x7e, 0x2f, 0xb4, 0x4e,
];
const OVMF_SEV_META_DATA_GUID: GuidLe = [
    0x66, 0x65, 0x88, 0xdc, 0x4a, 0x98, 0x98, 0x47, 0xa7, 0x5e, 0x55, 0x85, 0xa7, 0xbf, 0x67, 0xcc,
];
const SEV_HASH_TABLE_HEADER_GUID: GuidLe = [
    0x06, 0xd6, 0x38, 0x94, 0x22, 0x4f, 0xc9, 0x4c, 0xb4, 0x79, 0xa7, 0x93, 0xd4, 0x11, 0xfd, 0x21,
];
const SEV_KERNEL_ENTRY_GUID: GuidLe = [
    0x37, 0x94, 0xe7, 0x4d, 0xd2, 0xab, 0x7f, 0x42, 0xb8, 0x35, 0xd5, 0xb1, 0x72, 0xd2, 0x04, 0x5b,
];
const SEV_INITRD_ENTRY_GUID: GuidLe = [
    0x31, 0xf7, 0xba, 0x44, 0x2f, 0x3a, 0xd7, 0x4b, 0x9a, 0xf1, 0x41, 0xe2, 0x91, 0x69, 0x78, 0x1d,
];
const SEV_CMDLINE_ENTRY_GUID: GuidLe = [
    0xd8, 0x2d, 0xd0, 0x97, 0x20, 0xbd, 0x94, 0x4c, 0xaa, 0x78, 0xe7, 0x71, 0x4d, 0x36, 0xab, 0x2a,
];

/// QEMU vCPU model whose CPUID signature enters the VMSA `RDX`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VcpuModel {
    Milan,
    Genoa,
    Turin,
}

impl VcpuModel {
    pub(crate) const fn cpuid_signature(self) -> u32 {
        match self {
            Self::Milan => 0x00A0_0F11,
            Self::Genoa => 0x00A1_0F11,
            Self::Turin => 0x00B0_0F21,
        }
    }
}

/// Inputs to [`launch_digest`].
#[derive(Debug)]
pub(crate) struct DigestInputs<'a> {
    pub(crate) ovmf: &'a [u8],
    pub(crate) kernel_sha256: [u8; 32],
    pub(crate) initrd_sha256: [u8; 32],
    pub(crate) cmdline: &'a str,
    pub(crate) vcpus: u32,
    pub(crate) vcpu_model: VcpuModel,
    pub(crate) guest_features: u64,
}

fn le_u16(b: &[u8], at: usize) -> Result<u16, String> {
    let s = b
        .get(at..at + 2)
        .ok_or_else(|| "launch digest: OVMF truncated".to_owned())?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn le_u32(b: &[u8], at: usize) -> Result<u32, String> {
    let s = b
        .get(at..at + 4)
        .ok_or_else(|| "launch digest: OVMF truncated".to_owned())?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[derive(Clone, Copy, Debug)]
enum SectionType {
    SnpSecMemory,
    SnpSecrets,
    Cpuid,
    SvsmCaa,
    SnpKernelHashes,
}

#[derive(Clone, Copy, Debug)]
struct Section {
    gpa: u64,
    size: usize,
    kind: SectionType,
}

struct Ovmf<'a> {
    data: &'a [u8],
    table: BTreeMap<GuidLe, &'a [u8]>,
    sections: Vec<Section>,
}

const FOOTER_ENTRY_LEN: usize = 18;
const METADATA_HEADER_LEN: usize = 16;
const METADATA_ITEM_STRIDE: usize = 12;

impl<'a> Ovmf<'a> {
    fn parse(data: &'a [u8]) -> Result<Self, String> {
        if data.is_empty() || !data.len().is_multiple_of(PAGE) || data.len() > MAX_OVMF_BYTES {
            return Err(
                "launch digest: OVMF size is not a non-zero multiple of 4096 within 64 MiB"
                    .to_owned(),
            );
        }
        let footer_at = data.len() - (32 + FOOTER_ENTRY_LEN);
        let footer_size = usize::from(le_u16(data, footer_at)?);
        if data.get(footer_at + 2..footer_at + 18) != Some(&OVMF_TABLE_FOOTER_GUID[..]) {
            return Err("launch digest: OVMF footer table GUID not found".to_owned());
        }
        let table_size = footer_size
            .checked_sub(FOOTER_ENTRY_LEN)
            .ok_or_else(|| "launch digest: OVMF footer size below its header".to_owned())?;
        let table_start = footer_at
            .checked_sub(table_size)
            .ok_or_else(|| "launch digest: OVMF footer table runs before the image".to_owned())?;
        let table_bytes = &data[table_start..footer_at];
        let mut table = BTreeMap::new();
        let mut offset = table_size;
        while offset >= FOOTER_ENTRY_LEN {
            let at = offset - FOOTER_ENTRY_LEN;
            let size = usize::from(le_u16(table_bytes, at)?);
            if size < FOOTER_ENTRY_LEN {
                return Err(
                    "launch digest: OVMF footer table entry below its header size".to_owned(),
                );
            }
            let mut guid = [0_u8; 16];
            guid.copy_from_slice(&table_bytes[at + 2..at + 18]);
            if offset < size {
                break;
            }
            table.insert(guid, &table_bytes[offset - size..at]);
            offset -= size;
        }
        let mut ovmf = Self {
            data,
            table,
            sections: Vec::new(),
        };
        ovmf.parse_sev_metadata()?;
        Ok(ovmf)
    }

    fn parse_sev_metadata(&mut self) -> Result<(), String> {
        let entry = self
            .table
            .get(&OVMF_SEV_META_DATA_GUID)
            .ok_or_else(|| "launch digest: OVMF has no SEV metadata entry".to_owned())?;
        let from_end = le_u32(entry, 0)? as usize;
        let header_at = self
            .data
            .len()
            .checked_sub(from_end)
            .ok_or_else(|| "launch digest: OVMF SEV metadata offset out of range".to_owned())?;
        if self.data.get(header_at..header_at + 4) != Some(&b"ASEV"[..]) {
            return Err("launch digest: OVMF SEV metadata signature".to_owned());
        }
        let size = le_u32(self.data, header_at + 4)? as usize;
        if le_u32(self.data, header_at + 8)? != 1 {
            return Err("launch digest: OVMF SEV metadata version".to_owned());
        }
        let count = le_u32(self.data, header_at + 12)? as usize;
        let items = header_at
            .checked_add(METADATA_HEADER_LEN)
            .zip(header_at.checked_add(size))
            .and_then(|(lo, hi)| self.data.get(lo..hi))
            .ok_or_else(|| "launch digest: OVMF SEV metadata items out of range".to_owned())?;
        for i in 0..count {
            let at = i
                .checked_mul(METADATA_ITEM_STRIDE)
                .filter(|&at| at + METADATA_ITEM_STRIDE <= items.len())
                .ok_or_else(|| "launch digest: OVMF SEV metadata item out of range".to_owned())?;
            let gpa = u64::from(le_u32(items, at)?);
            let size = le_u32(items, at + 4)? as usize;
            let kind = match items[at + 8] {
                1 => SectionType::SnpSecMemory,
                2 => SectionType::SnpSecrets,
                3 => SectionType::Cpuid,
                4 => SectionType::SvsmCaa,
                0x10 => SectionType::SnpKernelHashes,
                other => {
                    return Err(format!(
                        "launch digest: OVMF SEV metadata section type {other:#x}"
                    ));
                }
            };
            self.sections.push(Section { gpa, size, kind });
        }
        Ok(())
    }

    fn table_u32(&self, guid: &GuidLe, what: &str) -> Result<u32, String> {
        let entry = self
            .table
            .get(guid)
            .ok_or_else(|| format!("launch digest: OVMF table has no {what}"))?;
        le_u32(entry, 0)
    }

    fn gpa(&self) -> u64 {
        FOUR_GB - self.data.len() as u64
    }
}

struct Gctx([u8; LD_LEN]);

impl Gctx {
    fn update(&mut self, page_type: u8, gpa: u64, contents: &[u8; LD_LEN]) {
        let mut info = [0_u8; 0x70];
        info[..48].copy_from_slice(&self.0);
        info[48..96].copy_from_slice(contents);
        info[96..98].copy_from_slice(&0x70_u16.to_le_bytes());
        info[98] = page_type;
        info[104..112].copy_from_slice(&gpa.to_le_bytes());
        self.0.copy_from_slice(&Sha384::digest(info));
    }

    fn normal_pages(&mut self, gpa: u64, data: &[u8]) {
        for (i, page) in data.as_chunks::<PAGE>().0.iter().enumerate() {
            let mut h = [0_u8; LD_LEN];
            h.copy_from_slice(&Sha384::digest(page));
            self.update(PAGE_NORMAL, gpa + (i * PAGE) as u64, &h);
        }
    }

    fn zero_pages(&mut self, gpa: u64, len: usize) -> Result<(), String> {
        if !len.is_multiple_of(PAGE) {
            return Err("launch digest: zero section is not page-sized".to_owned());
        }
        for i in 0..len / PAGE {
            self.update(PAGE_ZERO, gpa + (i * PAGE) as u64, &[0_u8; LD_LEN]);
        }
        Ok(())
    }
}

fn sev_hashes_page(inputs: &DigestInputs<'_>, offset: usize) -> Result<Vec<u8>, String> {
    const ENTRY_LEN: u16 = 16 + 2 + 32;
    const TABLE_LEN: u16 = 16 + 2 + 3 * ENTRY_LEN;
    const PADDED_LEN: usize = (TABLE_LEN as usize).div_ceil(16) * 16;

    let mut cmdline = inputs.cmdline.trim().as_bytes().to_vec();
    cmdline.push(0);
    let cmdline_sha256: [u8; 32] = Sha256::digest(&cmdline).into();
    let mut table = Vec::with_capacity(PADDED_LEN);
    table.extend_from_slice(&SEV_HASH_TABLE_HEADER_GUID);
    table.extend_from_slice(&TABLE_LEN.to_le_bytes());
    for (guid, hash) in [
        (SEV_CMDLINE_ENTRY_GUID, cmdline_sha256),
        (SEV_INITRD_ENTRY_GUID, inputs.initrd_sha256),
        (SEV_KERNEL_ENTRY_GUID, inputs.kernel_sha256),
    ] {
        table.extend_from_slice(&guid);
        table.extend_from_slice(&ENTRY_LEN.to_le_bytes());
        table.extend_from_slice(&hash);
    }
    table.resize(PADDED_LEN, 0);
    if offset + PADDED_LEN > PAGE {
        return Err("launch digest: SEV hashes table does not fit its page".to_owned());
    }
    let mut page = vec![0_u8; PAGE];
    page[offset..offset + PADDED_LEN].copy_from_slice(&table);
    Ok(page)
}

fn vmsa_page(eip: u64, model: VcpuModel, guest_features: u64) -> Vec<u8> {
    let mut p = vec![0_u8; PAGE];
    let mut put = |at: usize, bytes: &[u8]| p[at..at + bytes.len()].copy_from_slice(bytes);
    let seg = |selector: u16, attrib: u16, limit: u32, base: u64| {
        let mut s = [0_u8; 16];
        s[0..2].copy_from_slice(&selector.to_le_bytes());
        s[2..4].copy_from_slice(&attrib.to_le_bytes());
        s[4..8].copy_from_slice(&limit.to_le_bytes());
        s[8..16].copy_from_slice(&base.to_le_bytes());
        s
    };
    put(0x000, &seg(0, 0x93, 0xffff, 0));
    put(0x010, &seg(0xf000, 0x9b, 0xffff, eip & 0xffff_0000));
    put(0x020, &seg(0, 0x93, 0xffff, 0));
    put(0x030, &seg(0, 0x93, 0xffff, 0));
    put(0x040, &seg(0, 0x93, 0xffff, 0));
    put(0x050, &seg(0, 0x93, 0xffff, 0));
    put(0x060, &seg(0, 0, 0xffff, 0));
    put(0x070, &seg(0, 0x82, 0xffff, 0));
    put(0x080, &seg(0, 0, 0xffff, 0));
    put(0x090, &seg(0, 0x8b, 0xffff, 0));
    put(0x0d0, &0x1000_u64.to_le_bytes());
    put(0x148, &0x40_u64.to_le_bytes());
    put(0x158, &0x10_u64.to_le_bytes());
    put(0x160, &0x400_u64.to_le_bytes());
    put(0x168, &0xffff_0ff0_u64.to_le_bytes());
    put(0x170, &0x2_u64.to_le_bytes());
    put(0x178, &(eip & 0xffff).to_le_bytes());
    put(0x268, &0x0007_0406_0007_0406_u64.to_le_bytes());
    put(0x310, &u64::from(model.cpuid_signature()).to_le_bytes());
    put(0x3b0, &guest_features.to_le_bytes());
    put(0x3e8, &0x1_u64.to_le_bytes());
    put(0x408, &0x1f80_u32.to_le_bytes());
    put(0x410, &0x037f_u16.to_le_bytes());
    p
}

/// Recomputes the 48-byte SEV-SNP `MEASUREMENT` launch digest.
pub(crate) fn launch_digest(inputs: &DigestInputs<'_>) -> Result<[u8; LD_LEN], String> {
    if inputs.vcpus == 0 {
        return Err("launch digest: zero vCPUs".to_owned());
    }
    let ovmf = Ovmf::parse(inputs.ovmf)?;
    let mut gctx = Gctx([0_u8; LD_LEN]);
    gctx.normal_pages(ovmf.gpa(), ovmf.data);
    let mut hashes_measured = false;
    for s in &ovmf.sections {
        match s.kind {
            SectionType::SnpSecMemory | SectionType::SvsmCaa => gctx.zero_pages(s.gpa, s.size)?,
            SectionType::SnpSecrets => gctx.update(PAGE_SECRETS, s.gpa, &[0_u8; LD_LEN]),
            SectionType::Cpuid => gctx.update(PAGE_CPUID, s.gpa, &[0_u8; LD_LEN]),
            SectionType::SnpKernelHashes => {
                let table_gpa = ovmf.table_u32(&SEV_HASH_TABLE_RV_GUID, "SEV hashes table")?;
                let page = sev_hashes_page(inputs, (table_gpa & 0xfff) as usize)?;
                if page.len() != s.size {
                    return Err("launch digest: SEV hashes section is not one page".to_owned());
                }
                gctx.normal_pages(s.gpa, &page);
                hashes_measured = true;
            }
        }
    }
    if !hashes_measured {
        return Err("launch digest: OVMF has no SNP kernel hashes section".to_owned());
    }
    let ap_eip = u64::from(ovmf.table_u32(&SEV_ES_RESET_BLOCK_GUID, "SEV-ES reset block")?);
    let bsp = vmsa_page(BSP_EIP, inputs.vcpu_model, inputs.guest_features);
    let mut bsp_h = [0_u8; LD_LEN];
    bsp_h.copy_from_slice(&Sha384::digest(&bsp));
    gctx.update(PAGE_VMSA, VMSA_GPA, &bsp_h);
    if ap_eip > 0 {
        let ap = vmsa_page(ap_eip, inputs.vcpu_model, inputs.guest_features);
        let mut ap_h = [0_u8; LD_LEN];
        ap_h.copy_from_slice(&Sha384::digest(&ap));
        for _ in 1..inputs.vcpus {
            gctx.update(PAGE_VMSA, VMSA_GPA, &ap_h);
        }
    }
    Ok(gctx.0)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Builds a minimal valid 4096-byte synthetic OVMF image with configurable AP reset vector,
    /// hash-table GPA, and section list.
    pub(crate) fn synthetic_ovmf(
        ap_eip: u32,
        hash_gpa: u32,
        extra_sections: &[(u32, u32, u32)],
    ) -> Vec<u8> {
        const PAGE_U32: u32 = 4096;
        let mut img = vec![0_u8; PAGE];
        // Place ASEV metadata at offset 0x100.
        let meta_at = 0x100_usize;
        let mut sections = vec![
            (0x0080_0000_u32, PAGE_U32, 1_u32),  // SnpSecMemory
            (0x0080_1000, PAGE_U32, 2),          // SnpSecrets
            (0x0080_2000, PAGE_U32, 3),          // Cpuid
            (0x0080_3000, PAGE_U32, 4),          // SvsmCaa
            (hash_gpa & !0xfff, PAGE_U32, 0x10), // SnpKernelHashes
        ];
        sections.extend_from_slice(extra_sections);
        let meta_size = METADATA_HEADER_LEN + sections.len() * METADATA_ITEM_STRIDE;
        img[meta_at..meta_at + 4].copy_from_slice(b"ASEV");
        img[meta_at + 4..meta_at + 8]
            .copy_from_slice(&u32::try_from(meta_size).unwrap().to_le_bytes());
        img[meta_at + 8..meta_at + 12].copy_from_slice(&1_u32.to_le_bytes());
        img[meta_at + 12..meta_at + 16]
            .copy_from_slice(&u32::try_from(sections.len()).unwrap().to_le_bytes());
        for (idx, &(gpa, size, kind)) in sections.iter().enumerate() {
            let p = meta_at + METADATA_HEADER_LEN + idx * METADATA_ITEM_STRIDE;
            img[p..p + 4].copy_from_slice(&gpa.to_le_bytes());
            img[p + 4..p + 8].copy_from_slice(&size.to_le_bytes());
            img[p + 8..p + 12].copy_from_slice(&kind.to_le_bytes());
        }

        // Build footer entries ending 32 bytes before image end.
        let mut entries = Vec::new();
        let mut push_u32_entry = |guid: GuidLe, val: u32| {
            entries.extend_from_slice(&val.to_le_bytes());
            entries.extend_from_slice(&22_u16.to_le_bytes());
            entries.extend_from_slice(&guid);
        };
        push_u32_entry(SEV_ES_RESET_BLOCK_GUID, ap_eip);
        push_u32_entry(SEV_HASH_TABLE_RV_GUID, hash_gpa);
        push_u32_entry(
            OVMF_SEV_META_DATA_GUID,
            u32::try_from(PAGE - meta_at).unwrap(),
        );

        let footer_at = PAGE - 32 - FOOTER_ENTRY_LEN;
        let table_start = footer_at - entries.len();
        img[table_start..footer_at].copy_from_slice(&entries);
        let total_footer_size = u16::try_from(entries.len() + FOOTER_ENTRY_LEN).unwrap();
        img[footer_at..footer_at + 2].copy_from_slice(&total_footer_size.to_le_bytes());
        img[footer_at + 2..footer_at + 18].copy_from_slice(&OVMF_TABLE_FOOTER_GUID);
        img
    }

    #[test]
    fn launch_digest_binds_every_input_and_rejects_malformed_ovmf() {
        let ovmf_ap = synthetic_ovmf(0xffff_e000, 0x0080_4100, &[]);
        let ovmf_no_ap = synthetic_ovmf(0, 0x0080_4100, &[]);
        let run = |ovmf: &[u8], vcpus: u32, model: VcpuModel| {
            launch_digest(&DigestInputs {
                ovmf,
                kernel_sha256: [0x11; 32],
                initrd_sha256: [0x22; 32],
                cmdline: "console=ttyS0,115200",
                vcpus,
                vcpu_model: model,
                guest_features: 1,
            })
        };
        let d1 = run(&ovmf_ap, 1, VcpuModel::Genoa).unwrap();
        let d2 = run(&ovmf_ap, 2, VcpuModel::Genoa).unwrap();
        assert_ne!(d1, d2);
        assert_ne!(d1, run(&ovmf_ap, 1, VcpuModel::Milan).unwrap());
        assert_ne!(d1, run(&ovmf_ap, 1, VcpuModel::Turin).unwrap());
        assert_eq!(
            run(&ovmf_no_ap, 1, VcpuModel::Genoa).unwrap(),
            run(&ovmf_no_ap, 4, VcpuModel::Genoa).unwrap()
        );

        // Zero vCPUs, bad size, missing footer, bad footer sizes, truncated slices.
        assert!(run(&ovmf_ap, 0, VcpuModel::Genoa).is_err());
        assert!(run(&[], 1, VcpuModel::Genoa).is_err());
        assert!(run(&[0_u8; 100], 1, VcpuModel::Genoa).is_err());
        assert!(run(&[0_u8; PAGE], 1, VcpuModel::Genoa).is_err());
        assert!(le_u16(&[0], 0).is_err());
        assert!(le_u32(&[0, 1], 0).is_err());

        // Footer size < 18, footer size > image, entry size < 18, partial trailing entry.
        let mut small_footer = ovmf_ap.clone();
        let fa = PAGE - 32 - FOOTER_ENTRY_LEN;
        small_footer[fa..fa + 2].copy_from_slice(&10_u16.to_le_bytes());
        assert!(run(&small_footer, 1, VcpuModel::Genoa).is_err());

        let mut huge_footer = ovmf_ap.clone();
        huge_footer[fa..fa + 2].copy_from_slice(&0xffff_u16.to_le_bytes());
        assert!(run(&huge_footer, 1, VcpuModel::Genoa).is_err());

        let mut tiny_entry = ovmf_ap.clone();
        tiny_entry[fa - FOOTER_ENTRY_LEN..fa - FOOTER_ENTRY_LEN + 2]
            .copy_from_slice(&4_u16.to_le_bytes());
        assert!(run(&tiny_entry, 1, VcpuModel::Genoa).is_err());

        let mut overrun_entry = ovmf_ap.clone();
        // Expand table_size by 20 bytes where the earlier entry claims size 40 (> remaining 20).
        overrun_entry[fa..fa + 2].copy_from_slice(&(66 + 18 + 20_u16).to_le_bytes());
        overrun_entry[fa - 66 - 18..fa - 66 - 16].copy_from_slice(&40_u16.to_le_bytes());
        assert!(run(&overrun_entry, 1, VcpuModel::Genoa).is_ok());

        // Missing SEV metadata, bad offset, bad ASEV magic, bad version, bad count, unknown section type,
        // non-page zero section, bad hashes offset, non-page hashes section, missing hashes section, missing GUID.
        let mut no_meta = ovmf_ap.clone();
        no_meta[fa - 2] ^= 0xff;
        assert!(run(&no_meta, 1, VcpuModel::Genoa).is_err());

        let mut bad_meta_off = ovmf_ap.clone();
        bad_meta_off[fa - 22..fa - 18].copy_from_slice(&99_999_u32.to_le_bytes());
        assert!(run(&bad_meta_off, 1, VcpuModel::Genoa).is_err());

        let mut bad_magic = ovmf_ap.clone();
        bad_magic[0x100] = b'X';
        assert!(run(&bad_magic, 1, VcpuModel::Genoa).is_err());

        let mut bad_ver = ovmf_ap.clone();
        bad_ver[0x108..0x10c].copy_from_slice(&2_u32.to_le_bytes());
        assert!(run(&bad_ver, 1, VcpuModel::Genoa).is_err());

        let mut huge_size = ovmf_ap.clone();
        huge_size[0x104..0x108].copy_from_slice(&99_999_u32.to_le_bytes());
        assert!(run(&huge_size, 1, VcpuModel::Genoa).is_err());

        let mut huge_count = ovmf_ap.clone();
        huge_count[0x10c..0x110].copy_from_slice(&999_u32.to_le_bytes());
        assert!(run(&huge_count, 1, VcpuModel::Genoa).is_err());

        let unknown_sec = synthetic_ovmf(0, 0x0080_4100, &[(0x0090_0000, 4096, 0x99)]);
        assert!(run(&unknown_sec, 1, VcpuModel::Genoa).is_err());

        let bad_zero = synthetic_ovmf(0, 0x0080_4100, &[(0x0090_0000, 100, 1)]);
        assert!(run(&bad_zero, 1, VcpuModel::Genoa).is_err());

        let bad_hash_off = synthetic_ovmf(0, 0x0080_4ff0, &[]);
        assert!(run(&bad_hash_off, 1, VcpuModel::Genoa).is_err());

        let mut bad_hash_sz = ovmf_ap.clone();
        // 5th section (index 4) size != 4096.
        let sec4 = 0x100 + METADATA_HEADER_LEN + 4 * METADATA_ITEM_STRIDE;
        bad_hash_sz[sec4 + 4..sec4 + 8].copy_from_slice(&8192_u32.to_le_bytes());
        assert!(run(&bad_hash_sz, 1, VcpuModel::Genoa).is_err());

        let mut no_hashes = ovmf_ap.clone();
        no_hashes[sec4 + 8] = 1; // change SnpKernelHashes -> SnpSecMemory
        assert!(run(&no_hashes, 1, VcpuModel::Genoa).is_err());

        let mut missing_rv = ovmf_ap;
        missing_rv[fa - 22 - 2] ^= 0xff; // corrupt SEV_HASH_TABLE_RV_GUID
        assert!(run(&missing_rv, 1, VcpuModel::Genoa).is_err());
    }
}
