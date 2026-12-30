use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=build.rs");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let ico_path = manifest_dir.join("assets").join("icon.ico");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    let ico_bytes = if ico_path.exists() {
        fs::read(&ico_path).ok()
    } else {
        None
    };

    // The processor it is built for, not the one it is built on.
    let arm = env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("aarch64");
    let coff_bytes = build_win64_rsrc_coff(ico_bytes.as_deref(), arm);
    let obj_path = out_dir.join("canary_resources.o");
    fs::write(&obj_path, coff_bytes).expect("Failed to write COFF resource object");

    println!("cargo:rustc-link-arg-bins={}", obj_path.display());
}

const APP_MANIFEST_XML: &[u8] = br#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0" xmlns:asmv3="urn:schemas-microsoft-com:asm.v3">
  <assemblyIdentity type="win32" name="Vigil.Security.Desktop" version="1.0.0.0" processorArchitecture="*"/>
  <description>Vigil: protection of sessions, passwords and the clipboard</description>
  <dependency>
    <dependentAssembly>
      <assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/>
    </dependentAssembly>
  </dependency>
  <asmv3:application>
    <asmv3:windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor, System</dpiAwareness>
    </asmv3:windowsSettings>
  </asmv3:application>
</assembly>"#;

struct ResourceItem {
    res_type: u16, // 3 = RT_ICON, 14 = RT_GROUP_ICON, 24 = RT_MANIFEST
    res_id: u16,
    data: Vec<u8>,
}

/// Parses `.ico` file into `RT_ICON` entries + `RT_GROUP_ICON` (ID 1) and adds `RT_MANIFEST` (ID 1),
/// then serializes a valid COFF object file for x86_64 or ARM64 containing `.rsrc` with `ADDR32NB` relocations.
fn build_win64_rsrc_coff(ico_raw: Option<&[u8]>, arm: bool) -> Vec<u8> {
    let mut items: Vec<ResourceItem> = Vec::new();

    if let Some(ico) = ico_raw {
        if ico.len() >= 6 && u16::from_le_bytes([ico[0], ico[1]]) == 0 && u16::from_le_bytes([ico[2], ico[3]]) == 1 {
            let count = u16::from_le_bytes([ico[4], ico[5]]) as usize;
            if ico.len() >= 6 + count * 16 && count > 0 {
                let mut grp_data = Vec::with_capacity(6 + count * 14);
                grp_data.extend_from_slice(&ico[0..6]);

                for idx in 0..count {
                    let entry_off = 6 + idx * 16;
                    let img_size = u32::from_le_bytes([
                        ico[entry_off + 8],
                        ico[entry_off + 9],
                        ico[entry_off + 10],
                        ico[entry_off + 11],
                    ]) as usize;
                    let img_off = u32::from_le_bytes([
                        ico[entry_off + 12],
                        ico[entry_off + 13],
                        ico[entry_off + 14],
                        ico[entry_off + 15],
                    ]) as usize;

                    if img_off + img_size <= ico.len() {
                        let icon_id = (idx + 1) as u16;
                        items.push(ResourceItem {
                            res_type: 3, // RT_ICON
                            res_id: icon_id,
                            data: ico[img_off..img_off + img_size].to_vec(),
                        });

                        // GRPICONDIRENTRY (14 bytes): first 12 bytes match ICONDIRENTRY, followed by u16 nID
                        grp_data.extend_from_slice(&ico[entry_off..entry_off + 12]);
                        grp_data.extend_from_slice(&icon_id.to_le_bytes());
                    }
                }

                // RT_GROUP_ICON with ID = 1 (MAINICON)
                items.push(ResourceItem {
                    res_type: 14,
                    res_id: 1,
                    data: grp_data,
                });
            }
        }
    }

    // RT_MANIFEST (24), ID = 1 (CREATEPROCESS_MANIFEST_RESOURCE_ID)
    items.push(ResourceItem {
        res_type: 24,
        res_id: 1,
        data: APP_MANIFEST_XML.to_vec(),
    });

    // RT_VERSION (16): what Explorer shows under "Details"
    items.push(ResourceItem {
        res_type: 16,
        res_id: 1,
        data: version_info(),
    });

    items.sort_by_key(|it| (it.res_type, it.res_id));

    // Group unique resource types in ascending order
    let mut types: Vec<u16> = items.iter().map(|i| i.res_type).collect();
    types.dedup();

    // Layout inside `.rsrc` section:
    // 1. Level-1 Root Directory (16 bytes + types.len() * 8 bytes)
    // 2. Level-2 Type Directories (for each type: 16 bytes + count_for_type * 8 bytes)
    // 3. Level-3 Language Directories (for each item: 16 bytes + 1 * 8 bytes = 24 bytes)
    // 4. IMAGE_RESOURCE_DATA_ENTRY array (for each item: 16 bytes)
    // 5. Raw payload bytes (8-byte aligned)

    let mut rsrc = Vec::<u8>::new();
    let root_size = 16 + types.len() * 8;

    let mut type_dir_offsets = Vec::with_capacity(types.len());
    let mut cursor = root_size;
    for &t in &types {
        type_dir_offsets.push(cursor);
        let n = items.iter().filter(|i| i.res_type == t).count();
        cursor += 16 + n * 8;
    }

    let lang_dirs_start = cursor;
    let data_entries_start = lang_dirs_start + items.len() * 24;
    let payloads_start = align8(data_entries_start + items.len() * 16);

    // 1. Write Root Directory
    push_res_dir_header(&mut rsrc, types.len() as u16);
    for (ti, &t) in types.iter().enumerate() {
        push_res_dir_entry(&mut rsrc, t as u32, (type_dir_offsets[ti] as u32) | 0x8000_0000);
    }

    // 2. Write Level-2 Type Directories
    let mut item_idx = 0usize;
    for &t in &types {
        let count = items.iter().filter(|i| i.res_type == t).count();
        push_res_dir_header(&mut rsrc, count as u16);
        for _ in 0..count {
            let lang_dir_off = lang_dirs_start + item_idx * 24;
            push_res_dir_entry(
                &mut rsrc,
                items[item_idx].res_id as u32,
                (lang_dir_off as u32) | 0x8000_0000,
            );
            item_idx += 1;
        }
    }

    // 3. Write Level-3 Language Directories (Language = 0x0409 / neutral 0x0000 -> use 0x0409)
    for idx in 0..items.len() {
        push_res_dir_header(&mut rsrc, 1);
        let data_entry_off = data_entries_start + idx * 16;
        push_res_dir_entry(&mut rsrc, 0x0409, data_entry_off as u32);
    }

    // Compute payload offsets
    let mut payload_offsets = Vec::with_capacity(items.len());
    let mut p_cur = payloads_start;
    for it in &items {
        payload_offsets.push(p_cur);
        p_cur = align8(p_cur + it.data.len());
    }

    // 4. Write IMAGE_RESOURCE_DATA_ENTRY records and record relocation virtual addresses
    let mut reloc_vaddrs = Vec::with_capacity(items.len());
    for (idx, it) in items.iter().enumerate() {
        let field_vaddr = rsrc.len() as u32;
        reloc_vaddrs.push(field_vaddr);
        rsrc.extend_from_slice(&(payload_offsets[idx] as u32).to_le_bytes()); // OffsetToData (addend before RVA reloc)
        rsrc.extend_from_slice(&(it.data.len() as u32).to_le_bytes()); // Size
        rsrc.extend_from_slice(&0u32.to_le_bytes()); // CodePage
        rsrc.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    }

    while rsrc.len() < payloads_start {
        rsrc.push(0);
    }

    // 5. Write Payloads
    for (idx, it) in items.iter().enumerate() {
        debug_assert_eq!(rsrc.len(), payload_offsets[idx]);
        rsrc.extend_from_slice(&it.data);
        let next_aligned = align8(rsrc.len());
        while rsrc.len() < next_aligned {
            rsrc.push(0);
        }
    }

    // Machine, and the number of the relocation ADDR32NB on it
    let (machine, addr32nb) = if arm { (0xAA64u16, 2u16) } else { (0x8664, 3) };

    // Wrap `.rsrc` into a COFF Object File
    // Header (20 bytes) + 1 Section Header (40 bytes) = 60 bytes
    let mut coff = Vec::<u8>::new();
    let section_data_ptr = 60u32;
    let relocs_ptr = section_data_ptr + (rsrc.len() as u32);
    let n_relocs = reloc_vaddrs.len() as u16;
    let symtab_ptr = relocs_ptr + (n_relocs as u32) * 10;

    // IMAGE_FILE_HEADER (20 bytes)
    coff.extend_from_slice(&machine.to_le_bytes());
    coff.extend_from_slice(&1u16.to_le_bytes()); // NumberOfSections: 1
    coff.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    coff.extend_from_slice(&symtab_ptr.to_le_bytes()); // PointerToSymbolTable
    coff.extend_from_slice(&1u32.to_le_bytes()); // NumberOfSymbols: 1 (.rsrc section symbol)
    coff.extend_from_slice(&0u16.to_le_bytes()); // SizeOfOptionalHeader
    coff.extend_from_slice(&0u16.to_le_bytes()); // Characteristics

    // IMAGE_SECTION_HEADER (40 bytes)
    coff.extend_from_slice(b".rsrc\0\0\0"); // Name (8 bytes)
    coff.extend_from_slice(&0u32.to_le_bytes()); // VirtualSize
    coff.extend_from_slice(&0u32.to_le_bytes()); // VirtualAddress
    coff.extend_from_slice(&(rsrc.len() as u32).to_le_bytes()); // SizeOfRawData
    coff.extend_from_slice(&section_data_ptr.to_le_bytes()); // PointerToRawData
    coff.extend_from_slice(&relocs_ptr.to_le_bytes()); // PointerToRelocations
    coff.extend_from_slice(&0u32.to_le_bytes()); // PointerToLinenumbers
    coff.extend_from_slice(&n_relocs.to_le_bytes()); // NumberOfRelocations
    coff.extend_from_slice(&0u16.to_le_bytes()); // NumberOfLinenumbers
    // Characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA (0x40) | IMAGE_SCN_MEM_READ (0x40000000)
    coff.extend_from_slice(&0x4000_0040u32.to_le_bytes());

    // Section Raw Data
    coff.extend_from_slice(&rsrc);

    // Relocations (10 bytes each: u32 VirtualAddress, u32 SymbolTableIndex=0, u16 Type)
    for vaddr in reloc_vaddrs {
        coff.extend_from_slice(&vaddr.to_le_bytes());
        coff.extend_from_slice(&0u32.to_le_bytes());
        coff.extend_from_slice(&addr32nb.to_le_bytes());
    }

    // Symbol Table: 1 entry (18 bytes) for `.rsrc` section
    coff.extend_from_slice(b".rsrc\0\0\0"); // ShortName
    coff.extend_from_slice(&0u32.to_le_bytes()); // Value = 0 (start of section)
    coff.extend_from_slice(&1i16.to_le_bytes()); // SectionNumber = 1
    coff.extend_from_slice(&0u16.to_le_bytes()); // Type = 0
    coff.push(3); // StorageClass = IMAGE_SYM_CLASS_STATIC (3)
    coff.push(0); // NumberOfAuxSymbols = 0

    // String Table (4 bytes empty size)
    coff.extend_from_slice(&4u32.to_le_bytes());

    coff
}

/// One node of a VERSIONINFO tree: lengths, kind (1 = text), name, value, children.
fn version_node(key: &str, text: bool, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let pad = |out: &mut Vec<u8>| {
        while out.len() % 4 != 0 {
            out.push(0);
        }
    };
    let mut out = vec![0u8; 6];
    out.extend(key.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    pad(&mut out);
    out.extend_from_slice(value);
    for child in children {
        pad(&mut out);
        out.extend_from_slice(child);
    }
    let value_len = if text { value.len() / 2 } else { value.len() };
    let len = out.len() as u16;
    out[0..2].copy_from_slice(&len.to_le_bytes());
    out[2..4].copy_from_slice(&(value_len as u16).to_le_bytes());
    out[4..6].copy_from_slice(&u16::from(text).to_le_bytes());
    out
}

fn version_info() -> Vec<u8> {
    let version = env::var("CARGO_PKG_VERSION").unwrap();
    let part = |i: usize| version.split('.').nth(i).and_then(|p| p.parse::<u32>().ok()).unwrap_or(0);
    let (high, low) = (part(0) << 16 | part(1), part(2) << 16);
    // VS_FIXEDFILEINFO: signature, structure version, file and product version, flags mask, flags,
    // operating system (NT, Windows), kind (program), subtype, date
    let fixed: Vec<u8> = [0xFEEF_04BD, 0x0001_0000, high, low, high, low, 0x3F, 0, 0x0004_0004, 1, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    let strings: Vec<Vec<u8>> = [
        ("CompanyName", "Vigil"),
        ("FileDescription", "Vigil"),
        ("FileVersion", version.as_str()),
        ("InternalName", "Vigil"),
        ("OriginalFilename", "Vigil.exe"),
        ("ProductName", "Vigil"),
        ("ProductVersion", version.as_str()),
    ]
    .into_iter()
    .map(|(key, value)| {
        let value: Vec<u8> = value.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect();
        version_node(key, true, &value, &[])
    })
    .collect();
    // Language neutral text in UTF-16
    let table = version_node("000004B0", true, &[], &strings);
    let translation = version_node("Translation", false, &[0, 0, 0xB0, 0x04], &[]);
    version_node(
        "VS_VERSION_INFO",
        false,
        &fixed,
        &[
            version_node("StringFileInfo", true, &[], &[table]),
            version_node("VarFileInfo", true, &[], &[translation]),
        ],
    )
}

fn push_res_dir_header(buf: &mut Vec<u8>, num_id_entries: u16) {
    buf.extend_from_slice(&0u32.to_le_bytes()); // Characteristics
    buf.extend_from_slice(&0u32.to_le_bytes()); // TimeDateStamp
    buf.extend_from_slice(&0u16.to_le_bytes()); // MajorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // MinorVersion
    buf.extend_from_slice(&0u16.to_le_bytes()); // NumberOfNamedEntries
    buf.extend_from_slice(&num_id_entries.to_le_bytes()); // NumberOfIdEntries
}

fn push_res_dir_entry(buf: &mut Vec<u8>, id: u32, offset_or_subdir: u32) {
    buf.extend_from_slice(&id.to_le_bytes());
    buf.extend_from_slice(&offset_or_subdir.to_le_bytes());
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}
