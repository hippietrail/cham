mod cil;
mod dex;
mod dex_pool;
mod fmt;
mod jvm;
mod pe_cli;

use std::{env, fs, process};

enum BytecodeFormat {
    JvmClass { major: u16, minor: u16 },
    DalvikDex { version: [u8; 3] },
    DotNetCil,
    Unknown,
}

fn detect_format(data: &[u8]) -> BytecodeFormat {
    if data.len() >= 8 && data[0..4] == [0xCA, 0xFE, 0xBA, 0xBE] {
        let minor = u16::from_be_bytes([data[4], data[5]]);
        let major = u16::from_be_bytes([data[6], data[7]]);
        if major >= 45 {
            return BytecodeFormat::JvmClass { major, minor };
        }
    }
    if data.len() >= 8
        && data[0..4] == [0x64, 0x65, 0x78, 0x0A]
        && data[7] == 0x00
        && data[4..7].iter().all(|b| b.is_ascii_digit())
    {
        return BytecodeFormat::DalvikDex {
            version: [data[4], data[5], data[6]],
        };
    }
    if pe_cli::CliMetadata::parse(data).is_some() {
        return BytecodeFormat::DotNetCil;
    }
    BytecodeFormat::Unknown
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() != 2 {
        eprintln!(
            "Usage: {} <file.dex | file.class | file.exe | file.dll>",
            args[0]
        );
        process::exit(1);
    }
    let data = fs::read(&args[1]).unwrap_or_else(|e| {
        eprintln!("Failed to read {}: {}", args[1], e);
        process::exit(1);
    });

    match detect_format(&data) {
        BytecodeFormat::DalvikDex { version } => {
            println!(
                "; Format: Android Dalvik DEX (version {}{}{})",
                version[0] as char, version[1] as char, version[2] as char
            );
            dex::disassemble(&data);
        }
        BytecodeFormat::JvmClass { major, minor } => {
            println!("; Format: JVM Class File (version {}.{})", major, minor);
            jvm::disassemble(&data);
        }
        BytecodeFormat::DotNetCil => {
            println!("; Format: .NET Assembly (CIL Bytecode)");
            cil::disassemble(&data);
        }
        BytecodeFormat::Unknown => {
            eprintln!("Unknown or unsupported binary format.");
            process::exit(1);
        }
    }
}
