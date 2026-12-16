use catdog_mutators::{apply_mutation, catalog, fuzz_batch, MutateRequest, MutateResponse};
use clap::{Parser, Subcommand};
use std::io::{self, BufRead, Write};

#[derive(Parser)]
#[command(name = "catdog-mutators", about = "Deterministic structural mutators for CBOR, JSON, YAML, DER, TAR, HTTP, URL, XML, and raw bytes")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Apply a single mutation op to a hex-encoded payload
    Mutate {
        #[arg(long)]
        format: String,
        #[arg(long)]
        op: String,
        #[arg(long)]
        hex: String,
    },
    /// List all supported formats and mutation operations
    List,
    /// Batch NDJSON mode: read MutateRequest lines from stdin, emit MutateResponse lines on stdout
    Batch,
    /// Generate a deterministic batch of grammar mutations as JSONL for differential fuzzing
    FuzzBatch {
        #[arg(long)]
        format: String,
        #[arg(long)]
        seed_hex: String,
        #[arg(long, default_value_t = 32)]
        count: usize,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
}

fn handle_request(req: &MutateRequest) -> MutateResponse {
    match hex::decode(req.hex.trim()) {
        Ok(bytes) => match apply_mutation(&req.format, &req.op, &bytes) {
            Ok((mutated, note)) => MutateResponse {
                ok: true,
                format: req.format.clone(),
                op: req.op.clone(),
                hex: Some(hex::encode(mutated)),
                note: Some(note),
                err: None,
            },
            Err(e) => MutateResponse {
                ok: false,
                format: req.format.clone(),
                op: req.op.clone(),
                hex: None,
                note: None,
                err: Some(e),
            },
        },
        Err(e) => MutateResponse {
            ok: false,
            format: req.format.clone(),
            op: req.op.clone(),
            hex: None,
            note: None,
            err: Some(format!("invalid hex input: {e}")),
        },
    }
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::List => {
            println!("{}", serde_json::to_string_pretty(&catalog()).unwrap());
        }
        Commands::Mutate { format, op, hex } => {
            let resp = handle_request(&MutateRequest { format, op, hex });
            println!("{}", serde_json::to_string(&resp).unwrap());
            if !resp.ok {
                std::process::exit(1);
            }
        }
        Commands::Batch => {
            let stdin = io::stdin();
            let mut stdout = io::stdout().lock();
            for line in stdin.lock().lines() {
                let Ok(line) = line else { break };
                if line.trim().is_empty() {
                    continue;
                }
                let resp = match serde_json::from_str::<MutateRequest>(&line) {
                    Ok(req) => handle_request(&req),
                    Err(e) => MutateResponse {
                        ok: false,
                        format: String::new(),
                        op: String::new(),
                        hex: None,
                        note: None,
                        err: Some(format!("bad JSON request: {e}")),
                    },
                };
                let _ = writeln!(stdout, "{}", serde_json::to_string(&resp).unwrap());
                let _ = stdout.flush();
            }
        }
        Commands::FuzzBatch {
            format,
            seed_hex,
            count,
            seed,
        } => {
            let seed_bytes = match hex::decode(seed_hex.trim()) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: invalid --seed-hex: {e}");
                    std::process::exit(2);
                }
            };
            match fuzz_batch(&format, &seed_bytes, count, seed) {
                Ok(entries) => {
                    let mut stdout = io::stdout().lock();
                    for entry in entries {
                        let _ = writeln!(stdout, "{}", serde_json::to_string(&entry).unwrap());
                    }
                    let _ = stdout.flush();
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
    }
}
