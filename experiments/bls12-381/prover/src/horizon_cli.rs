use super::*;
use zyronix_bls_prover::horizon;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read(path: &str, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("oversized input file".into());
    }
    Ok(data)
}

fn witness(path: &str) -> Result<horizon::Witness> {
    let raw = read(path, 4096)?;
    // Serde also accepts positional arrays for structs. Only named fields are valid here.
    if raw.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err("expected a private witness object".into());
    }
    serde_json::from_slice(&raw).map_err(|_| "invalid private witness".into())
}

pub fn run(command: &str, args: &[&str]) -> Result<()> {
    match (command,args) {
        ("horizon-describe",[]) => println!("{}",horizon::constraint_counts()?),
        ("horizon-setup",[path]) => {
            let key=horizon::setup(&mut OsRng)?;
            let mut writer=BufWriter::new(OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?);
            key.serialize_compressed(&mut writer)?;
            writer.flush()?;
            println!("{}",serde_json::to_string(&verifying_key(&key))?);
        }
        ("horizon-commitments",[path]) => println!("{}",horizon::commitments(&witness(path)?)?),
        ("horizon-prove",[path, private, context]) => {
            if !context.starts_with("00") || context.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err("expected canonical 248-bit request context".into());
            }
            let context = parse_field(context)?;
            let w=witness(private)?;
            let shape=horizon::constraint_counts()?;
            let count=|k:&str| shape[k].as_u64().map(|n|n as usize).ok_or("missing circuit dimension");
            let key=decode_key_for_shape(&read(path,64*1024*1024)?,count("instance_variables")?,count("witness_variables")?,count("constraints")?)?;
            println!("{}",horizon::prove(&key,&w,context,&mut OsRng)?);
        }
        _ => return Err("usage: horizon-describe | horizon-setup KEY | horizon-commitments WITNESS | horizon-prove KEY WITNESS CONTEXT_HEX".into()),
    }
    Ok(())
}
