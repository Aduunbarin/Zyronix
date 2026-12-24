use super::*;
use zyronix_bls_prover::horizon::{self, Relation};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn read(path: &str, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err("oversized input file".into());
    }
    Ok(data)
}

fn witness<R: Relation>(path: &str) -> Result<R::Witness> {
    let raw = read(path, 4096)?;
    // Serde also accepts positional arrays for structs. Only named fields are valid here.
    if raw.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err("expected a private witness object".into());
    }
    serde_json::from_slice(&raw).map_err(|_| "invalid private witness".into())
}

pub fn run<R: Relation>(command: &str, args: &[&str]) -> Result<()> {
    match (command,args) {
        ("describe",[]) => println!("{}",horizon::constraint_counts_for::<R>()?),
        ("setup",[path]) => {
            let key=horizon::setup_for::<R>(&mut OsRng)?;
            let mut writer=BufWriter::new(OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?);
            key.serialize_compressed(&mut writer)?;
            writer.flush()?;
            println!("{}",serde_json::to_string(&verifying_key(&key))?);
        }
        ("commitments",[path]) => println!("{}",horizon::commitments_for::<R>(&witness::<R>(path)?)?),
        ("prove",[path, private, context]) => {
            if !context.starts_with("00") || context.bytes().any(|b| b.is_ascii_uppercase()) {
                return Err("expected canonical 248-bit request context".into());
            }
            let context = parse_field(context)?;
            let w=witness::<R>(private)?;
            let shape=horizon::constraint_counts_for::<R>()?;
            let count=|k:&str| shape[k].as_u64().map(|n|n as usize).ok_or("missing circuit dimension");
            let key=decode_key_for_shape(&read(path,64*1024*1024)?,count("instance_variables")?,count("witness_variables")?,count("constraints")?)?;
            println!("{}",horizon::prove_for::<R>(&key,&w,context,&mut OsRng)?);
        }
        _ => return Err("usage: PREFIX-describe | PREFIX-setup KEY | PREFIX-commitments WITNESS | PREFIX-prove KEY WITNESS CONTEXT_HEX, where PREFIX is horizon or horizon4-signed".into()),
    }
    Ok(())
}
