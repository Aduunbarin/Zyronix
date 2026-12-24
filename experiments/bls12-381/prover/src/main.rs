use ark_serialize::CanonicalSerialize;
use rand::rngs::OsRng;
use std::{
    fs::{File, OpenOptions},
    io::{BufReader, BufWriter, Read, Write},
    os::unix::fs::OpenOptionsExt,
};
mod horizon_cli;
use zyronix_bls_prover::{
    atlas, decode_key_for_shape, horizon, horizon_signed, metrics, parse_field, verifying_key,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        [command, rest @ ..] if command.starts_with("horizon-") => {
            horizon_cli::run::<horizon::Circuit>(&command["horizon-".len()..], rest)?
        }
        [command, rest @ ..] if command.starts_with("horizon4-signed-") => {
            horizon_cli::run::<horizon_signed::Circuit>(&command["horizon4-signed-".len()..], rest)?
        }
        ["metrics-describe", kind] => println!("{}", metrics::constraint_counts(metrics::Metric::parse(kind)?)?),
        ["metrics-setup", kind, path] => {
            let key=metrics::setup(metrics::Metric::parse(kind)?,&mut OsRng)?;
            let mut writer=BufWriter::new(OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?);
            key.serialize_compressed(&mut writer)?;writer.flush()?;
            println!("{}",serde_json::to_string(&verifying_key(&key))?);
        }
        ["metrics-prove", kind, path, witness, context, minimum] => {
            let kind=metrics::Metric::parse(kind)?;
            let mut data=Vec::new();File::open(path)?.take(64*1024*1024+1).read_to_end(&mut data)?;
            if data.len()>64*1024*1024{return Err("key too large".into());}
            let shape=metrics::constraint_counts(kind)?;
            let key=decode_key_for_shape(&data,shape["instance_variables"].as_u64().ok_or("missing instances")? as usize,
                shape["witness_variables"].as_u64().ok_or("missing witnesses")? as usize,
                shape["constraints"].as_u64().ok_or("missing constraints")? as usize)?;
            let mut raw=Vec::new();File::open(witness)?.take(128*1024+1).read_to_end(&mut raw)?;
            if raw.len()>128*1024{return Err("witness too large".into());}
            let w:atlas::AtlasWitness=serde_json::from_slice(&raw)?;
            println!("{}",serde_json::to_string(&metrics::prove(&key,&w,kind,parse_field(context)?,minimum.parse()?,&mut OsRng)?)?);
        }
        ["describe"] => println!("{}", atlas::constraint_counts()?),
        ["setup", path] => {
            let key = atlas::setup(&mut OsRng)?;
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            let mut writer = BufWriter::new(file);
            key.serialize_compressed(&mut writer)?;
            writer.flush()?;
            println!("{}", serde_json::to_string(&verifying_key(&key))?);
        }
        ["commitments", witness] => {
            let w: atlas::AtlasWitness =
                serde_json::from_reader(BufReader::new(File::open(witness)?))?;
            println!("{}", serde_json::to_string(&atlas::commitments(&w)?)?);
        }
        ["prove", path, witness, context, minimum] => {
            let file = File::open(path)?;
            let mut data = Vec::new();
            file.take(64 * 1024 * 1024 + 1).read_to_end(&mut data)?;
            if data.len() > 64 * 1024 * 1024 {
                return Err("key too large".into());
            }
            let shape = atlas::constraint_counts()?;
            let key = decode_key_for_shape(
                &data,
                shape["instance_variables"].as_u64().ok_or("missing instances")? as usize,
                shape["witness_variables"].as_u64().ok_or("missing witnesses")? as usize,
                shape["constraints"].as_u64().ok_or("missing constraints")? as usize,
            )?;
            let w: atlas::AtlasWitness =
                serde_json::from_reader(BufReader::new(File::open(witness)?))?;
            println!(
                "{}",
                serde_json::to_string(&atlas::prove(
                    &key,
                    &w,
                    parse_field(context)?,
                    minimum.parse()?,
                    &mut OsRng
                )?)?
            );
        }
        _ => {
            return Err(
                "usage: metrics-describe KIND | metrics-setup KIND KEY | metrics-prove KIND KEY WITNESS CONTEXT_HEX MINIMUM_BPS | describe | setup KEY | commitments WITNESS | prove KEY WITNESS CONTEXT_HEX MINIMUM"
                    .into(),
            )
        }
    }
    Ok(())
}
