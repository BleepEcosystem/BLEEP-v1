#[derive(Debug)]
pub struct FromHexError;

pub fn encode<T: AsRef<[u8]>>(data: T) -> String {
    let bytes = data.as_ref();
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(char::from_digit((byte >> 4) as u32, 16).unwrap_or('0'));
        encoded.push(char::from_digit((byte & 0x0f) as u32, 16).unwrap_or('0'));
    }
    encoded
}

pub fn decode<T: AsRef<[u8]>>(data: T) -> Result<Vec<u8>, FromHexError> {
    let bytes = data.as_ref();
    if bytes.len() % 2 != 0 {
        return Err(FromHexError);
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let high = (pair[0] as char).to_digit(16).ok_or(FromHexError)?;
        let low = (pair[1] as char).to_digit(16).ok_or(FromHexError)?;
        out.push((high * 16 + low) as u8);
    }
    Ok(out)
}
