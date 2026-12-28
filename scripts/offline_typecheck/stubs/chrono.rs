pub struct DateTime;
impl DateTime { pub fn timestamp(&self) -> i64 { 0 } }
pub struct Utc;
impl Utc { pub fn now() -> DateTime { DateTime } }
