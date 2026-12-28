#[macro_export]
macro_rules! error { ($($arg:tt)*) => {{ let _ = format!($($arg)*); }}; }
#[macro_export]
macro_rules! warn { ($($arg:tt)*) => {{ let _ = format!($($arg)*); }}; }
#[macro_export]
macro_rules! info { ($($arg:tt)*) => {{ let _ = format!($($arg)*); }}; }
#[macro_export]
macro_rules! debug { ($($arg:tt)*) => {{ let _ = format!($($arg)*); }}; }
#[macro_export]
macro_rules! trace { ($($arg:tt)*) => {{ let _ = format!($($arg)*); }}; }
