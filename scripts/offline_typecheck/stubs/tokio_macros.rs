//! Stand-in for `tokio-macros`: keeps `#[tokio::test]` items as ordinary
//! (async) functions so test modules compile without a runtime. Those tests are
//! not executed by this harness — only plain `#[test]` functions run.
extern crate proc_macro;
use proc_macro::TokenStream;

#[proc_macro_attribute]
pub fn test(_args: TokenStream, item: TokenStream) -> TokenStream {
    item
}
