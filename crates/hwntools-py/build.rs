//! On macOS an extension module leaves the Python symbols to the interpreter that loads it
//! (`-undefined dynamic_lookup`); without this, `cargo build` fails to link the cdylib.
fn main() {
    pyo3_build_config::add_extension_module_link_args();
}
