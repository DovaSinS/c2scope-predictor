//! `rasim ARGS..`: the register-allocation simulator under its old name (same as `c2scope rasim ARGS..`).
fn main() {
    rasim::run(std::env::args().skip(1).collect());
}
