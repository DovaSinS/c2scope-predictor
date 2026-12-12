//! Agent O's ports (wave 3): tools/judge.py (`c2scope judge`), effectmine.py, rwsweep.py's x64 sweep.

pub mod pyv;
pub mod judge;
pub mod judge_cli;
pub mod rwsweep;
pub mod effectmine; // agent R
pub mod effectmine_gen; // agent R

/// str.splitlines()
pub fn splitlines(s: &str) -> Vec<&str> {
    trace::driver::py_splitlines(s)
}
