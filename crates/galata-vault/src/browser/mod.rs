//! What the two browser UIs share: the pages, their assets, and the request
//! and response types. `gv ui` (`crate::cli::ui`) serves them on loopback to
//! the person at the terminal; `gv-web` (`crate::web`) serves them behind
//! `tailscale serve`. Everything that differs between the two (where keys
//! live, how a session starts, what confirms a critical operation, where a
//! copied value goes) is in the shells, not here.

// Each shell uses its own part of this: built with one of them, the rest is
// unused, and that is not a defect.
#![cfg_attr(not(all(feature = "ui", feature = "web")), allow(dead_code))]

pub mod http;
pub mod pages;
