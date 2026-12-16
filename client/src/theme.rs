use std::time::Duration;

use gpui_kit::{Hsla, Rgba, rgb, rgba};

use crate::model::{Arch, Status};

pub fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}

fn a(hex_rgba: u32) -> Hsla {
    let color: Rgba = rgba(hex_rgba);
    color.into()
}

pub fn window() -> Hsla {
    a(0x1c1c1eeb)
}
pub fn sidebar() -> Hsla {
    a(0x0f0f1199)
}
pub fn chrome() -> Hsla {
    a(0x2c2c2eb8)
}
pub fn surface() -> Hsla {
    c(0x2c2c2e)
}
pub fn raised() -> Hsla {
    c(0x3a3a3c)
}
pub fn separator() -> Hsla {
    a(0x54545866)
}
pub fn hairline() -> Hsla {
    a(0xffffff14)
}

pub fn label() -> Hsla {
    c(0xf5f5f7)
}
pub fn secondary() -> Hsla {
    a(0xebebf599)
}
pub fn tertiary() -> Hsla {
    a(0xebebf54d)
}

pub fn blue() -> Hsla {
    c(0x0a84ff)
}
pub fn green() -> Hsla {
    c(0x30d158)
}
pub fn orange() -> Hsla {
    c(0xff9f0a)
}
pub fn red() -> Hsla {
    c(0xff453a)
}
pub fn gray() -> Hsla {
    c(0x8e8e93)
}

pub fn tint(color: Hsla, alpha: f32) -> Hsla {
    Hsla { a: alpha, ..color }
}

pub fn arch(arch: Arch) -> Hsla {
    match arch {
        Arch::P2P => c(0x64d2ff),
        Arch::WorstFlood => c(0xbf5af2),
        Arch::Shout => c(0xff9f0a),
        Arch::Neighbour => c(0x5e5ce6),
    }
}

pub fn status(status: &Status) -> Hsla {
    match status {
        Status::Online => green(),
        Status::Connecting => orange(),
        Status::Listening => orange(),
        Status::Failed(_) => red(),
        Status::Closed => gray(),
    }
}

/// Critically damped spring (damping 1.0, response 0.35s), sampled as an easing curve.
pub const SPRING: Duration = Duration::from_millis(420);

pub fn spring(t: f32) -> f32 {
    let omega = 2.0 * std::f32::consts::PI / 0.35;
    let x = t * SPRING.as_secs_f32();
    1.0 - (1.0 + omega * x) * (-omega * x).exp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spring_starts_at_zero_settles_at_one_without_overshoot() {
        assert_eq!(spring(0.0), 0.0);
        assert!((spring(1.0) - 1.0).abs() < 0.01);
        let mut last = 0.0;
        for i in 1..=100 {
            let v = spring(i as f32 / 100.0);
            assert!(v >= last && v <= 1.0);
            last = v;
        }
    }
}
