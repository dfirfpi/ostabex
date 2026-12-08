use eframe::egui::IconData;
use std::sync::Arc;

/// Generates a 64x64 RGBA procedural icon inspired by Ninjago (crimson/black ninja mask,
/// gold headband, glowing elemental-green ninja eyes) + DFIR (cyan forensic magnifying glass).
pub fn generate_ninjago_dfir_icon() -> Arc<IconData> {
    let w = 64usize;
    let h = 64usize;
    let mut rgba = vec![0u8; w * h * 4];

    let mut set_px = |x: usize, y: usize, r: u8, g: u8, b: u8, a: u8| {
        if x < w && y < h {
            let idx = (y * w + x) * 4;
            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = a;
        }
    };

    let cx = 30.0f32;
    let cy = 30.0f32;

    for y in 0..h {
        for x in 0..w {
            let fx = x as f32;
            let fy = y as f32;
            let dist_center = ((fx - cx).powi(2) + (fy - cy).powi(2)).sqrt();

            // 1. Ninja Head / Hood Circle (Crimson Red & Dark Ninja Wrap)
            if dist_center <= 25.0 {
                // Gold outer ninja emblem ring
                if dist_center >= 23.0 {
                    set_px(x, y, 240, 195, 45, 255);
                } else if (20..=33).contains(&y) && (10..=50).contains(&x) {
                    // Dark Ninja Visor Slit opening
                    set_px(x, y, 18, 22, 30, 255);
                } else if (16..=19).contains(&y) && (9..=51).contains(&x) {
                    // Metallic Gold Ninjago Headband across forehead
                    set_px(x, y, 235, 185, 35, 255);
                } else {
                    // Crimson Red Ninja Hood (with subtle diagonal wrap shading)
                    let shade = if (x + y) % 9 == 0 { 150 } else { 185 };
                    set_px(x, y, shade, 22, 32, 255);
                }
            }

            // 2. Glowing Elemental-Green Ninjago Eyes inside the Visor
            let left_eye = (15..=26).contains(&x)
                && (23..=29).contains(&y)
                && (y as isize - 23) >= ((x as isize - 15) / 3)
                && (y as isize - 26) <= ((x as isize - 15) / 2);
            let right_eye = (34..=45).contains(&x)
                && (23..=29).contains(&y)
                && (y as isize - 23) >= ((45 - x as isize) / 3)
                && (y as isize - 26) <= ((45 - x as isize) / 2);

            if left_eye || right_eye {
                set_px(x, y, 80, 255, 120, 255);
            }

            // 3. DFIR Forensic Magnifying Glass Overlay (Bottom-Right Corner)
            let lcx = 44.0f32;
            let lcy = 44.0f32;
            let dist_lens = ((fx - lcx).powi(2) + (fy - lcy).powi(2)).sqrt();

            // Diagonal handle from (51, 51) to (61, 61)
            let on_handle = fx >= 50.0
                && fy >= 50.0
                && fx <= 62.0
                && fy <= 62.0
                && (fx - fy).abs() <= 3.2;

            if on_handle {
                set_px(x, y, 220, 175, 40, 255);
            }
            if dist_lens <= 12.5 {
                if dist_lens >= 9.8 {
                    // Glowing Cyan DFIR Lens Rim
                    set_px(x, y, 0, 225, 255, 255);
                } else {
                    // Semi-transparent Cyber Cyan Lens Tint + Binary/Timeline crosshair
                    let crosshair = (x == 44 && (37..=51).contains(&y))
                        || (y == 44 && (37..=51).contains(&x));
                    if crosshair {
                        set_px(x, y, 120, 255, 255, 255);
                    } else {
                        set_px(x, y, 15, 75, 110, 235);
                    }
                }
            }
        }
    }

    Arc::new(IconData {
        rgba,
        width: w as u32,
        height: h as u32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_procedural_icon_dimensions_and_alpha() {
        let icon = generate_ninjago_dfir_icon();
        assert_eq!(icon.width, 64);
        assert_eq!(icon.height, 64);
        assert_eq!(icon.rgba.len(), 64 * 64 * 4);
        // Verify non-transparent pixels exist in center & magnifying glass
        assert!(icon.rgba.chunks_exact(4).any(|px| px[3] == 255));
    }
}
