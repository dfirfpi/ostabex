#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod formatter;
mod icon;
mod loader;
mod persistence;
mod types;

use app::TimelineApp;
use eframe::egui;
use icon::generate_ninjago_dfir_icon;
use std::path::PathBuf;
use types::{APP_NAME, APP_VERSION, DEFAULT_FONT_SIZE};

#[cfg(windows)]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// Builds the Windows-specific eframe options using DirectX 12 / Vulkan via WGPU.
#[cfg(windows)]
fn build_native_options(viewport: egui::ViewportBuilder) -> (eframe::NativeOptions, String) {
    use eframe::egui_wgpu::WgpuConfiguration;
    use std::sync::Arc;

    let backends = wgpu::Backends::DX12 | wgpu::Backends::VULKAN;
    let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
        backends,
        ..Default::default()
    });

    let adapters = instance.enumerate_adapters(backends);
    let adapter_summary = adapters
        .first()
        .map(|a| {
            let info = a.get_info();
            format!("{} ({:?}, {:?})", info.name, info.backend, info.device_type)
        })
        .unwrap_or_else(|| "Default DX12/WARP Adapter".to_string());

    let wgpu_options = WgpuConfiguration {
        supported_backends: backends,
        power_preference: wgpu::PowerPreference::LowPower,
        device_descriptor: Arc::new(|_adapter| wgpu::DeviceDescriptor {
            label: Some("ostabex_dx12_device"),
            required_features: wgpu::Features::empty(),
            required_limits: wgpu::Limits::downlevel_webgl2_defaults(),
            memory_hints: wgpu::MemoryHints::MemoryUsage,
        }),
        ..Default::default()
    };

    let opts = eframe::NativeOptions {
        viewport,
        vsync: true,
        renderer: eframe::Renderer::Wgpu,
        hardware_acceleration: eframe::HardwareAcceleration::Preferred,
        wgpu_options,
        ..Default::default()
    };
    (opts, format!("Windows DirectX12 [{}]", adapter_summary))
}

/// Builds the Linux/macOS eframe options using the lightweight Glow OpenGL backend.
#[cfg(not(windows))]
fn build_native_options(viewport: egui::ViewportBuilder) -> (eframe::NativeOptions, String) {
    let opts = eframe::NativeOptions {
        viewport,
        vsync: true,
        renderer: eframe::Renderer::Glow,
        hardware_acceleration: eframe::HardwareAcceleration::Preferred,
        ..Default::default()
    };
    let os_label = if cfg!(target_os = "macos") {
        "macOS Glow OpenGL"
    } else {
        "Linux Glow OpenGL"
    };
    (opts, os_label.to_string())
}

/// Application entry point: parses CLI file argument, configures window viewport, and launches eframe.
fn main() -> eframe::Result<()> {
    let cli_file = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .filter(|p| p.exists());

    let initial_title = format!("{} {}", APP_NAME, APP_VERSION);

    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1680.0, 950.0])
        .with_drag_and_drop(true)
        .with_title(initial_title)
        .with_icon(generate_ninjago_dfir_icon());

    let (options, backend_note) = build_native_options(viewport);

    let res = eframe::run_native(
        APP_NAME,
        options,
        Box::new(move |cc| {
            let mut app = TimelineApp {
                dark_mode: true,
                font_size: DEFAULT_FONT_SIZE,
                ..Default::default()
            };
            app.log_info(format!(
                "Started {} {} ({})",
                APP_NAME, APP_VERSION, backend_note
            ));
            app.configure_multilingual_fonts(&cc.egui_ctx);
            app.apply_theme_and_font(&cc.egui_ctx);
            if let Some(path) = cli_file {
                app.load_file(path);
            }
            Ok(Box::new(app))
        }),
    );

    if let Err(ref err) = res {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("ostabex Startup Error")
            .set_description(format!("Failed to initialize graphics window:\n\n{}", err))
            .show();
    }

    res
}
