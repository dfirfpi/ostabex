#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod engine;
mod formatter;
mod icon;
mod loader;
mod persistence;
mod types;

use app::TimelineApp;
use eframe::egui;
#[cfg(windows)]
use eframe::wgpu;
use icon::generate_ninjago_dfir_icon;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;
use types::{APP_NAME, APP_VERSION, DEFAULT_FONT_SIZE};

// ============================================================================
// STARTUP STAGE TRACKING, CONSOLE ATTACHMENT & CRASH / TRY-CATCH REPORTING
// ============================================================================

const STAGE_NAMES: [&str; 7] = [
    "Stage 0: Process initialization & CLI parsing",
    "Stage 1: Window icon & viewport builder",
    "Stage 2: Graphics adapter & device pre-flight check",
    "Stage 3: Opening graphics window & swapchain surface (eframe)",
    "Stage 4: Loading & validating system .ttf fallback fonts",
    "Stage 5: First-frame GPU swapchain presentation",
    "Stage 6: Application UI loop (ready)",
];

static CURRENT_STAGE: AtomicUsize = AtomicUsize::new(0);
static AUTO_RENDERER_MODE: AtomicBool = AtomicBool::new(false);
static SUPPRESS_PROBE_PANIC_HOOK: AtomicBool = AtomicBool::new(false);
static FATAL_DIALOG_SHOWN: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
static SEH_ENTERED: AtomicBool = AtomicBool::new(false);
static CONSOLE_ATTACHED: AtomicBool = AtomicBool::new(false);
static STARTUP_TRACE: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Called by `TimelineApp::update` once Frame 0 has completed GPU presentation cleanly.
pub fn notify_ui_ready() {
    CURRENT_STAGE.store(6, Ordering::SeqCst);
}

fn set_stage(stage: usize, diag_mode: bool) {
    CURRENT_STAGE.store(stage, Ordering::SeqCst);
    let label = STAGE_NAMES.get(stage).copied().unwrap_or("Unknown stage");
    record_trace(format!("[STAGE] {}", label), diag_mode);
}

fn record_trace(msg: impl Into<String>, echo_console: bool) {
    let line = msg.into();
    if echo_console {
        console_println(&line);
    }
    if let Ok(mut guard) = STARTUP_TRACE.lock() {
        if guard.len() < 128 {
            guard.push(line);
        }
    }
}

fn startup_error_log_path() -> PathBuf {
    std::env::temp_dir().join("ostabex_startup_error.log")
}

fn startup_diag_log_path() -> PathBuf {
    std::env::temp_dir().join("ostabex_diag.log")
}

/// Attaches to the parent `cmd.exe` / `PowerShell` terminal on Windows when launched from CLI,
/// without opening or flashing a console window when double-clicked in Explorer.
fn init_parent_console() {
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn AttachConsole(dwProcessId: u32) -> i32;
        }
        const ATTACH_PARENT_PROCESS: u32 = 0xFFFF_FFFF;
        // Safety: standard Win32 call with no pointer arguments; returns 0 if launched from Explorer.
        let attached = unsafe { AttachConsole(ATTACH_PARENT_PROCESS) != 0 };
        CONSOLE_ATTACHED.store(attached, Ordering::SeqCst);
    }
    #[cfg(not(windows))]
    {
        CONSOLE_ATTACHED.store(true, Ordering::SeqCst);
    }
}

/// Writes a line to the attached terminal (`CONOUT$` on Windows GUI subsystem + `stderr`).
fn console_println(msg: &str) {
    #[cfg(windows)]
    {
        let mut wrote_conout = false;
        if CONSOLE_ATTACHED.load(Ordering::SeqCst) {
            if let Ok(mut con) = std::fs::OpenOptions::new().write(true).open("CONOUT$") {
                let _ = writeln!(con, "{}", msg);
                let _ = con.flush();
                wrote_conout = true;
            }
        }
        if !wrote_conout {
            let _ = writeln!(std::io::stderr(), "{}", msg);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = writeln!(std::io::stderr(), "{}", msg);
    }
}

/// Shows a native zero-dependency Win32 `MessageBoxW` on Windows (works even if COM/winit failed),
/// or `rfd::MessageDialog` on Linux/macOS.
fn show_fatal_error_dialog(title: &str, body: &str) {
    if FATAL_DIALOG_SHOWN.swap(true, Ordering::SeqCst) {
        return;
    }
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        #[link(name = "user32")]
        extern "system" {
            fn MessageBoxW(
                hWnd: *mut core::ffi::c_void,
                lpText: *const u16,
                lpCaption: *const u16,
                uType: u32,
            ) -> i32;
        }
        const MB_OK: u32 = 0x0000_0000;
        const MB_ICONERROR: u32 = 0x0000_0010;
        const MB_SETFOREGROUND: u32 = 0x0001_0000;

        let mut wide_title: Vec<u16> = std::ffi::OsStr::new(title).encode_wide().collect();
        wide_title.push(0);
        let mut wide_body: Vec<u16> = std::ffi::OsStr::new(body).encode_wide().collect();
        wide_body.push(0);

        unsafe {
            MessageBoxW(
                core::ptr::null_mut(),
                wide_body.as_ptr(),
                wide_title.as_ptr(),
                MB_OK | MB_ICONERROR | MB_SETFOREGROUND,
            );
        }
    }
    #[cfg(not(windows))]
    {
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title(title)
            .set_description(body)
            .show();
    }
}

/// On Windows, if startup fails before Frame 0 completes (`CURRENT_STAGE < 6`) while using
/// automatic renderer selection, re-launches once with `--renderer warp` and then `--renderer glow`.
#[cfg(windows)]
fn try_spawn_renderer_fallback() -> bool {
    if !AUTO_RENDERER_MODE.load(Ordering::SeqCst) || CURRENT_STAGE.load(Ordering::SeqCst) >= 6 {
        return false;
    }
    let prev = std::env::var("OSTABEX_AUTO_FALLBACK").unwrap_or_default();
    let next_mode = match prev.as_str() {
        "" => "warp",
        "warp" => "glow",
        _ => return false,
    };
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };

    let mut forwarded_args: Vec<std::ffi::OsString> = Vec::new();
    let mut raw_iter = std::env::args_os().skip(1);
    while let Some(arg) = raw_iter.next() {
        let s = arg.to_string_lossy();
        if s == "--renderer" {
            let _ = raw_iter.next();
            continue;
        }
        if s.starts_with("--renderer=") || s == "--software" {
            continue;
        }
        forwarded_args.push(arg);
    }
    forwarded_args.push(std::ffi::OsString::from("--renderer"));
    forwarded_args.push(std::ffi::OsString::from(next_mode));

    console_println(&format!(
        "[WARN] Primary GPU window startup failed; auto-retrying with `--renderer {}`...",
        next_mode
    ));

    std::process::Command::new(exe)
        .args(forwarded_args)
        .env("OSTABEX_AUTO_FALLBACK", next_mode)
        .spawn()
        .is_ok()
}

#[cfg(not(windows))]
fn try_spawn_renderer_fallback() -> bool {
    false
}

fn write_and_report_fatal_error(kind: &str, detail: &str) {
    let stage_idx = CURRENT_STAGE.load(Ordering::SeqCst);
    let stage_name = STAGE_NAMES
        .get(stage_idx)
        .copied()
        .unwrap_or("Unknown stage");
    let log_path = startup_error_log_path();

    let trace_block = STARTUP_TRACE
        .lock()
        .map(|g| g.join("\n"))
        .unwrap_or_default();

    let full_report = format!(
        "{app} {ver} - Fatal Startup / Runtime Error ({kind})\n\
         OS/Arch: {os}/{arch}\n\
         Failed During: {stage}\n\
         Details:\n{detail}\n\n\
         Startup Trace:\n{trace}\n\n\
         Troubleshooting Hints:\n\
         1. Run `ostabex --check` from cmd/PowerShell to verify GPU & font checks.\n\
         2. Force CPU software rendering: `ostabex --renderer warp`\n\
         3. Force OpenGL fallback renderer: `ostabex --renderer glow`\n\
         4. Skip system fallback fonts: `ostabex --safe-fonts`\n",
        app = APP_NAME,
        ver = APP_VERSION,
        kind = kind,
        os = std::env::consts::OS,
        arch = std::env::consts::ARCH,
        stage = stage_name,
        detail = detail,
        trace = trace_block,
    );

    let _ = std::fs::write(&log_path, &full_report);
    console_println("");
    console_println("======================================================================");
    console_println(&full_report);
    console_println(&format!("Saved crash report to: {}", log_path.display()));
    console_println("======================================================================");

    if try_spawn_renderer_fallback() {
        return;
    }

    let short_detail: String = detail.chars().take(600).collect();
    let dialog_msg = format!(
        "{app} {ver} encountered a fatal error ({kind}).\n\n\
         Stage: {stage}\n\n\
         Error:\n{err}\n\n\
         Full diagnostic report saved to:\n{log}\n\n\
         Tip: On Windows GPU driver issues, try launching with:\n\
           ostabex --renderer warp\n\
         or:\n\
           ostabex --renderer glow",
        app = APP_NAME,
        ver = APP_VERSION,
        kind = kind,
        stage = stage_name,
        err = short_detail,
        log = log_path.display(),
    );
    show_fatal_error_dialog(&format!("{} Startup Error", APP_NAME), &dialog_msg);
}

fn extract_panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "Unknown panic payload".to_string()
    }
}

fn install_crash_and_panic_handlers() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |panic_info| {
        if SUPPRESS_PROBE_PANIC_HOOK.load(Ordering::SeqCst) {
            return;
        }
        let msg = extract_panic_message(panic_info.payload());
        let loc = panic_info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "<unknown location>".to_string());
        let bt = std::backtrace::Backtrace::force_capture();
        let detail = format!("Panic at {}:\n{}\n\nBacktrace:\n{}", loc, msg, bt);
        write_and_report_fatal_error("Rust Panic", &detail);
        default_hook(panic_info);
    }));

    #[cfg(windows)]
    {
        #[repr(C)]
        struct ExceptionRecord {
            exception_code: u32,
            exception_flags: u32,
            exception_record: *mut ExceptionRecord,
            exception_address: *mut core::ffi::c_void,
            number_parameters: u32,
        }

        #[repr(C)]
        struct ExceptionPointers {
            exception_record: *const ExceptionRecord,
            context_record: *const core::ffi::c_void,
        }

        type TopLevelExceptionFilter =
            Option<unsafe extern "system" fn(*const ExceptionPointers) -> i32>;

        #[link(name = "kernel32")]
        extern "system" {
            fn SetUnhandledExceptionFilter(
                lpTopLevelExceptionFilter: TopLevelExceptionFilter,
            ) -> TopLevelExceptionFilter;
        }

        unsafe extern "system" fn seh_unhandled_filter(info: *const ExceptionPointers) -> i32 {
            const EXCEPTION_EXECUTE_HANDLER: i32 = 1;
            if SEH_ENTERED.swap(true, Ordering::SeqCst) {
                return EXCEPTION_EXECUTE_HANDLER;
            }
            let (code, addr) = if !info.is_null() && !(*info).exception_record.is_null() {
                let rec = &*(*info).exception_record;
                (rec.exception_code, rec.exception_address as usize)
            } else {
                (0, 0)
            };
            let code_name = match code {
                0xC000_0005 => "ACCESS_VIOLATION (often GPU/Vulkan/OpenGL driver DLL fault)",
                0xC000_001D => "ILLEGAL_INSTRUCTION",
                0xC000_00FD => "STACK_OVERFLOW",
                0xC000_0409 => "STACK_BUFFER_OVERRUN / FAST_FAIL",
                0xE06D_7363 => "UNHANDLED_CPP_EXCEPTION",
                _ => "WIN32_SEH_EXCEPTION",
            };
            let detail = format!(
                "Win32 SEH Exception 0x{:08X} ({}) at address 0x{:016X}",
                code, code_name, addr
            );
            write_and_report_fatal_error("Native Win32 Exception", &detail);
            EXCEPTION_EXECUTE_HANDLER
        }

        unsafe {
            SetUnhandledExceptionFilter(Some(seh_unhandled_filter));
        }
    }
}

/// Runs `f` inside `catch_unwind` while temporarily silencing the global fatal-error panic dialog
/// so recoverable pre-flight probes can fall back cleanly.
fn run_quiet_probe<T, F: FnOnce() -> T>(f: F) -> Result<T, String> {
    SUPPRESS_PROBE_PANIC_HOOK.store(true, Ordering::SeqCst);
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
    SUPPRESS_PROBE_PANIC_HOOK.store(false, Ordering::SeqCst);
    res.map_err(|p| extract_panic_message(&*p))
}

// ============================================================================
// CLI FLAGS & GRAPHICS BACKEND SELECTION / SELF-CHECK
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RendererChoice {
    Auto,
    Dx12,
    Warp,
    Glow,
    Vulkan,
}

struct CliConfig {
    file: Option<PathBuf>,
    renderer: RendererChoice,
    check_only: bool,
    diag_mode: bool,
    safe_fonts: bool,
    show_help: bool,
    show_version: bool,
}

fn parse_renderer_str(val: &str) -> Result<RendererChoice, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "" | "auto" => Ok(RendererChoice::Auto),
        "dx12" | "d3d12" => Ok(RendererChoice::Dx12),
        "warp" | "software" | "cpu" => Ok(RendererChoice::Warp),
        "glow" | "opengl" | "gl" => Ok(RendererChoice::Glow),
        "vulkan" | "vk" => Ok(RendererChoice::Vulkan),
        other => Err(format!(
            "Unknown renderer '{}'. Expected: auto, dx12, warp, glow, or vulkan.",
            other
        )),
    }
}

fn parse_cli_args() -> Result<CliConfig, String> {
    let mut renderer = match std::env::var("OSTABEX_RENDERER") {
        Ok(v) => parse_renderer_str(&v)?,
        Err(_) => RendererChoice::Auto,
    };
    let mut check_only = false;
    let mut diag_mode = std::env::var("OSTABEX_DIAG")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut safe_fonts = false;
    let mut show_help = false;
    let mut show_version = false;
    let mut file: Option<PathBuf> = None;

    let mut args = std::env::args_os().skip(1);
    while let Some(raw) = args.next() {
        let s = raw.to_string_lossy();
        if s == "--help" || s == "-h" {
            show_help = true;
        } else if s == "--version" || s == "-V" {
            show_version = true;
        } else if s == "--check" {
            check_only = true;
            diag_mode = true;
        } else if s == "--diag" {
            diag_mode = true;
        } else if s == "--safe-fonts" {
            safe_fonts = true;
        } else if s == "--software" {
            renderer = RendererChoice::Warp;
        } else if s == "--renderer" {
            let Some(val) = args.next() else {
                return Err("Missing value after `--renderer` (expected: auto, dx12, warp, glow, vulkan).".to_string());
            };
            renderer = parse_renderer_str(&val.to_string_lossy())?;
        } else if let Some(val) = s.strip_prefix("--renderer=") {
            renderer = parse_renderer_str(val)?;
        } else if file.is_none() {
            let pb = PathBuf::from(&raw);
            if pb.exists() {
                file = Some(pb);
            } else if s.starts_with('-') {
                return Err(format!(
                    "Unrecognized option '{}'. Run `ostabex --help` for usage.",
                    s
                ));
            } else {
                record_trace(
                    format!("[WARN] CLI file path does not exist: '{}'", pb.display()),
                    true,
                );
            }
        }
    }

    Ok(CliConfig {
        file,
        renderer,
        check_only,
        diag_mode,
        safe_fonts,
        show_help,
        show_version,
    })
}

fn print_cli_help() {
    console_println(&format!(
        "{app} {ver} - Open Source TAbular EXplorer\n\n\
         USAGE:\n\
           {app} [OPTIONS] [FILE]\n\n\
         ARGUMENTS:\n\
           [FILE]                     Optional CSV, TSV, or JSONL timeline file to open\n\n\
         OPTIONS:\n\
           --check                    Run startup self-checks (GPU, fonts, env) and exit\n\
           --diag                     Print verbose startup diagnostics to terminal & temp log\n\
           --renderer <MODE>          Graphics backend: auto, dx12, warp, glow, vulkan\n\
           --software                 Alias for `--renderer warp` (CPU software rendering)\n\
           --safe-fonts               Use built-in fonts only (skip system .ttf scan)\n\
           -h, --help                 Print this help text and exit\n\
           -V, --version              Print version and exit",
        app = APP_NAME,
        ver = APP_VERSION,
    ));
}

/// Polls a single-threaded future with a hard wall-clock timeout without requiring external executor crates.
#[cfg(windows)]
fn poll_future_with_timeout<F: std::future::Future>(
    fut: F,
    timeout: std::time::Duration,
) -> Option<F::Output> {
    use std::pin::Pin;
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

    fn noop_clone(_: *const ()) -> RawWaker {
        RawWaker::new(core::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(noop_clone, noop, noop, noop);

    let waker = unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = Box::pin(fut);
    let start = std::time::Instant::now();

    loop {
        if let Poll::Ready(val) = Pin::as_mut(&mut pinned).poll(&mut cx) {
            return Some(val);
        }
        if start.elapsed() >= timeout {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

/// Probes a WGPU backend (`DX12`, `DX12 WARP`, or `Vulkan`) inside `catch_unwind` by verifying both
/// adapter enumeration and real `Device` creation with adapter-matched texture resolution limits.
#[cfg(windows)]
fn probe_wgpu_backend(
    backends: wgpu::Backends,
    force_fallback_adapter: bool,
) -> Result<String, String> {
    run_quiet_probe(|| {
        let instance = wgpu::Instance::new(wgpu::InstanceDescriptor {
            backends,
            ..wgpu::InstanceDescriptor::new_without_display_handle()
        });

        let adapter_res = poll_future_with_timeout(
            instance.request_adapter(&wgpu::RequestAdapterOptions {
                // `PowerPreference::None` selects DXGI's primary desktop display adapter on multi-GPU laptops.
                power_preference: wgpu::PowerPreference::None,
                force_fallback_adapter,
                compatible_surface: None,
                apply_limit_buckets: false,
            }),
            std::time::Duration::from_secs(3),
        );

        let adapter = match adapter_res {
            Some(Ok(a)) => a,
            Some(Err(e)) => {
                return Err(format!("No compatible graphics adapter returned by driver: {}", e));
            }
            None => return Err("Graphics adapter enumeration timed out (>3s)".to_string()),
        };

        let info = adapter.get_info();
        let limits = wgpu::Limits::downlevel_webgl2_defaults()
            .using_resolution(adapter.limits())
            .using_alignment(adapter.limits());
        let max_tex_2d = limits.max_texture_dimension_2d;

        let dev_res = poll_future_with_timeout(
            adapter.request_device(&wgpu::DeviceDescriptor {
                label: Some("ostabex_preflight_probe"),
                required_features: wgpu::Features::empty(),
                required_limits: limits,
                memory_hints: wgpu::MemoryHints::MemoryUsage,
                experimental_features: wgpu::ExperimentalFeatures::disabled(),
                trace: wgpu::Trace::Off,
            }),
            std::time::Duration::from_secs(3),
        );

        match dev_res {
            Some(Ok((_device, _queue))) => Ok(format!(
                "{} ({:?}, {:?}, max_tex={}px)",
                info.name, info.backend, info.device_type, max_tex_2d
            )),
            Some(Err(e)) => Err(format!(
                "Adapter '{}' failed Device creation: {}",
                info.name, e
            )),
            None => Err(format!(
                "Adapter '{}' timed out (>3s) during Device creation",
                info.name
            )),
        }
    })?
}

#[cfg(windows)]
fn make_wgpu_native_options(
    viewport: egui::ViewportBuilder,
    backends: wgpu::Backends,
    force_fallback_adapter: bool,
) -> eframe::NativeOptions {
    use eframe::egui_wgpu::{SurfaceErrorAction, WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
    use std::sync::Arc;

    let mut create_new = WgpuSetupCreateNew::without_display_handle();
    create_new.instance_descriptor.backends = backends;
    create_new.power_preference = wgpu::PowerPreference::None;
    if force_fallback_adapter {
        create_new.native_adapter_selector = Some(Arc::new(|adapters, _surface| {
            adapters
                .iter()
                .find(|a| a.get_info().device_type == wgpu::DeviceType::Cpu)
                .or_else(|| adapters.first())
                .cloned()
                .ok_or_else(|| "No WARP/CPU fallback adapter available".to_string())
        }));
    }
    create_new.device_descriptor = Arc::new(|adapter| wgpu::DeviceDescriptor {
        label: Some("ostabex_wgpu_device"),
        required_features: wgpu::Features::empty(),
        required_limits: wgpu::Limits::downlevel_webgl2_defaults()
            .using_resolution(adapter.limits())
            .using_alignment(adapter.limits()),
        memory_hints: wgpu::MemoryHints::MemoryUsage,
        experimental_features: wgpu::ExperimentalFeatures::disabled(),
        trace: wgpu::Trace::Off,
    });

    let wgpu_options = WgpuConfiguration {
        wgpu_setup: WgpuSetup::CreateNew(create_new),
        on_surface_status: Arc::new(|status| match status {
            wgpu::CurrentSurfaceTexture::Outdated | wgpu::CurrentSurfaceTexture::Lost => {
                SurfaceErrorAction::RecreateSurface
            }
            _ => SurfaceErrorAction::SkipFrame,
        }),
        ..Default::default()
    };

    eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Wgpu,
        wgpu_options,
        ..Default::default()
    }
}

/// Builds Windows eframe options with pre-flight self-checks and automatic `DX12 -> WARP -> Glow` fallback.
#[cfg(windows)]
fn build_native_options(
    viewport: egui::ViewportBuilder,
    choice: RendererChoice,
    diag_mode: bool,
) -> (eframe::NativeOptions, String) {
    let make_glow = |vp: egui::ViewportBuilder, reason: &str| {
        let opts = eframe::NativeOptions {
            viewport: vp,
            renderer: eframe::Renderer::Glow,
            ..Default::default()
        };
        (opts, format!("Windows Glow OpenGL ({})", reason))
    };

    match choice {
        RendererChoice::Glow => make_glow(viewport, "explicit --renderer glow"),
        RendererChoice::Vulkan => match probe_wgpu_backend(wgpu::Backends::VULKAN, false) {
            Ok(summary) => {
                record_trace(format!("[PASS] Vulkan pre-flight: {}", summary), diag_mode);
                (
                    make_wgpu_native_options(viewport, wgpu::Backends::VULKAN, false),
                    format!("Windows Vulkan [{}]", summary),
                )
            }
            Err(err) => {
                record_trace(
                    format!("[WARN] Vulkan pre-flight failed ({}); falling back to Glow OpenGL", err),
                    true,
                );
                make_glow(viewport, "fallback after Vulkan failure")
            }
        },
        RendererChoice::Warp => match probe_wgpu_backend(wgpu::Backends::DX12, true) {
            Ok(summary) => {
                record_trace(format!("[PASS] DX12 WARP pre-flight: {}", summary), diag_mode);
                (
                    make_wgpu_native_options(viewport, wgpu::Backends::DX12, true),
                    format!("Windows DirectX12 WARP [{}]", summary),
                )
            }
            Err(err) => {
                record_trace(
                    format!("[WARN] DX12 WARP pre-flight failed ({}); falling back to Glow OpenGL", err),
                    true,
                );
                make_glow(viewport, "fallback after WARP failure")
            }
        },
        RendererChoice::Dx12 | RendererChoice::Auto => {
            match probe_wgpu_backend(wgpu::Backends::DX12, false) {
                Ok(summary) => {
                    record_trace(format!("[PASS] DX12 Hardware pre-flight: {}", summary), diag_mode);
                    (
                        make_wgpu_native_options(viewport, wgpu::Backends::DX12, false),
                        format!("Windows DirectX12 [{}]", summary),
                    )
                }
                Err(hw_err) => {
                    record_trace(
                        format!(
                            "[WARN] DX12 Hardware pre-flight failed ({}); trying DX12 WARP software fallback...",
                            hw_err
                        ),
                        true,
                    );
                    match probe_wgpu_backend(wgpu::Backends::DX12, true) {
                        Ok(warp_summary) => {
                            record_trace(
                                format!("[PASS] DX12 WARP fallback pre-flight: {}", warp_summary),
                                true,
                            );
                            (
                                make_wgpu_native_options(viewport, wgpu::Backends::DX12, true),
                                format!("Windows DirectX12 WARP Fallback [{}]", warp_summary),
                            )
                        }
                        Err(warp_err) => {
                            record_trace(
                                format!(
                                    "[WARN] DX12 WARP pre-flight also failed ({}); falling back to Glow OpenGL...",
                                    warp_err
                                ),
                                true,
                            );
                            make_glow(viewport, "fallback after DX12/WARP failure")
                        }
                    }
                }
            }
        }
    }
}

/// Builds the Linux/macOS eframe options using the lightweight Glow OpenGL backend.
#[cfg(not(windows))]
fn build_native_options(
    viewport: egui::ViewportBuilder,
    _choice: RendererChoice,
    diag_mode: bool,
) -> (eframe::NativeOptions, String) {
    let opts = eframe::NativeOptions {
        viewport,
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    };
    let os_label = if cfg!(target_os = "macos") {
        "macOS Glow OpenGL"
    } else {
        "Linux Glow OpenGL"
    };
    record_trace(format!("[PASS] Graphics backend configured: {}", os_label), diag_mode);
    (opts, os_label.to_string())
}

/// Runs the `--check` pre-flight test suite without opening a GUI window and writes a diagnostic log.
fn run_preflight_checks_only(cfg: &CliConfig) -> ExitCode {
    console_println(&format!(
        "=== {} {} Startup Pre-Flight Check ({}/{}) ===",
        APP_NAME,
        APP_VERSION,
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    let mut any_fail = false;

    // Check 1: Config & Temp directories
    let cfg_path = persistence::config_file_path();
    let tmp_dir = std::env::temp_dir();
    console_println(&format!(
        "[PASS] Environment: config='{}', temp='{}'",
        cfg_path.display(),
        tmp_dir.display()
    ));

    // Check 2: Procedural icon generation
    match run_quiet_probe(generate_ninjago_dfir_icon) {
        Ok(icon) => console_println(&format!(
            "[PASS] Procedural window icon generated ({}x{}, {} bytes)",
            icon.width,
            icon.height,
            icon.rgba.len()
        )),
        Err(e) => {
            console_println(&format!("[FAIL] Procedural icon generation panicked: {}", e));
            any_fail = true;
        }
    }

    // Check 3: Graphics backends
    #[cfg(windows)]
    {
        let _ = cfg;
        match probe_wgpu_backend(wgpu::Backends::DX12, false) {
            Ok(s) => console_println(&format!("[PASS] Windows DX12 Hardware probe: {}", s)),
            Err(e) => console_println(&format!(
                "[WARN] Windows DX12 Hardware probe failed: {} (will auto-fallback)",
                e
            )),
        }
        match probe_wgpu_backend(wgpu::Backends::DX12, true) {
            Ok(s) => console_println(&format!("[PASS] Windows DX12 WARP Software probe: {}", s)),
            Err(e) => {
                console_println(&format!("[WARN] Windows DX12 WARP probe failed: {}", e));
            }
        }
        console_println("[INFO] OpenGL fallback (`--renderer glow`) is also compiled in.");
    }
    #[cfg(not(windows))]
    {
        let _ = cfg;
        console_println("[PASS] Glow OpenGL backend compiled and ready.");
    }

    // Check 4: System .ttf / .ttc / .otf font validation
    let check_fonts = [
        "C:\\Windows\\Fonts\\tahoma.ttf",
        "C:\\Windows\\Fonts\\segoeui.ttf",
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\simhei.ttf",
        "C:\\Windows\\Fonts\\malgun.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/droid/DroidSansFallbackFull.ttf",
        "/System/Library/Fonts/PingFang.ttc",
    ];
    for fp in check_fonts {
        let pb = PathBuf::from(fp);
        if pb.exists() {
            match std::fs::read(&pb) {
                Ok(bytes) => {
                    if TimelineApp::is_valid_scalable_font(&bytes) {
                        console_println(&format!(
                            "[PASS] Font verified: '{}' ({} KB)",
                            pb.display(),
                            bytes.len() / 1024
                        ));
                    } else {
                        console_println(&format!(
                            "[WARN] Font skipped (not a valid scalable .ttf/.ttc/.otf): '{}'",
                            pb.display()
                        ));
                    }
                }
                Err(e) => console_println(&format!(
                    "[WARN] Font unreadable '{}': {}",
                    pb.display(),
                    e
                )),
            }
        }
    }

    let diag_path = startup_diag_log_path();
    if let Ok(trace) = STARTUP_TRACE.lock() {
        let _ = std::fs::write(&diag_path, trace.join("\n"));
    }
    console_println(&format!(
        "=== Pre-flight check complete (status: {}) ===",
        if any_fail { "FAILED" } else { "OK" }
    ));

    if any_fail {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

// ============================================================================
// MAIN ENTRY POINT
// ============================================================================

fn main() -> ExitCode {
    init_parent_console();
    install_crash_and_panic_handlers();

    set_stage(0, false);
    let cli = match parse_cli_args() {
        Ok(c) => c,
        Err(err) => {
            console_println(&format!("Error: {}", err));
            return ExitCode::FAILURE;
        }
    };

    if cli.show_help {
        print_cli_help();
        return ExitCode::SUCCESS;
    }
    if cli.show_version {
        console_println(&format!("{} {}", APP_NAME, APP_VERSION));
        return ExitCode::SUCCESS;
    }
    if cli.check_only {
        return run_preflight_checks_only(&cli);
    }

    let diag_mode = cli.diag_mode;
    let fallback_used = std::env::var("OSTABEX_AUTO_FALLBACK").unwrap_or_default();
    if cli.renderer == RendererChoice::Auto || !fallback_used.is_empty() {
        AUTO_RENDERER_MODE.store(true, Ordering::SeqCst);
    }
    record_trace(
        format!(
            "[INFO] Starting {} {} on {}/{} (renderer={:?}, safe_fonts={}, auto_fallback='{}')",
            APP_NAME,
            APP_VERSION,
            std::env::consts::OS,
            std::env::consts::ARCH,
            cli.renderer,
            cli.safe_fonts,
            fallback_used
        ),
        diag_mode,
    );

    set_stage(1, diag_mode);
    let initial_title = format!("{} {}", APP_NAME, APP_VERSION);
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([1680.0, 950.0])
        .with_drag_and_drop(true)
        .with_title(initial_title)
        .with_icon(generate_ninjago_dfir_icon());

    set_stage(2, diag_mode);
    let (options, backend_note) = build_native_options(viewport, cli.renderer, diag_mode);
    if diag_mode {
        if let Ok(trace) = STARTUP_TRACE.lock() {
            let _ = std::fs::write(startup_diag_log_path(), trace.join("\n"));
        }
    }

    set_stage(3, diag_mode);
    let cli_file = cli.file;
    let safe_fonts = cli.safe_fonts;

    let run_outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        eframe::run_native(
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
                if !fallback_used.is_empty() {
                    app.log_warn(format!(
                        "Auto-recovered using fallback renderer '{}' after primary GPU startup failed (details in '{}').",
                        fallback_used,
                        startup_error_log_path().display()
                    ));
                }

                set_stage(4, diag_mode);
                if safe_fonts {
                    app.log_info("Safe-fonts mode enabled (`--safe-fonts`); using built-in fonts.");
                } else {
                    app.configure_multilingual_fonts(&cc.egui_ctx);
                }
                app.apply_theme_and_font(&cc.egui_ctx);

                if let Some(path) = cli_file {
                    let load_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        app.load_file(path);
                    }));
                    if let Err(p) = load_res {
                        app.log_error(format!(
                            "Recovered from panic while loading initial CLI file: {}",
                            extract_panic_message(&*p)
                        ));
                    }
                }

                set_stage(5, diag_mode);
                if diag_mode {
                    if let Ok(trace) = STARTUP_TRACE.lock() {
                        let _ = std::fs::write(startup_diag_log_path(), trace.join("\n"));
                    }
                }
                Ok(Box::new(app))
            }),
        )
    }));

    match run_outcome {
        Ok(Ok(())) => ExitCode::SUCCESS,
        Ok(Err(err)) => {
            write_and_report_fatal_error(
                "Graphics Window Error",
                &format!("eframe failed to initialize or run window:\n{}", err),
            );
            ExitCode::FAILURE
        }
        Err(_) => {
            // Detailed report + dialog already emitted by our custom panic hook.
            ExitCode::FAILURE
        }
    }
}
