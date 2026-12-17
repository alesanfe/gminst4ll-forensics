use std::collections::HashMap;
use std::env;
use std::ffi::c_void;
use std::fs::OpenOptions;
use std::io::Write;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::time::Instant;

use windows_sys::Win32::Foundation::{
    CloseHandle, DBG_CONTINUE, DBG_EXCEPTION_NOT_HANDLED, EXCEPTION_BREAKPOINT, HANDLE,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    ContinueDebugEvent, FlushInstructionCache, GetThreadContext, ReadProcessMemory,
    SetThreadContext, WaitForDebugEvent, WriteProcessMemory, CONTEXT, CONTEXT_FULL_AMD64,
    CREATE_PROCESS_DEBUG_EVENT, CREATE_THREAD_DEBUG_EVENT, DEBUG_EVENT, EXCEPTION_DEBUG_EVENT,
    EXIT_PROCESS_DEBUG_EVENT, EXIT_THREAD_DEBUG_EVENT, LOAD_DLL_DEBUG_EVENT,
    OUTPUT_DEBUG_STRING_EVENT,
};
use windows_sys::Win32::System::Memory::{VirtualProtectEx, PAGE_EXECUTE_READWRITE};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, OpenThread, TerminateProcess, DEBUG_ONLY_THIS_PROCESS, DEBUG_PROCESS, PROCESS_INFORMATION, STARTUPINFOW,
    THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SET_CONTEXT,
};

const IMAGE_BASE_STATIC: u64 = 0x140000000;

const BREAKPOINTS: &[(&str, u64)] = &[
    ("main_orchestrator", 0x140007e10),
    ("staging_thunk", 0x14001ae00),
    ("staging_outer", 0x140008740),
    ("staging_catch_wrapper", 0x1400164f0),
    ("staging_closure", 0x14000d7c0),
    ("staging_async_adapter", 0x14002e2a0),
    ("staging_main", 0x140004d30),
    ("scan_init_wrapper", 0x140022fa0),
    ("scan_outer", 0x1400088b0),
    ("scan_tasklist", 0x140008980),
    ("scan_ret", 0x140008f24),
    ("scan_command_output_returned", 0x140008b37),
    ("scan_error_tail", 0x140008ed9),
    ("scan_spawn_error_path", 0x140008ecb),
    ("scan_output_timeout_or_error", 0x140008eac),
    ("staging_catch_ret", 0x140016558),
    ("staging_outer_ret", 0x1400087ab),
    ("staging_thunk_ret", 0x14001ae0e),
    ("staging_main_ret", 0x140004e36),
    ("scan_result_patchpoint", 0x140004e06),
    ("post_scan_continuation", 0x140004db0),
    ("txt_checks_start", 0x140004e37),
    ("archive_call_site", 0x140004f98),
    ("dropbox_call_site", 0x14000506f),
    ("scan_early_return", 0x140004e12),
    ("archive_check_wrapper", 0x14001bbc0),
    ("archive_async_adapter", 0x14002e230),
    ("archive_local_handler", 0x140005f60),
    ("dropbox_outer_wrapper", 0x14001c550),
    ("dropbox_async_outer", 0x140008830),
    ("dropbox_closure", 0x14000d720),
    ("dropbox_async_adapter", 0x14002e240),
    ("endgame_orchestrator", 0x140006b90),
    ("endgame_outer_wrapper", 0x14001abd0),
    ("endgame_outer_ret", 0x14001ac14),
    ("gate_outer_85a0", 0x1400085a0),
    ("catch_result_wrapper", 0x140016560),
    ("catch_unwind_core", 0x1400166b0),
    ("fetch_e3_entry", 0x140004100),
    ("fetch_build_error_path", 0x14000426a),
    ("execute_wrapper", 0x14003d9e0),
    ("executor_entry", 0x14003da10),
    ("execute_result_check", 0x1400042af),
    ("response_process_entry", 0x140042830),
    ("response_error_branch", 0x1400042d3),
    ("response_parse_branch", 0x140004300),
    ("response_error_cleanup", 0x140004444),
    ("fetch_return_tail", 0x140004490),
    ("tokio_reactor_panic_ref", 0x140573440),
    ("tokio_reactor_msg_ctor", 0x14055d950),
];

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn esc(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn hexbytes(data: &[u8]) -> String {
    data.iter().map(|b| format!("{:02x}", b)).collect::<String>()
}

struct Logger {
    file: std::fs::File,
}

impl Logger {
    fn new(path: &str) -> std::io::Result<Self> {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let file = OpenOptions::new().create(true).write(true).truncate(true).open(path)?;
        Ok(Self { file })
    }

    fn line(&mut self, event: &str, fields: &str) {
        let line = format!("{{\"event\":\"{}\"{}}}\n", esc(event), fields);
        let _ = self.file.write_all(line.as_bytes());
        let _ = self.file.flush();
        print!("{}", line);
    }

    fn field_str(name: &str, value: &str) -> String {
        format!(",\"{}\":\"{}\"", name, esc(value))
    }

    fn field_num<T: std::fmt::Display>(name: &str, value: T) -> String {
        format!(",\"{}\":{}", name, value)
    }

    fn field_hex<T: std::fmt::LowerHex>(name: &str, value: T) -> String {
        format!(",\"{}\":\"0x{:x}\"", name, value)
    }
}

fn read_mem(process: HANDLE, addr: u64, buf: &mut [u8]) -> bool {
    let mut read = 0usize;
    unsafe {
        ReadProcessMemory(
            process,
            addr as *const c_void,
            buf.as_mut_ptr() as *mut c_void,
            buf.len(),
            &mut read,
        ) != 0 && read == buf.len()
    }
}

fn write_mem(process: HANDLE, addr: u64, buf: &[u8]) -> bool {
    let mut written = 0usize;
    let mut old = 0u32;
    unsafe {
        let _ = VirtualProtectEx(
            process,
            addr as *const c_void,
            buf.len(),
            PAGE_EXECUTE_READWRITE,
            &mut old,
        );
        let ok = WriteProcessMemory(
            process,
            addr as *const c_void,
            buf.as_ptr() as *const c_void,
            buf.len(),
            &mut written,
        ) != 0 && written == buf.len();
        let _ = FlushInstructionCache(process, addr as *const c_void, buf.len());
        ok
    }
}

fn context_thread(thread: HANDLE, tid: u32) -> (HANDLE, bool) {
    unsafe {
        let opened = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, 0, tid);
        if opened != 0 {
            (opened, true)
        } else {
            (thread, false)
        }
    }
}

#[repr(C, align(16))]
struct AlignedContext(CONTEXT);

fn context_for_thread(thread: HANDLE) -> Option<CONTEXT> {
    unsafe {
        let mut storage = AlignedContext(zeroed());
        storage.0.ContextFlags = CONTEXT_FULL_AMD64;
        if GetThreadContext(thread, &mut storage.0) != 0 {
            Some(storage.0)
        } else {
            None
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        eprintln!("usage: e3dbg.exe <target.exe> <log.jsonl> [timeout_ms]");
        std::process::exit(2);
    }
    let target = &args[1];
    let log_path = &args[2];
    let timeout_ms: u128 = args.get(3).and_then(|x| x.parse::<u128>().ok()).unwrap_or(90000);

    let mut logger = match Logger::new(log_path) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("cannot open log {}: {}", log_path, e);
            std::process::exit(2);
        }
    };

    let app = wide(target);
    let mut cmd = wide(&format!("\"{}\"", target));
    let workdir = wide("C:\\tools");

    unsafe {
        let mut si: STARTUPINFOW = zeroed();
        si.cb = size_of::<STARTUPINFOW>() as u32;
        let mut pi: PROCESS_INFORMATION = zeroed();
        let ok = CreateProcessW(
            app.as_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS,
            std::ptr::null(),
            workdir.as_ptr(),
            &si,
            &mut pi,
        );
        if ok == 0 {
            logger.line("create_process_failed", &Logger::field_str("target", target));
            std::process::exit(1);
        }

        logger.line(
            "create_process",
            &(Logger::field_str("target", target)
                + &Logger::field_num("pid", pi.dwProcessId)
                + &Logger::field_num("tid", pi.dwThreadId)),
        );

        let process = pi.hProcess;
        let mut threads: HashMap<u32, HANDLE> = HashMap::new();
        threads.insert(pi.dwThreadId, pi.hThread);
        let mut breakpoints: HashMap<u64, (String, u8)> = HashMap::new();
        let mut hits: HashMap<String, u32> = HashMap::new();
        let start = Instant::now();
        let mut exited = false;
        let mut timed_out = false;
        let mut exception_count = 0u32;

        while !exited {
            if start.elapsed().as_millis() > timeout_ms {
                timed_out = true;
                logger.line("timeout", &Logger::field_num("timeout_ms", timeout_ms));
                let _ = TerminateProcess(process, 0xffff);
            }

            let mut ev: DEBUG_EVENT = zeroed();
            if WaitForDebugEvent(&mut ev, 1000) == 0 {
                continue;
            }

            let mut continue_status = DBG_CONTINUE;
            match ev.dwDebugEventCode {
                CREATE_PROCESS_DEBUG_EVENT => {
                    let info = ev.u.CreateProcessInfo;
                    let image_base = info.lpBaseOfImage as u64;
                    threads.insert(ev.dwThreadId, info.hThread);
                    logger.line(
                        "image_created",
                        &(Logger::field_hex("image_base", image_base)
                            + &Logger::field_num("breakpoint_count", BREAKPOINTS.len())),
                    );
                    for (name, va) in BREAKPOINTS {
                        let addr = image_base + (va - IMAGE_BASE_STATIC);
                        let mut orig = [0u8; 1];
                        if read_mem(process, addr, &mut orig) && write_mem(process, addr, &[0xcc]) {
                            breakpoints.insert(addr, (name.to_string(), orig[0]));
                            logger.line(
                                "breakpoint_set",
                                &(Logger::field_str("name", name)
                                    + &Logger::field_hex("va_static", *va)
                                    + &Logger::field_hex("addr", addr)
                                    + &Logger::field_hex("original_byte", orig[0])),
                            );
                        } else {
                            logger.line(
                                "breakpoint_set_failed",
                                &(Logger::field_str("name", name)
                                    + &Logger::field_hex("va_static", *va)
                                    + &Logger::field_hex("addr", addr)),
                            );
                        }
                    }
                    if info.hFile != 0 {
                        CloseHandle(info.hFile);
                    }
                }
                CREATE_THREAD_DEBUG_EVENT => {
                    let info = ev.u.CreateThread;
                    threads.insert(ev.dwThreadId, info.hThread);
                    logger.line("thread_created", &Logger::field_num("tid", ev.dwThreadId));
                }
                EXIT_THREAD_DEBUG_EVENT => {
                    logger.line("thread_exited", &Logger::field_num("tid", ev.dwThreadId));
                    if let Some(h) = threads.remove(&ev.dwThreadId) {
                        if h != 0 {
                            CloseHandle(h);
                        }
                    }
                }
                LOAD_DLL_DEBUG_EVENT => {
                    let info = ev.u.LoadDll;
                    if info.hFile != 0 {
                        CloseHandle(info.hFile);
                    }
                }
                OUTPUT_DEBUG_STRING_EVENT => {
                    let info = ev.u.DebugString;
                    let len = (info.nDebugStringLength as usize).min(4096);
                    let mut data = vec![0u8; len];
                    let text = if len > 0 && read_mem(process, info.lpDebugStringData as u64, &mut data) {
                        if info.fUnicode != 0 {
                            let mut u16s = Vec::new();
                            for pair in data.chunks_exact(2) {
                                u16s.push(u16::from_le_bytes([pair[0], pair[1]]));
                            }
                            String::from_utf16_lossy(&u16s).trim_end_matches('\0').to_string()
                        } else {
                            String::from_utf8_lossy(&data).trim_end_matches('\0').to_string()
                        }
                    } else {
                        String::new()
                    };
                    logger.line("debug_string", &Logger::field_str("text", &text));
                }
                EXCEPTION_DEBUG_EVENT => {
                    exception_count += 1;
                    let info = ev.u.Exception;
                    let rec = info.ExceptionRecord;
                    let ex_addr = rec.ExceptionAddress as u64;
                    let bp_addr = if breakpoints.contains_key(&ex_addr) {
                        Some(ex_addr)
                    } else if ex_addr > 0 && breakpoints.contains_key(&(ex_addr - 1)) {
                        Some(ex_addr - 1)
                    } else {
                        None
                    };

                    if rec.ExceptionCode == EXCEPTION_BREAKPOINT && bp_addr.is_some() {
                        let bp_addr = bp_addr.unwrap();
                        let (name, orig) = breakpoints.remove(&bp_addr).unwrap();
                        *hits.entry(name.clone()).or_insert(0) += 1;
                        let mut fields = Logger::field_str("name", &name)
                            + &Logger::field_hex("addr", bp_addr)
                            + &Logger::field_num("tid", ev.dwThreadId)
                            + &Logger::field_num("pid", ev.dwProcessId);
                        let _ = write_mem(process, bp_addr, &[orig]);
                        if let Some(&thread0) = threads.get(&ev.dwThreadId) {
                            let (thread, close_after) = context_thread(thread0, ev.dwThreadId);
                            if let Some(mut ctx) = context_for_thread(thread) {
                                fields += &Logger::field_hex("rip_before", ctx.Rip);
                                fields += &Logger::field_hex("rax", ctx.Rax);
                                fields += &Logger::field_hex("rcx", ctx.Rcx);
                                fields += &Logger::field_hex("rdx", ctx.Rdx);
                                fields += &Logger::field_hex("r8", ctx.R8);
                                fields += &Logger::field_hex("r9", ctx.R9);
                                fields += &Logger::field_hex("rsp", ctx.Rsp);
                                fields += &Logger::field_hex("rbp", ctx.Rbp);
                                let mut stack = [0u8; 128];
                                if read_mem(process, ctx.Rsp, &mut stack) {
                                    for (i, q) in stack.chunks_exact(8).enumerate() {
                                        let val = u64::from_le_bytes([q[0],q[1],q[2],q[3],q[4],q[5],q[6],q[7]]);
                                        fields += &Logger::field_hex(&format!("stack{}", i), val);
                                    }
                                }
                                if name == "scan_command_output_returned" {
                                    let mut result_mem = [0u8; 64];
                                    if read_mem(process, ctx.Rbp + 0x168, &mut result_mem) {
                                        for (i, q) in result_mem.chunks_exact(8).enumerate() {
                                            let val = u64::from_le_bytes([q[0],q[1],q[2],q[3],q[4],q[5],q[6],q[7]]);
                                            fields += &Logger::field_hex(&format!("output_obj{}", i), val);
                                        }
                                    }
                                }
                                if name == "fetch_build_error_path" || name == "fetch_return_tail" || name == "execute_result_check" {
                                    let mut exec_mem = [0u8; 264];
                                    if read_mem(process, ctx.Rbp + 0x218, &mut exec_mem) {
                                        let mut qw = [0u64; 33];
                                        for (i, q) in exec_mem.chunks_exact(8).enumerate() {
                                            let val = u64::from_le_bytes([q[0],q[1],q[2],q[3],q[4],q[5],q[6],q[7]]);
                                            if i < qw.len() { qw[i] = val; }
                                            fields += &Logger::field_hex(&format!("exec_mem{}", i), val);
                                        }
                                        let len = qw[1] as usize;
                                        let ptr = qw[2];
                                        if ptr > 0x10000 && len > 0 && len <= 512 {
                                            let mut msg = vec![0u8; len];
                                            if read_mem(process, ptr, &mut msg) {
                                                fields += &Logger::field_hex("exec_ptr", ptr);
                                                fields += &Logger::field_num("exec_len", len);
                                                fields += &Logger::field_str("exec_hex", &hexbytes(&msg));
                                                let text = String::from_utf8_lossy(&msg).to_string();
                                                fields += &Logger::field_str("exec_text", &text);
                                            }
                                        }
                                    }
                                }
                                ctx.Rip = bp_addr;
                                if SetThreadContext(thread, &ctx) == 0 {
                                    fields += &Logger::field_str("set_context", "failed");
                                }
                            } else {
                                fields += &Logger::field_str("get_context", "failed");
                            }
                            if close_after { CloseHandle(thread); }
                        }
                        logger.line("breakpoint_hit", &fields);
                    } else {
                        let mut fields = Logger::field_hex("code", rec.ExceptionCode as u32)
                            + &Logger::field_hex("address", ex_addr)
                            + &Logger::field_num("first_chance", info.dwFirstChance)
                            + &Logger::field_num("flags", rec.ExceptionFlags)
                            + &Logger::field_num("tid", ev.dwThreadId)
                            + &Logger::field_num("pid", ev.dwProcessId)
                            + &Logger::field_num("parameter_count", rec.NumberParameters);
                        for i in 0..rec.NumberParameters.min(4) as usize {
                            fields += &Logger::field_hex(&format!("param{}", i), rec.ExceptionInformation[i] as u64);
                        }
                        if let Some(&thread0) = threads.get(&ev.dwThreadId) {
                            let (thread, close_after) = context_thread(thread0, ev.dwThreadId);
                            if let Some(ctx) = context_for_thread(thread) {
                                fields += &Logger::field_hex("rip", ctx.Rip);
                                fields += &Logger::field_hex("rax", ctx.Rax);
                                fields += &Logger::field_hex("rcx", ctx.Rcx);
                                fields += &Logger::field_hex("rdx", ctx.Rdx);
                                fields += &Logger::field_hex("rsp", ctx.Rsp);
                            }
                            if close_after { CloseHandle(thread); }
                        }
                        logger.line("exception", &fields);
                        continue_status = DBG_EXCEPTION_NOT_HANDLED;
                    }
                }
                EXIT_PROCESS_DEBUG_EVENT => {
                    let info = ev.u.ExitProcess;
                    logger.line(
                        "exit_process",
                        &(Logger::field_num("exit_code", info.dwExitCode)
                            + &Logger::field_num("elapsed_ms", start.elapsed().as_millis())),
                    );
                    exited = true;
                }
                _ => {}
            }

            let _ = ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, continue_status);
        }

        let mut hit_list = hits.keys().cloned().collect::<Vec<_>>();
        hit_list.sort();
        let hit_json = hit_list
            .iter()
            .map(|x| format!("\"{}\"", esc(x)))
            .collect::<Vec<_>>()
            .join(",");
        logger.line(
            "summary",
            &(Logger::field_num("timed_out", if timed_out { 1 } else { 0 })
                + &Logger::field_num("exception_count", exception_count)
                + &Logger::field_num("elapsed_ms", start.elapsed().as_millis())
                + &Logger::field_str("hits", &hit_json)),
        );

        for (_, h) in threads {
            if h != 0 {
                CloseHandle(h);
            }
        }
        if process != 0 {
            CloseHandle(process);
        }
    }
}
