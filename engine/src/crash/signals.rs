//! The signals that end the app on Linux and macOS (issue #9).
//!
//! A signal that asks the app to stop (Ctrl+C, a closed terminal, `kill`, a logout) is a normal
//! end, not a crash: the session is ended first, then the app gets a moment to close itself. A
//! signal that means the app crashed leaves its name in the running marker, so the report the
//! next start offers says what happened.
//!
//! The handlers run in the middle of whatever a thread was doing, so they only use what is safe
//! there: atomics, `write`, `sigaction` and `raise`.

use std::mem::MaybeUninit;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use libc::{c_int, c_void, sigaction, siginfo_t};

const STOP: [c_int; 3] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP];

/// Crash signals, with the line each writes to the marker.
const CRASH: [(c_int, &str); 5] = [
    (libc::SIGSEGV, "\nsignal SIGSEGV\n"),
    (libc::SIGBUS, "\nsignal SIGBUS\n"),
    (libc::SIGILL, "\nsignal SIGILL\n"),
    (libc::SIGFPE, "\nsignal SIGFPE\n"),
    (libc::SIGABRT, "\nsignal SIGABRT\n"),
];

/// How long the app gets to close itself; stopping a running scan takes up to 2 s of it.
const CLOSE_TIME: Duration = Duration::from_secs(5);

/// The open running marker, or -1.
static MARKER: AtomicI32 = AtomicI32::new(-1);
/// Where the stop handler passes its signal on to the thread that acts on it, or -1.
static STOP_PIPE: AtomicI32 = AtomicI32::new(-1);
/// The handlers that were there before, in the order of `CRASH`. Rust's own is among them: it
/// prints the "has overflowed its stack" message.
static PREVIOUS: OnceLock<[sigaction; CRASH.len()]> = OnceLock::new();

type Close = Box<dyn Fn() + Send>;
static CLOSE: Mutex<Option<Close>> = Mutex::new(None);

/// Sets which marker a crash signal is recorded in; -1 for none.
pub(super) fn set_marker(fd: c_int) {
    MARKER.store(fd, Ordering::SeqCst);
}

pub(super) fn set_close(close: Close) {
    *CLOSE.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(close);
}

fn current_action(signal: c_int) -> Option<sigaction> {
    let mut action = MaybeUninit::<sigaction>::zeroed();
    let read = unsafe { sigaction(signal, std::ptr::null(), action.as_mut_ptr()) };
    (read == 0).then(|| unsafe { action.assume_init() })
}

fn set_action(signal: c_int, handler: usize, flags: c_int) {
    unsafe {
        let mut action: sigaction = MaybeUninit::zeroed().assume_init();
        action.sa_sigaction = handler;
        action.sa_flags = flags;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(signal, &action, std::ptr::null_mut());
    }
}

/// `errno` of the interrupted thread, which the stop handler must leave as it was.
unsafe fn errno() -> *mut c_int {
    #[cfg(target_os = "linux")]
    return libc::__errno_location();
    #[cfg(target_os = "macos")]
    return libc::__error();
}

extern "C" fn on_stop(signal: c_int) {
    unsafe {
        let saved = *errno();
        let byte = signal as u8;
        libc::write(STOP_PIPE.load(Ordering::SeqCst), (&raw const byte).cast(), 1);
        *errno() = saved;
    }
}

extern "C" fn on_crash(signal: c_int, info: *mut siginfo_t, _context: *mut c_void) {
    let Some(index) = CRASH.iter().position(|(known, _)| *known == signal) else { return };
    // Only the first signal is the cause; a second one follows from it.
    let marker = MARKER.swap(-1, Ordering::SeqCst);
    if marker >= 0 {
        let line = CRASH[index].1;
        unsafe { libc::write(marker, line.as_ptr().cast(), line.len()) };
    }
    // Sent with `kill` or `abort` rather than caused by an instruction, which would run again and
    // reach the previous handler by itself.
    #[cfg(target_os = "linux")]
    let sent = unsafe { (*info).si_code } <= 0;
    #[cfg(target_os = "macos")]
    let sent = unsafe { (*info).si_code } >= 0x10001; // SI_USER, which libc does not define here
    match PREVIOUS.get() {
        Some(previous) if !sent && previous[index].sa_sigaction != libc::SIG_DFL => unsafe {
            sigaction(signal, &previous[index], std::ptr::null_mut());
        },
        _ => {
            set_action(signal, libc::SIG_DFL, 0);
            // Delivered when this handler returns.
            unsafe { libc::raise(signal) };
        }
    }
}

/// Installs the handlers. A signal the app was started to ignore (`nohup`) stays ignored.
pub(super) fn watch() {
    if PREVIOUS.get().is_some() {
        return;
    }
    let previous = CRASH.map(|(signal, _)| current_action(signal));
    if previous.iter().all(Option::is_some) && PREVIOUS.set(previous.map(Option::unwrap)).is_ok() {
        for (signal, _) in CRASH {
            // On the alternate stack, or a stack overflow could not be handled at all.
            let flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            set_action(signal, on_crash as *const () as usize, flags);
        }
    }

    let mut pipe = [-1; 2];
    if unsafe { libc::pipe(pipe.as_mut_ptr()) } != 0 {
        return;
    }
    for fd in pipe {
        // Not for the browsers and tools the app starts.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
    let started = std::thread::Builder::new()
        .name("signals".into())
        .spawn(move || stop_when_told(pipe[0]));
    if started.is_err() {
        return;
    }
    STOP_PIPE.store(pipe[1], Ordering::SeqCst);
    for signal in STOP {
        if current_action(signal).is_some_and(|action| action.sa_sigaction != libc::SIG_IGN) {
            set_action(signal, on_stop as *const () as usize, libc::SA_RESTART | libc::SA_ONSTACK);
        }
    }
}

/// The next stop signal, or `None` when none comes within `timeout` (-1: wait for one).
fn next_stop(pipe: c_int, timeout: c_int) -> Option<c_int> {
    let mut wait = libc::pollfd { fd: pipe, events: libc::POLLIN, revents: 0 };
    if unsafe { libc::poll(&mut wait, 1, timeout) } <= 0 {
        return None;
    }
    let mut byte = 0u8;
    let read = unsafe { libc::read(pipe, (&raw mut byte).cast(), 1) };
    (read == 1).then_some(c_int::from(byte))
}

fn stop_when_told(pipe: c_int) {
    let signal = loop {
        if let Some(signal) = next_stop(pipe, -1) {
            break signal;
        }
    };
    // First of all: at a logout the app may be killed before it has closed.
    super::end_all_sessions();
    let closing = {
        let close = CLOSE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        close.as_ref().map(|close| close()).is_some()
    };
    if closing {
        // The process normally ends during this wait. A second signal cuts it short.
        next_stop(pipe, CLOSE_TIME.as_millis() as c_int);
    }
    set_action(signal, libc::SIG_DFL, 0);
    unsafe { libc::kill(libc::getpid(), signal) };
}
