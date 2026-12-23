//! A Touch ID prompt through macOS's LocalAuthentication. Only a finger counts: no password fallback, and every
//! error, a cancel or no answer in time is a refusal.

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::{Condvar, Mutex};
use std::time::Duration;

const BIOMETRICS_ONLY: isize = 1; // LAPolicyDeviceOwnerAuthenticationWithBiometrics
const WAIT: Duration = Duration::from_secs(90);

type Object = *mut c_void;
type Selector = *const c_void;

unsafe extern "C" {
    static _NSConcreteGlobalBlock: c_void;
    fn dlopen(path: *const c_char, mode: i32) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
}
const RTLD_NOW: i32 = 2;

/// Loaded only to ask for a finger: linking the framework would slow the start of every hook call.
struct Runtime {
    class: extern "C" fn(*const c_char) -> Object,
    selector: extern "C" fn(*const c_char) -> Selector,
    send: *const (),
}

impl Runtime {
    fn load() -> Option<Runtime> {
        // SAFETY: a system framework at a fixed path (it brings Foundation and the Objective-C runtime with it), and
        // each symbol checked for null before it is cast to its documented signature.
        unsafe {
            let library = dlopen(
                c"/System/Library/Frameworks/LocalAuthentication.framework/LocalAuthentication"
                    .as_ptr(),
                RTLD_NOW,
            );
            if library.is_null() {
                return None;
            }
            let find = |name: &CStr| {
                let at = dlsym(library, name.as_ptr());
                (!at.is_null()).then_some(at)
            };
            Some(Runtime {
                class: std::mem::transmute::<*mut c_void, extern "C" fn(*const c_char) -> Object>(
                    find(c"objc_getClass")?,
                ),
                selector: std::mem::transmute::<
                    *mut c_void,
                    extern "C" fn(*const c_char) -> Selector,
                >(find(c"sel_registerName")?),
                send: find(c"objc_msgSend")? as *const (),
            })
        }
    }
}

/// The Blocks ABI's layout of a block that captures nothing.
#[repr(C)]
struct Block {
    isa: *const c_void,
    flags: i32,
    reserved: i32,
    invoke: extern "C" fn(*const Block, bool, Object),
    descriptor: *const [usize; 2],
}
const IS_GLOBAL: i32 = 1 << 28;
static DESCRIPTOR: [usize; 2] = [0, size_of::<Block>()];

static ANSWER: Mutex<Option<bool>> = Mutex::new(None);
static ANSWERED: Condvar = Condvar::new();

extern "C" fn reply(_: *const Block, success: bool, _: Object) {
    if let Ok(mut a) = ANSWER.lock() {
        *a = Some(success);
    }
    ANSWERED.notify_all();
}

const NOT_HERE: &str =
    "Touch ID isn't available (no fingerprint set up, the lid is closed, or you're not at the Mac)";

const NOT_LOADED: &str = "macOS's Touch ID code didn't load";

pub fn ask(reason: &str) -> Result<(), String> {
    prompt(reason, true)
}

fn prompt(reason: &str, may_show: bool) -> Result<(), String> {
    let reason = CString::new(reason).map_err(|_| "the prompt's text can't be shown")?;
    let runtime = Runtime::load().ok_or(NOT_LOADED)?;
    // SAFETY: each `objc_msgSend` is cast to the exact signature of the method it calls, on objects checked for null;
    // the block is static in all but name (it outlives the wait) and captures nothing.
    unsafe {
        let new: extern "C" fn(Object, Selector) -> Object = std::mem::transmute(runtime.send);
        let text: extern "C" fn(Object, Selector, *const c_char) -> Object =
            std::mem::transmute(runtime.send);
        let set_object: extern "C" fn(Object, Selector, Object) = std::mem::transmute(runtime.send);
        let set_bool: extern "C" fn(Object, Selector, bool) = std::mem::transmute(runtime.send);
        let can: extern "C" fn(Object, Selector, isize, *mut Object) -> bool =
            std::mem::transmute(runtime.send);
        let evaluate: extern "C" fn(Object, Selector, isize, Object, *const Block) =
            std::mem::transmute(runtime.send);
        let sel = |name: &CStr| (runtime.selector)(name.as_ptr());

        let (class, string) = (
            (runtime.class)(c"LAContext".as_ptr()),
            (runtime.class)(c"NSString".as_ptr()),
        );
        if class.is_null() || string.is_null() {
            return Err(NOT_LOADED.into());
        }
        let context = new(class, sel(c"new"));
        let shown = text(string, sel(c"stringWithUTF8String:"), reason.as_ptr());
        let no_password = text(string, sel(c"stringWithUTF8String:"), c"".as_ptr());
        if context.is_null() || shown.is_null() || no_password.is_null() {
            return Err(NOT_LOADED.into());
        }
        set_object(context, sel(c"setLocalizedFallbackTitle:"), no_password);
        if !may_show {
            set_bool(context, sel(c"setInteractionNotAllowed:"), true);
        }
        if !can(
            context,
            sel(c"canEvaluatePolicy:error:"),
            BIOMETRICS_ONLY,
            std::ptr::null_mut(),
        ) {
            return Err(NOT_HERE.into());
        }
        let block: &'static Block = Box::leak(Box::new(Block {
            isa: &raw const _NSConcreteGlobalBlock,
            flags: IS_GLOBAL,
            reserved: 0,
            invoke: reply,
            descriptor: &DESCRIPTOR,
        }));
        *ANSWER.lock().map_err(|_| "Touch ID failed")? = None;
        evaluate(
            context,
            sel(c"evaluatePolicy:localizedReason:reply:"),
            BIOMETRICS_ONLY,
            shown,
            block,
        );
        let guard = ANSWER.lock().map_err(|_| "Touch ID failed")?;
        let (answer, _) = ANSWERED
            .wait_timeout_while(guard, WAIT, |a| a.is_none())
            .map_err(|_| "Touch ID failed")?;
        let answer = *answer;
        if answer.is_none() {
            new(context, sel(c"invalidate"));
        }
        match answer {
            Some(true) => Ok(()),
            Some(false) => Err("Touch ID was cancelled or didn't match".into()),
            None => Err("nobody touched the sensor in time".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    /// The whole path without a dialog: macOS answers "no" at once because the prompt may not show.
    #[test]
    fn no_finger_is_a_refusal() {
        let refusal = super::prompt("test", false).unwrap_err();
        assert_ne!(refusal, super::NOT_LOADED);
    }
}
