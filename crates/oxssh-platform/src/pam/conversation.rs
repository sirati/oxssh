//! Bounded Linux-PAM callback. Only PAM-owned successful responses survive
//! the call, and only the user-facing prompts are sent to the SSH client.
#![allow(unsafe_code)]

use super::abi::{Message, Response};
use oxssh_core::Result;
use std::ffi::{CStr, c_int, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use zeroize::Zeroizing;

pub type PromptHandler = Box<dyn FnMut(Vec<(String, bool)>) -> Result<Vec<Zeroizing<String>>>>;
const PAM_CONV_ERR: c_int = 19;
const PAM_BUF_ERR: c_int = 5;
const ECHO_OFF: c_int = 1;
const ECHO_ON: c_int = 2;
const ERROR_MSG: c_int = 3;
const TEXT_INFO: c_int = 4;

pub(super) unsafe extern "C" fn converse(
    count: c_int,
    messages: *const *const Message,
    responses: *mut *mut Response,
    data: *mut c_void,
) -> c_int {
    if !(1..=32).contains(&count) || messages.is_null() || responses.is_null() || data.is_null() {
        return PAM_CONV_ERR;
    }
    // SAFETY: Linux-PAM supplies an array of count pointers, writable output
    // storage and the appdata pointer from our still-live, boxed handler.
    unsafe { *responses = ptr::null_mut() };
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the transaction is single-threaded, and PAM invokes this
        // callback synchronously without accessing appdata itself.
        let messages = unsafe { std::slice::from_raw_parts(messages, count as usize) };
        let callback = unsafe { &mut *data.cast::<PromptHandler>() };
        let mut positions = Vec::new();
        let mut prompts = Vec::new();
        for (i, &msg) in messages.iter().enumerate() {
            // SAFETY: valid message and text pointers are borrowed for this call.
            let Some(msg) = (unsafe { msg.as_ref() }) else {
                return PAM_CONV_ERR;
            };
            match msg.style {
                ECHO_OFF | ECHO_ON if !msg.text.is_null() => {
                    // SAFETY: Linux-PAM promises a NUL-terminated prompt string.
                    let text = unsafe { CStr::from_ptr(msg.text) }.to_string_lossy();
                    let prompt = text.chars().filter(|c| !c.is_control()).take(512).collect();
                    positions.push(i);
                    prompts.push((prompt, msg.style == ECHO_ON));
                }
                ERROR_MSG | TEXT_INFO => (),
                _ => return PAM_CONV_ERR,
            }
        }
        let answers = if prompts.is_empty() {
            Vec::new()
        } else {
            let Ok(a) = callback(prompts) else {
                return PAM_CONV_ERR;
            };
            if a.len() != positions.len() || a.iter().any(|s| s.contains('\0') || s.len() > 511) {
                return PAM_CONV_ERR;
            }
            a
        };
        // SAFETY: PAM frees the output with free(3), so allocate in libc.
        // Zero initialization leaves null answers for informational messages.
        let result =
            unsafe { libc::calloc(messages.len(), size_of::<Response>()) }.cast::<Response>();
        if result.is_null() {
            return PAM_BUF_ERR;
        }
        for (&idx, answer) in positions.iter().zip(&answers) {
            // SAFETY: idx belongs to messages. The destination has exactly
            // enough room for the entire answer and one NUL terminator.
            unsafe {
                let text = libc::calloc(answer.len() + 1, 1).cast::<u8>();
                if text.is_null() {
                    for j in 0..idx {
                        let p = (*result.add(j)).text;
                        if !p.is_null() {
                            libc::explicit_bzero(p.cast(), libc::strlen(p));
                            libc::free(p.cast());
                        }
                    }
                    libc::free(result.cast());
                    return PAM_BUF_ERR;
                }
                ptr::copy_nonoverlapping(answer.as_ptr(), text, answer.len());
                (*result.add(idx)).text = text.cast();
            }
        }
        // SAFETY: all entries are now initialized. Ownership passes to PAM.
        unsafe { *responses = result };
        0
    }))
    .unwrap_or(PAM_CONV_ERR)
}
