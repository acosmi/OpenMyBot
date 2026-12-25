//! Dedicated single-thread macOS Accessibility worker.
//!
//! Every `CFTypeRef` and `AXUIElementRef` is created, retained, inspected, mutated, and released
//! exclusively on this crate's owned worker thread. Cross-thread requests and replies carry only
//! opaque integer handles (`WindowHandle`, `ElementHandle`) and owned Rust values; no raw pointer
//! crosses thread boundaries and no `unsafe impl Send`/`Sync` exists.

use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use core_foundation_sys::base::{CFIndex, CFTypeRef};

use crate::ffi::{
    self, AXError, AXUIElementRef, AXValueRef, CFArrayRef, CFDictionaryRef, CFNumberRef, CFRange,
    CFStringRef, CGDirectDisplayID, CGPoint, CGSize, SecCodeRef,
};
use crate::{
    AccessibilityError, AxActionRecheck, AxElementRecheck, AxObservedNodeRaw, AxObservedTree,
    AxWindowMetadata, AxWindowSnapshot, CodeSigningIdentity, ElementHandle, OnScreenWindowOwner,
    OsSessionState, SleepClockSample, WindowHandle,
};

const AX_MESSAGING_TIMEOUT_SECONDS: f32 = 1.0;
const MAX_CF_STRING_READ_BYTES: usize = 16 * 1024;
const MAX_HANDLES_PER_TABLE: usize = 16_384;

// Closed AX action, write attribute, read attributes, and session dictionary keys (`spec revision R491`).
const AX_ACTION_PRESS: &str = "AXPress";
const AX_WRITE_ATTR_SELECTED_TEXT: &str = "AXSelectedText";

const AX_ATTR_WINDOWS: &str = "AXWindows";
const AX_ATTR_WINDOW: &str = "AXWindow";
const AX_ATTR_ROLE: &str = "AXRole";
const AX_ATTR_SUBROLE: &str = "AXSubrole";
const AX_ATTR_TITLE: &str = "AXTitle";
const AX_ATTR_DESCRIPTION: &str = "AXDescription";
const AX_ATTR_VALUE: &str = "AXValue";
const AX_ATTR_ENABLED: &str = "AXEnabled";
const AX_ATTR_FOCUSED: &str = "AXFocused";
const AX_ATTR_MINIMIZED: &str = "AXMinimized";
const AX_ATTR_POSITION: &str = "AXPosition";
const AX_ATTR_SIZE: &str = "AXSize";
const AX_ATTR_CHILDREN: &str = "AXChildren";

const SESSION_KEY_ON_CONSOLE: &str = "kCGSSessionOnConsoleKey";
const SESSION_KEY_SCREEN_LOCKED: &str = "CGSSessionScreenIsLocked";

/// Owned CoreFoundation object guard confined to the worker thread (`!Send`, `!Sync`).
struct CfOwned(CFTypeRef);

impl CfOwned {
    /// Wrap a `Copy`/`Create` CF reference that the caller already owns.
    ///
    /// # Safety
    /// When non-null, `raw` must be a valid CoreFoundation object whose +1 retain count is
    /// transferred to this `CfOwned` on the worker thread.
    unsafe fn from_owned(raw: CFTypeRef) -> Option<Self> {
        if raw.is_null() { None } else { Some(Self(raw)) }
    }

    /// Retain a borrowed `Get` CF reference so it can be stored safely on the worker thread.
    ///
    /// # Safety
    /// When non-null, `raw` must point to a live CoreFoundation object valid for the duration
    /// of this call on the worker thread.
    unsafe fn retain(raw: CFTypeRef) -> Option<Self> {
        if raw.is_null() {
            return None;
        }
        // SAFETY: `raw` is non-null and guaranteed valid by the caller; `CFRetain` increments
        // its retain count by 1, matched by `CFRelease` in `Drop`.
        let retained = unsafe { ffi::CFRetain(raw) };
        if retained.is_null() {
            None
        } else {
            Some(Self(retained))
        }
    }

    const fn as_ptr(&self) -> CFTypeRef {
        self.0
    }
}

impl Drop for CfOwned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` holds a balanced +1 retain count acquired via `Create`/`Copy`/`CFRetain`
            // on the worker thread; releasing once balances ownership.
            unsafe { ffi::CFRelease(self.0) };
        }
    }
}

fn cf_string_new(text: &str) -> Result<CfOwned, AccessibilityError> {
    let bytes = text.as_bytes();
    let len = CFIndex::try_from(bytes.len()).map_err(|_| AccessibilityError::InvalidInput)?;
    // SAFETY: `bytes.as_ptr()` is valid for `len` UTF-8 bytes; `default_allocator()` is NULL
    // (kCFAllocatorDefault); returned CFString follows the Create rule (+1 owned).
    let raw = unsafe {
        ffi::CFStringCreateWithBytes(
            ffi::default_allocator(),
            bytes.as_ptr(),
            len,
            ffi::kCFStringEncodingUTF8,
            0,
        )
    };
    // SAFETY: `raw` is null or a newly created +1 owned `CFStringRef`.
    unsafe { CfOwned::from_owned(raw.cast()) }.ok_or(AccessibilityError::Unavailable)
}

/// # Safety
/// When non-null, `raw` must be a valid CoreFoundation object pointer.
unsafe fn cf_type_matches(raw: CFTypeRef, expected: core_foundation_sys::base::CFTypeID) -> bool {
    // SAFETY: `raw` is checked non-null and guaranteed a valid CF object by the caller.
    !raw.is_null() && unsafe { ffi::CFGetTypeID(raw) } == expected
}

/// Read up to `MAX_CF_STRING_READ_BYTES` of UTF-8 from a `CFStringRef` without scanning
/// multi-megabyte strings, replacing unpaired UTF-16 surrogates with `'?'`.
///
/// # Safety
/// When non-null, `raw` must be a valid CoreFoundation object pointer.
unsafe fn cf_string_to_rust(raw: CFTypeRef) -> Option<String> {
    // SAFETY: `raw` is a valid CF object pointer per caller contract; `CFStringGetTypeID` has no preconditions.
    if !unsafe { cf_type_matches(raw, ffi::CFStringGetTypeID()) } {
        return None;
    }
    let s: CFStringRef = raw.cast();
    // SAFETY: `s` was just verified to have `CFStringGetTypeID()`.
    let utf16_len = unsafe { ffi::CFStringGetLength(s) };
    if utf16_len < 0 {
        return None;
    }
    if utf16_len == 0 {
        return Some(String::new());
    }
    // Every UTF-16 code unit encodes to at least 1 UTF-8 byte, so clamping the inspected UTF-16
    // range to `MAX_CF_STRING_READ_BYTES` prevents scanning multi-megabyte AX text buffers while
    // never truncating strings shorter than the byte cap.
    let cap = CFIndex::try_from(MAX_CF_STRING_READ_BYTES).ok()?;
    let range = CFRange {
        location: 0,
        length: utf16_len.min(cap),
    };
    let mut needed: CFIndex = 0;
    // SAFETY: `s` is a verified `CFStringRef`, `range` is within `0..=utf16_len`, `buffer` is
    // NULL (length-query mode), and `&mut needed` is a valid writable `CFIndex`.
    let converted = unsafe {
        ffi::CFStringGetBytes(
            s,
            range,
            ffi::kCFStringEncodingUTF8,
            b'?',
            0,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if converted <= 0 || needed < 0 {
        return None;
    }
    let byte_len = usize::try_from(needed).ok()?.min(MAX_CF_STRING_READ_BYTES);
    let mut buf = vec![0u8; byte_len];
    let mut written: CFIndex = 0;
    let max_len = CFIndex::try_from(buf.len()).ok()?;
    // SAFETY: `buf.as_mut_ptr()` is valid for `max_len` writable bytes; `CFStringGetBytes` stops
    // on a whole character boundary and writes at most `max_len` bytes into `buf`, storing the
    // actual byte count in `written`.
    let copied = unsafe {
        ffi::CFStringGetBytes(
            s,
            range,
            ffi::kCFStringEncodingUTF8,
            b'?',
            0,
            buf.as_mut_ptr(),
            max_len,
            &mut written,
        )
    };
    if copied < 0 || written < 0 {
        return None;
    }
    let used = usize::try_from(written).ok()?.min(buf.len());
    buf.truncate(used);
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// # Safety
/// When non-null, `raw` must be a valid CoreFoundation object pointer.
unsafe fn cf_bool_to_rust(raw: CFTypeRef) -> Option<bool> {
    // SAFETY: Caller guarantees `raw` is null or a valid CF object; type ID is checked before cast.
    if !unsafe { cf_type_matches(raw, ffi::CFBooleanGetTypeID()) } {
        return None;
    }
    // SAFETY: `raw` was just verified to be a `CFBooleanRef`.
    Some(unsafe { ffi::CFBooleanGetValue(raw.cast()) } != 0)
}

/// # Safety
/// When non-null, `raw` must be a valid CoreFoundation object pointer.
unsafe fn cf_i32_to_rust(raw: CFTypeRef) -> Option<i32> {
    // SAFETY: Caller guarantees `raw` is null or a valid CF object; type ID is checked before cast.
    if !unsafe { cf_type_matches(raw, ffi::CFNumberGetTypeID()) } {
        return None;
    }
    let mut value: i32 = 0;
    // SAFETY: `raw` is a verified `CFNumberRef`; `&mut value` matches `kCFNumberSInt32Type` (`i32`).
    let ok = unsafe {
        ffi::CFNumberGetValue(
            raw.cast(),
            ffi::kCFNumberSInt32Type,
            (&mut value as *mut i32).cast::<c_void>(),
        )
    };
    (ok != 0).then_some(value)
}

/// # Safety
/// When non-null, `raw` must be a valid CoreFoundation object pointer.
unsafe fn cf_i64_to_rust(raw: CFTypeRef) -> Option<i64> {
    // SAFETY: Caller guarantees `raw` is null or a valid CF object; type ID is checked before cast.
    if !unsafe { cf_type_matches(raw, ffi::CFNumberGetTypeID()) } {
        return None;
    }
    let mut value: i64 = 0;
    // SAFETY: `raw` is a verified `CFNumberRef`; `&mut value` matches `kCFNumberSInt64Type` (`i64`).
    let ok = unsafe {
        ffi::CFNumberGetValue(
            raw.cast(),
            ffi::kCFNumberSInt64Type,
            (&mut value as *mut i64).cast::<c_void>(),
        )
    };
    (ok != 0).then_some(value)
}

/// # Safety
/// When non-null, `raw` must be a valid CoreFoundation object pointer.
unsafe fn cf_f64_to_rust(raw: CFTypeRef) -> Option<f64> {
    // SAFETY: Caller guarantees `raw` is null or a valid CF object; type ID is checked before cast.
    if !unsafe { cf_type_matches(raw, ffi::CFNumberGetTypeID()) } {
        return None;
    }
    let mut value: f64 = 0.0;
    // SAFETY: `raw` is a verified `CFNumberRef`; `&mut value` matches `kCFNumberFloat64Type` (`f64`).
    let ok = unsafe {
        ffi::CFNumberGetValue(
            raw.cast(),
            ffi::kCFNumberFloat64Type,
            (&mut value as *mut f64).cast::<c_void>(),
        )
    };
    (ok != 0 && value.is_finite()).then_some(value)
}

/// Project a non-secure `AXValue` (`CFString`, `CFBoolean`, or `CFNumber`) into a string using
/// only symbols inside the closed allowlist.
///
/// # Safety
/// When non-null, `raw` must be a valid CoreFoundation object pointer.
unsafe fn cf_value_to_string(raw: CFTypeRef) -> Option<String> {
    if raw.is_null() {
        return None;
    }
    // SAFETY: `raw` is non-null and valid per caller contract; each branch checks `CFTypeID` first.
    if let Some(s) = unsafe { cf_string_to_rust(raw) } {
        return Some(s);
    }
    // SAFETY: Same valid `raw` pointer; `cf_bool_to_rust` checks `CFBooleanGetTypeID()`.
    if let Some(b) = unsafe { cf_bool_to_rust(raw) } {
        return Some(if b { "true" } else { "false" }.to_owned());
    }
    // SAFETY: Same valid `raw` pointer; `cf_i64_to_rust` returns `None` if fractional/lossy,
    // allowing `cf_f64_to_rust` to preserve slider decimals without adding new CFNumber symbols.
    if let Some(n) = unsafe { cf_i64_to_rust(raw) } {
        return Some(n.to_string());
    }
    // SAFETY: Same valid `raw` pointer; `cf_f64_to_rust` checks `CFNumberGetTypeID()` and finiteness.
    if let Some(f) = unsafe { cf_f64_to_rust(raw) } {
        return Some(f.to_string());
    }
    None
}

/// # Safety
/// When non-null, `raw` must be a valid CoreFoundation object pointer.
unsafe fn ax_value_point(raw: CFTypeRef) -> Option<CGPoint> {
    // SAFETY: Caller guarantees `raw` is null or a valid CF object; type ID is checked before cast.
    if !unsafe { cf_type_matches(raw, ffi::AXValueGetTypeID()) } {
        return None;
    }
    let val: AXValueRef = raw.cast();
    // SAFETY: `val` was verified to be an `AXValueRef`.
    if unsafe { ffi::AXValueGetType(val) } != ffi::kAXValueTypeCGPoint {
        return None;
    }
    let mut point = CGPoint::default();
    // SAFETY: `val` has type `kAXValueTypeCGPoint`; `&mut point` has matching `#[repr(C)] CGPoint` layout.
    let ok = unsafe {
        ffi::AXValueGetValue(
            val,
            ffi::kAXValueTypeCGPoint,
            (&mut point as *mut CGPoint).cast::<c_void>(),
        )
    };
    (ok != 0 && point.x.is_finite() && point.y.is_finite()).then_some(point)
}

/// # Safety
/// When non-null, `raw` must be a valid CoreFoundation object pointer.
unsafe fn ax_value_size(raw: CFTypeRef) -> Option<CGSize> {
    // SAFETY: Caller guarantees `raw` is null or a valid CF object; type ID is checked before cast.
    if !unsafe { cf_type_matches(raw, ffi::AXValueGetTypeID()) } {
        return None;
    }
    let val: AXValueRef = raw.cast();
    // SAFETY: `val` was verified to be an `AXValueRef`.
    if unsafe { ffi::AXValueGetType(val) } != ffi::kAXValueTypeCGSize {
        return None;
    }
    let mut size = CGSize::default();
    // SAFETY: `val` has type `kAXValueTypeCGSize`; `&mut size` has matching `#[repr(C)] CGSize` layout.
    let ok = unsafe {
        ffi::AXValueGetValue(
            val,
            ffi::kAXValueTypeCGSize,
            (&mut size as *mut CGSize).cast::<c_void>(),
        )
    };
    (ok != 0 && size.width.is_finite() && size.height.is_finite()).then_some(size)
}

fn is_ax_trusted_now() -> bool {
    // SAFETY: `AXIsProcessTrusted` takes no arguments and queries current process TCC status.
    unsafe { ffi::AXIsProcessTrusted() != 0 }
}

/// Map AX read errors with macOS `-25204` trust disambiguation (read path only).
fn map_ax_read_error(err: AXError) -> AccessibilityError {
    match err {
        ffi::kAXErrorAPIDisabled => AccessibilityError::NotTrusted,
        ffi::kAXErrorCannotComplete => {
            if !is_ax_trusted_now() {
                AccessibilityError::NotTrusted
            } else {
                AccessibilityError::CannotComplete
            }
        }
        ffi::kAXErrorInvalidUIElement => AccessibilityError::InvalidElement,
        _ => AccessibilityError::Unavailable,
    }
}

/// Map an AX write return code (`AXUIElementPerformAction` / `AXUIElementSetAttributeValue`).
///
/// Any non-zero `AXError` (including `-25204` and `-25211`) is preserved verbatim as
/// [`AccessibilityError::WriteFailed`] so post-`sent` writes are never downgraded to
/// `NotTrusted` or `NotCommitted`.
pub(crate) const fn map_ax_write_status(err: AXError) -> Result<(), AccessibilityError> {
    if err == ffi::kAXErrorSuccess {
        Ok(())
    } else {
        Err(AccessibilityError::WriteFailed { raw_ax_error: err })
    }
}

fn require_ax_trusted() -> Result<(), AccessibilityError> {
    if is_ax_trusted_now() {
        Ok(())
    } else {
        Err(AccessibilityError::NotTrusted)
    }
}

fn read_single_ax_attr(
    element: AXUIElementRef,
    attr_name: &str,
) -> Result<Option<CfOwned>, AccessibilityError> {
    let key = cf_string_new(attr_name)?;
    let mut out: CFTypeRef = ptr::null();
    // SAFETY: `element` is a live retained `AXUIElementRef` owned by `WorkerState`, `key` is a
    // valid `CFStringRef`, and `&mut out` receives a +1 owned `CFTypeRef` on `kAXErrorSuccess`.
    let err = unsafe { ffi::AXUIElementCopyAttributeValue(element, key.as_ptr().cast(), &mut out) };
    match err {
        // SAFETY: On `kAXErrorSuccess`, `out` is null or a +1 owned CF object from Copy rule.
        ffi::kAXErrorSuccess => Ok(unsafe { CfOwned::from_owned(out) }),
        ffi::kAXErrorNoValue | ffi::kAXErrorAttributeUnsupported => Ok(None),
        other => Err(map_ax_read_error(other)),
    }
}

fn read_multiple_ax_attrs(
    element: AXUIElementRef,
    attr_names: &[&str],
) -> Result<Vec<Option<CfOwned>>, AccessibilityError> {
    let mut keys = Vec::with_capacity(attr_names.len());
    for name in attr_names {
        keys.push(cf_string_new(name)?);
    }
    let key_ptrs: Vec<*const c_void> = keys.iter().map(|k| k.as_ptr()).collect();
    let count = CFIndex::try_from(key_ptrs.len()).map_err(|_| AccessibilityError::InvalidInput)?;
    // SAFETY: `key_ptrs` contains `count` valid `CFStringRef` pointers that remain alive across
    // `CFArrayCreate`; `kCFTypeArrayCallBacks` retains each element; returned array is +1 owned.
    let arr_raw = unsafe {
        ffi::CFArrayCreate(
            ffi::default_allocator(),
            key_ptrs.as_ptr(),
            count,
            &raw const ffi::kCFTypeArrayCallBacks,
        )
    };
    // SAFETY: `arr_raw` is null or a +1 owned `CFArrayRef` from Create rule.
    let arr =
        unsafe { CfOwned::from_owned(arr_raw.cast()) }.ok_or(AccessibilityError::Unavailable)?;

    let mut values_raw: CFArrayRef = ptr::null();
    // SAFETY: `element` is a live `AXUIElementRef`, `arr` is a valid `CFArrayRef` of `CFStringRef`,
    // and `&mut values_raw` receives a +1 owned `CFArrayRef` on `kAXErrorSuccess`.
    let err = unsafe {
        ffi::AXUIElementCopyMultipleAttributeValues(
            element,
            arr.as_ptr().cast(),
            0,
            &mut values_raw,
        )
    };
    if err != ffi::kAXErrorSuccess {
        return Err(map_ax_read_error(err));
    }
    // SAFETY: On `kAXErrorSuccess`, `values_raw` is null or a +1 owned `CFArrayRef`.
    let values =
        unsafe { CfOwned::from_owned(values_raw.cast()) }.ok_or(AccessibilityError::Unavailable)?;
    // SAFETY: `values` is a live `CfOwned`; type ID checked before calling `CFArray*`.
    if !unsafe { cf_type_matches(values.as_ptr(), ffi::CFArrayGetTypeID()) } {
        return Err(AccessibilityError::Unavailable);
    }
    // SAFETY: `values` was verified to have `CFArrayGetTypeID()`.
    let n = unsafe { ffi::CFArrayGetCount(values.as_ptr().cast()) };
    if n < 0 || usize::try_from(n).ok() != Some(attr_names.len()) {
        return Err(AccessibilityError::Unavailable);
    }
    let mut result = Vec::with_capacity(attr_names.len());
    for i in 0..n {
        // SAFETY: `0 <= i < n` is in bounds for the verified `CFArrayRef`.
        let item = unsafe { ffi::CFArrayGetValueAtIndex(values.as_ptr().cast(), i) };
        // AXUIElementCopyMultipleAttributeValues returns kAXValueAXErrorType placeholders for
        // missing/unsupported individual attributes; downstream type checks treat them as None.
        // SAFETY: `item` is a borrowed CF element from `values` valid while `values` is alive.
        let retained = unsafe { CfOwned::retain(item) };
        result.push(retained);
    }
    Ok(result)
}

fn ax_element_pid(element: AXUIElementRef) -> Result<i32, AccessibilityError> {
    let mut pid: libc::pid_t = 0;
    // SAFETY: `element` is a live retained `AXUIElementRef` and `&mut pid` is valid writable memory.
    let err = unsafe { ffi::AXUIElementGetPid(element, &mut pid) };
    if err != ffi::kAXErrorSuccess {
        return Err(map_ax_read_error(err));
    }
    Ok(pid)
}

fn display_id_for_point(point: CGPoint) -> Option<u32> {
    let mut display: CGDirectDisplayID = 0;
    let mut count: u32 = 0;
    // SAFETY: `max_displays = 1` matches the single-element `&mut display` out-parameter.
    let rc = unsafe { ffi::CGGetDisplaysWithPoint(point, 1, &mut display, &mut count) };
    (rc == 0 && count >= 1).then_some(display)
}

fn read_pid_path(pid: i32) -> Option<String> {
    if pid <= 0 {
        return None;
    }
    let mut buf = vec![0u8; ffi::PROC_PIDPATHINFO_MAXSIZE];
    let buf_len = u32::try_from(buf.len()).ok()?;
    // SAFETY: `buf.as_mut_ptr()` points to `buf_len` writable bytes (`PROC_PIDPATHINFO_MAXSIZE`).
    let rc = unsafe { ffi::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), buf_len) };
    if rc <= 0 {
        return None;
    }
    let used = usize::try_from(rc).ok()?.min(buf.len());
    buf.truncate(used);
    String::from_utf8(buf).ok()
}

fn read_signing_info_for_code(
    code: SecCodeRef,
    pid: i32,
) -> Result<CodeSigningIdentity, AccessibilityError> {
    let mut info_raw: CFDictionaryRef = ptr::null();
    // SAFETY: `code` is a live retained `SecCodeRef`; `&mut info_raw` receives a +1 owned
    // `CFDictionaryRef` on `errSecSuccess`.
    let status = unsafe {
        ffi::SecCodeCopySigningInformation(code, ffi::kSecCSSigningInformation, &mut info_raw)
    };
    let executable_path = read_pid_path(pid);
    if status != ffi::errSecSuccess {
        return Ok(CodeSigningIdentity {
            pid,
            executable_path,
            signing_identifier: None,
            team_identifier: None,
            signing_verified: false,
        });
    }
    // SAFETY: On `errSecSuccess`, `info_raw` is null or a +1 owned `CFDictionaryRef`.
    let info =
        unsafe { CfOwned::from_owned(info_raw.cast()) }.ok_or(AccessibilityError::Unavailable)?;
    // SAFETY: `info` is live; type ID checked before `CFDictionaryGetValue`.
    if !unsafe { cf_type_matches(info.as_ptr(), ffi::CFDictionaryGetTypeID()) } {
        return Err(AccessibilityError::Unavailable);
    }
    // SAFETY: `info` is a verified `CFDictionaryRef` and `kSecCodeInfoIdentifier` is a static
    // Security.framework `CFStringRef` constant; returned value is borrowed while `info` lives.
    let signing_identifier = unsafe {
        let val =
            ffi::CFDictionaryGetValue(info.as_ptr().cast(), ffi::kSecCodeInfoIdentifier.cast());
        cf_string_to_rust(val)
    };
    // SAFETY: Same verified `info` dictionary and static `kSecCodeInfoTeamIdentifier` constant.
    let team_identifier = unsafe {
        let val =
            ffi::CFDictionaryGetValue(info.as_ptr().cast(), ffi::kSecCodeInfoTeamIdentifier.cast());
        cf_string_to_rust(val)
    };
    Ok(CodeSigningIdentity {
        pid,
        executable_path,
        signing_identifier,
        team_identifier,
        signing_verified: true,
    })
}

fn read_self_code_identity() -> Result<CodeSigningIdentity, AccessibilityError> {
    let pid = i32::try_from(std::process::id()).map_err(|_| AccessibilityError::Unavailable)?;
    let mut code_raw: SecCodeRef = ptr::null();
    // SAFETY: `&mut code_raw` receives a +1 owned `SecCodeRef` for the current process on success.
    let status = unsafe { ffi::SecCodeCopySelf(ffi::kSecCSDefaultFlags, &mut code_raw) };
    if status != ffi::errSecSuccess {
        return Ok(CodeSigningIdentity {
            pid,
            executable_path: read_pid_path(pid),
            signing_identifier: None,
            team_identifier: None,
            signing_verified: false,
        });
    }
    // SAFETY: On `errSecSuccess`, `code_raw` is null or a +1 owned `SecCodeRef`.
    let code =
        unsafe { CfOwned::from_owned(code_raw.cast()) }.ok_or(AccessibilityError::Unavailable)?;
    read_signing_info_for_code(code.as_ptr().cast(), pid)
}

fn read_process_code_identity(pid: i32) -> Result<CodeSigningIdentity, AccessibilityError> {
    if pid <= 0 {
        return Err(AccessibilityError::InvalidInput);
    }
    // SAFETY: `&pid` points to a valid `i32` matching `kCFNumberSInt32Type`; returned `CFNumberRef`
    // is +1 owned.
    let pid_num_raw: CFNumberRef = unsafe {
        ffi::CFNumberCreate(
            ffi::default_allocator(),
            ffi::kCFNumberSInt32Type,
            (&pid as *const i32).cast::<c_void>(),
        )
    };
    // SAFETY: `pid_num_raw` is null or a +1 owned `CFNumberRef`.
    let pid_num = unsafe { CfOwned::from_owned(pid_num_raw.cast()) }
        .ok_or(AccessibilityError::Unavailable)?;
    // SAFETY: `kSecGuestAttributePid` is a static immutable Security.framework `CFStringRef`.
    let keys = [unsafe { ffi::kSecGuestAttributePid }.cast::<c_void>()];
    let vals = [pid_num.as_ptr()];
    // SAFETY: `keys` and `vals` each contain 1 valid CF pointer alive across `CFDictionaryCreate`;
    // standard CFType callbacks retain both; returned dictionary is +1 owned.
    let attrs_raw = unsafe {
        ffi::CFDictionaryCreate(
            ffi::default_allocator(),
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            &raw const ffi::kCFTypeDictionaryKeyCallBacks,
            &raw const ffi::kCFTypeDictionaryValueCallBacks,
        )
    };
    // SAFETY: `attrs_raw` is null or a +1 owned `CFDictionaryRef`.
    let attrs =
        unsafe { CfOwned::from_owned(attrs_raw.cast()) }.ok_or(AccessibilityError::Unavailable)?;
    let mut guest_raw: SecCodeRef = ptr::null();
    // SAFETY: NULL host requests the system kernel host, `attrs` is a valid `CFDictionaryRef`,
    // and `&mut guest_raw` receives a +1 owned `SecCodeRef` on `errSecSuccess`.
    let status = unsafe {
        ffi::SecCodeCopyGuestWithAttributes(
            ptr::null(),
            attrs.as_ptr().cast(),
            ffi::kSecCSDefaultFlags,
            &mut guest_raw,
        )
    };
    if status != ffi::errSecSuccess {
        return Ok(CodeSigningIdentity {
            pid,
            executable_path: read_pid_path(pid),
            signing_identifier: None,
            team_identifier: None,
            signing_verified: false,
        });
    }
    // SAFETY: On `errSecSuccess`, `guest_raw` is null or a +1 owned `SecCodeRef`.
    let guest =
        unsafe { CfOwned::from_owned(guest_raw.cast()) }.ok_or(AccessibilityError::Unavailable)?;
    read_signing_info_for_code(guest.as_ptr().cast(), pid)
}

fn read_session_state_now() -> Result<OsSessionState, AccessibilityError> {
    // SAFETY: `CGSessionCopyCurrentDictionary` takes no parameters and returns NULL or a +1 owned
    // `CFDictionaryRef`.
    let dict_raw = unsafe { ffi::CGSessionCopyCurrentDictionary() };
    // SAFETY: `dict_raw` is null or +1 owned from Copy rule.
    let Some(dict) = (unsafe { CfOwned::from_owned(dict_raw.cast()) }) else {
        return Ok(OsSessionState::Terminated);
    };
    // SAFETY: `dict` is live; type ID checked before `CFDictionaryGetValue`.
    if !unsafe { cf_type_matches(dict.as_ptr(), ffi::CFDictionaryGetTypeID()) } {
        return Ok(OsSessionState::Terminated);
    }
    let on_console_key = cf_string_new(SESSION_KEY_ON_CONSOLE)?;
    let locked_key = cf_string_new(SESSION_KEY_SCREEN_LOCKED)?;
    // SAFETY: `dict` is a verified `CFDictionaryRef` and `on_console_key` is a valid `CFStringRef`.
    let on_console = unsafe {
        let raw = ffi::CFDictionaryGetValue(dict.as_ptr().cast(), on_console_key.as_ptr());
        cf_bool_to_rust(raw).unwrap_or(false)
    };
    // SAFETY: `dict` is a verified `CFDictionaryRef` and `locked_key` is a valid `CFStringRef`.
    let screen_locked = unsafe {
        let raw = ffi::CFDictionaryGetValue(dict.as_ptr().cast(), locked_key.as_ptr());
        cf_bool_to_rust(raw).unwrap_or(false)
    };
    Ok(crate::classify_session_flags(
        true,
        on_console,
        screen_locked,
    ))
}

fn read_clock_ns(clock_id: libc::clockid_t) -> Result<i128, AccessibilityError> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `&mut ts` is valid writable `libc::timespec` memory for `clock_gettime`.
    let rc = unsafe { libc::clock_gettime(clock_id, &mut ts) };
    if rc != 0 || ts.tv_sec < 0 || !(0..1_000_000_000).contains(&ts.tv_nsec) {
        return Err(AccessibilityError::Unavailable);
    }
    Ok(i128::from(ts.tv_sec) * 1_000_000_000_i128 + i128::from(ts.tv_nsec))
}

/// Read unadjusted `(CLOCK_UPTIME_RAW, CLOCK_MONOTONIC_RAW)` pair (`spec revision R491`).
///
/// `CLOCK_UPTIME_RAW` is sampled immediately before `CLOCK_MONOTONIC_RAW` so inter-call latency
/// never introduces a negative jitter in `monotonic_raw_ns - uptime_raw_ns`.
fn read_sleep_clocks_now() -> Result<SleepClockSample, AccessibilityError> {
    let uptime_raw_ns = read_clock_ns(libc::CLOCK_UPTIME_RAW)?;
    let monotonic_raw_ns = read_clock_ns(libc::CLOCK_MONOTONIC_RAW)?;
    Ok(SleepClockSample {
        monotonic_raw_ns,
        uptime_raw_ns,
    })
}

fn read_hardware_idle_seconds_now() -> Result<f64, AccessibilityError> {
    let events = [
        ffi::kCGEventLeftMouseDown,
        ffi::kCGEventRightMouseDown,
        ffi::kCGEventOtherMouseDown,
        ffi::kCGEventKeyDown,
    ];
    let mut min_secs = f64::INFINITY;
    for ev in events {
        // SAFETY: Pure value-argument CoreGraphics query against `kCGEventSourceStateHIDSystemState`.
        let secs = unsafe {
            ffi::CGEventSourceSecondsSinceLastEventType(ffi::kCGEventSourceStateHIDSystemState, ev)
        };
        if secs.is_finite() && secs >= 0.0 && secs < min_secs {
            min_secs = secs;
        }
    }
    if min_secs.is_finite() {
        Ok(min_secs)
    } else {
        Err(AccessibilityError::Unavailable)
    }
}

fn list_on_screen_layer0_windows_now() -> Result<Vec<OnScreenWindowOwner>, AccessibilityError> {
    // SAFETY: Value-only CoreGraphics query; returns NULL or a +1 owned `CFArrayRef`.
    let arr_raw = unsafe {
        ffi::CGWindowListCopyWindowInfo(
            ffi::kCGWindowListOptionOnScreenOnly | ffi::kCGWindowListExcludeDesktopElements,
            ffi::kCGNullWindowID,
        )
    };
    // SAFETY: `arr_raw` is null or +1 owned from Copy rule.
    let arr =
        unsafe { CfOwned::from_owned(arr_raw.cast()) }.ok_or(AccessibilityError::Unavailable)?;
    // SAFETY: `arr` is live; type ID verified before `CFArray*`.
    if !unsafe { cf_type_matches(arr.as_ptr(), ffi::CFArrayGetTypeID()) } {
        return Err(AccessibilityError::Unavailable);
    }
    // SAFETY: `arr` was verified to have `CFArrayGetTypeID()`.
    let count = unsafe { ffi::CFArrayGetCount(arr.as_ptr().cast()) };
    if count < 0 {
        return Err(AccessibilityError::Unavailable);
    }
    let mut owners = Vec::new();
    for i in 0..count {
        // SAFETY: `0 <= i < count` is within `arr` bounds; returned pointer is borrowed while `arr` lives.
        let entry = unsafe { ffi::CFArrayGetValueAtIndex(arr.as_ptr().cast(), i) };
        // SAFETY: `entry` is null or a valid CF element inside `arr`; type ID checked before dictionary access.
        if !unsafe { cf_type_matches(entry, ffi::CFDictionaryGetTypeID()) } {
            continue;
        }
        // SAFETY: `entry` is a verified `CFDictionaryRef` and `kCGWindowLayer` is a static `CFStringRef`.
        let layer = unsafe {
            let raw = ffi::CFDictionaryGetValue(entry.cast(), ffi::kCGWindowLayer.cast());
            cf_i32_to_rust(raw).or_else(|| cf_i64_to_rust(raw).and_then(|v| i32::try_from(v).ok()))
        };
        if layer != Some(0) {
            continue;
        }
        // SAFETY: Same verified `entry` dictionary and static `kCGWindowOwnerPID` key.
        let pid = unsafe {
            let raw = ffi::CFDictionaryGetValue(entry.cast(), ffi::kCGWindowOwnerPID.cast());
            cf_i32_to_rust(raw).or_else(|| cf_i64_to_rust(raw).and_then(|v| i32::try_from(v).ok()))
        };
        let Some(pid) = pid.filter(|p| *p > 0) else {
            continue;
        };
        // SAFETY: Same verified `entry` dictionary and static `kCGWindowOwnerName` key.
        let owner_name = unsafe {
            let raw = ffi::CFDictionaryGetValue(entry.cast(), ffi::kCGWindowOwnerName.cast());
            cf_string_to_rust(raw).unwrap_or_default()
        };
        owners.push(OnScreenWindowOwner { pid, owner_name });
    }
    Ok(owners)
}

fn request_accessibility_permission_now() -> Result<bool, AccessibilityError> {
    // SAFETY: `kAXTrustedCheckOptionPrompt` and `kCFBooleanTrue` are static immutable framework constants.
    let keys = [unsafe { ffi::kAXTrustedCheckOptionPrompt }.cast::<c_void>()];
    // SAFETY: `kCFBooleanTrue` is a static immutable CoreFoundation `CFBooleanRef`.
    let vals = [unsafe { ffi::kCFBooleanTrue }.cast::<c_void>()];
    // SAFETY: `keys` and `vals` each contain 1 valid CF pointer; standard CFType callbacks retain them.
    let dict_raw = unsafe {
        ffi::CFDictionaryCreate(
            ffi::default_allocator(),
            keys.as_ptr(),
            vals.as_ptr(),
            1,
            &raw const ffi::kCFTypeDictionaryKeyCallBacks,
            &raw const ffi::kCFTypeDictionaryValueCallBacks,
        )
    };
    // SAFETY: `dict_raw` is null or a +1 owned `CFDictionaryRef`.
    let dict =
        unsafe { CfOwned::from_owned(dict_raw.cast()) }.ok_or(AccessibilityError::Unavailable)?;
    // SAFETY: `dict` is a valid `CFDictionaryRef` alive across `AXIsProcessTrustedWithOptions`.
    Ok(unsafe { ffi::AXIsProcessTrustedWithOptions(dict.as_ptr().cast()) != 0 })
}

struct WorkerState {
    next_window_id: u64,
    next_element_id: u64,
    windows: HashMap<u64, CfOwned>,
    elements: HashMap<u64, CfOwned>,
}

impl WorkerState {
    fn new() -> Self {
        Self {
            next_window_id: 1,
            next_element_id: 1,
            windows: HashMap::new(),
            elements: HashMap::new(),
        }
    }

    fn intern_window(&mut self, element: CfOwned) -> Result<WindowHandle, AccessibilityError> {
        for (&id, existing) in &self.windows {
            // SAFETY: Both `existing` and `element` are live `CfOwned` objects on the worker thread.
            if unsafe { ffi::CFEqual(existing.as_ptr(), element.as_ptr()) != 0 } {
                return Ok(WindowHandle(id));
            }
        }
        if self.windows.len() >= MAX_HANDLES_PER_TABLE {
            return Err(AccessibilityError::Unavailable);
        }
        let id = self.next_window_id;
        self.next_window_id = self
            .next_window_id
            .checked_add(1)
            .ok_or(AccessibilityError::Unavailable)?;
        self.windows.insert(id, element);
        Ok(WindowHandle(id))
    }

    fn insert_element(&mut self, element: CfOwned) -> Result<ElementHandle, AccessibilityError> {
        if self.elements.len() >= MAX_HANDLES_PER_TABLE {
            return Err(AccessibilityError::Unavailable);
        }
        let id = self.next_element_id;
        self.next_element_id = self
            .next_element_id
            .checked_add(1)
            .ok_or(AccessibilityError::Unavailable)?;
        self.elements.insert(id, element);
        Ok(ElementHandle(id))
    }

    fn rollback_elements(&mut self, allocated: Vec<ElementHandle>) {
        for h in allocated {
            self.elements.remove(&h.0);
        }
    }

    fn list_application_windows(
        &mut self,
        pid: i32,
        action_priority_depth: &AtomicUsize,
    ) -> Result<Vec<AxWindowSnapshot>, AccessibilityError> {
        require_ax_trusted()?;
        if pid <= 0 {
            return Err(AccessibilityError::InvalidInput);
        }
        if action_priority_depth.load(Ordering::Acquire) > 0 {
            return Err(AccessibilityError::YieldedForAction);
        }
        // SAFETY: `pid > 0`; `AXUIElementCreateApplication` returns NULL or a +1 owned `AXUIElementRef`.
        let app_raw = unsafe { ffi::AXUIElementCreateApplication(pid) };
        // SAFETY: `app_raw` is null or +1 owned from Create rule.
        let app = unsafe { CfOwned::from_owned(app_raw.cast()) }
            .ok_or(AccessibilityError::Unavailable)?;
        let Some(windows_cf) = read_single_ax_attr(app.as_ptr().cast(), AX_ATTR_WINDOWS)? else {
            return Ok(Vec::new());
        };
        // SAFETY: `windows_cf` is live; type ID verified before `CFArray*`.
        if !unsafe { cf_type_matches(windows_cf.as_ptr(), ffi::CFArrayGetTypeID()) } {
            return Ok(Vec::new());
        }
        // SAFETY: `windows_cf` was verified to have `CFArrayGetTypeID()`.
        let count = unsafe { ffi::CFArrayGetCount(windows_cf.as_ptr().cast()) };
        if count <= 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for i in 0..count {
            if action_priority_depth.load(Ordering::Acquire) > 0 {
                return Err(AccessibilityError::YieldedForAction);
            }
            // SAFETY: `0 <= i < count` is within `windows_cf` bounds.
            let item = unsafe { ffi::CFArrayGetValueAtIndex(windows_cf.as_ptr().cast(), i) };
            // SAFETY: `item` is a borrowed CF object in `windows_cf`; verify `AXUIElementGetTypeID`.
            if !unsafe { cf_type_matches(item, ffi::AXUIElementGetTypeID()) } {
                continue;
            }
            // SAFETY: `item` is a verified live `AXUIElementRef`; retain for storage in `WorkerState`.
            let Some(win_owned) = (unsafe { CfOwned::retain(item) }) else {
                continue;
            };
            let attrs = read_multiple_ax_attrs(
                win_owned.as_ptr().cast(),
                &[
                    AX_ATTR_MINIMIZED,
                    AX_ATTR_SUBROLE,
                    AX_ATTR_TITLE,
                    AX_ATTR_POSITION,
                    AX_ATTR_SIZE,
                ],
            )?;
            // SAFETY: Each `v` in `attrs` is a live `CfOwned`; helpers verify `CFTypeID` before cast.
            let minimized = attrs[0]
                .as_ref()
                .and_then(|v| unsafe { cf_bool_to_rust(v.as_ptr()) })
                .unwrap_or(false);
            let subrole = attrs[1]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `cf_string_to_rust` verifies `CFStringGetTypeID`.
                .and_then(|v| unsafe { cf_string_to_rust(v.as_ptr()) });
            let title = attrs[2]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `cf_string_to_rust` verifies `CFStringGetTypeID`.
                .and_then(|v| unsafe { cf_string_to_rust(v.as_ptr()) })
                .unwrap_or_default();
            let pos = attrs[3]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `ax_value_point` verifies `AXValue` + `CGPoint`.
                .and_then(|v| unsafe { ax_value_point(v.as_ptr()) })
                .unwrap_or_default();
            let size = attrs[4]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `ax_value_size` verifies `AXValue` + `CGSize`.
                .and_then(|v| unsafe { ax_value_size(v.as_ptr()) })
                .unwrap_or_default();
            let display_id = display_id_for_point(pos);
            let handle = self.intern_window(win_owned)?;
            out.push(AxWindowSnapshot {
                handle,
                pid,
                subrole,
                title,
                minimized,
                x: pos.x,
                y: pos.y,
                width: size.width,
                height: size.height,
                display_id,
            });
        }
        Ok(out)
    }

    fn revalidate_window(
        &self,
        handle: WindowHandle,
        expected_pid: i32,
    ) -> Result<AxWindowMetadata, AccessibilityError> {
        require_ax_trusted()?;
        let win = self
            .windows
            .get(&handle.0)
            .ok_or(AccessibilityError::InvalidElement)?;
        let actual_pid = ax_element_pid(win.as_ptr().cast())?;
        if actual_pid != expected_pid {
            return Err(AccessibilityError::InvalidElement);
        }
        // SAFETY: `expected_pid == actual_pid > 0`; returns NULL or +1 owned `AXUIElementRef`.
        let app_raw = unsafe { ffi::AXUIElementCreateApplication(expected_pid) };
        // SAFETY: `app_raw` is null or +1 owned from Create rule.
        let app = unsafe { CfOwned::from_owned(app_raw.cast()) }
            .ok_or(AccessibilityError::Unavailable)?;
        let windows_cf = read_single_ax_attr(app.as_ptr().cast(), AX_ATTR_WINDOWS)?
            .ok_or(AccessibilityError::InvalidElement)?;
        // SAFETY: `windows_cf` is live; type ID verified before `CFArray*`.
        if !unsafe { cf_type_matches(windows_cf.as_ptr(), ffi::CFArrayGetTypeID()) } {
            return Err(AccessibilityError::InvalidElement);
        }
        // SAFETY: `windows_cf` was verified to have `CFArrayGetTypeID()`.
        let count = unsafe { ffi::CFArrayGetCount(windows_cf.as_ptr().cast()) };
        let mut found = false;
        for i in 0..count {
            // SAFETY: `0 <= i < count` is within `windows_cf` bounds.
            let item = unsafe { ffi::CFArrayGetValueAtIndex(windows_cf.as_ptr().cast(), i) };
            // SAFETY: Both `item` (non-null) and `win` are live CF objects on the worker thread.
            if !item.is_null() && unsafe { ffi::CFEqual(item, win.as_ptr()) != 0 } {
                found = true;
                break;
            }
        }
        if !found {
            return Err(AccessibilityError::InvalidElement);
        }
        let attrs = read_multiple_ax_attrs(
            win.as_ptr().cast(),
            &[
                AX_ATTR_TITLE,
                AX_ATTR_POSITION,
                AX_ATTR_SIZE,
                AX_ATTR_MINIMIZED,
            ],
        )?;
        let minimized = attrs[3]
            .as_ref()
            // SAFETY: `v` is a live `CfOwned`; `cf_bool_to_rust` checks `CFBooleanGetTypeID`.
            .and_then(|v| unsafe { cf_bool_to_rust(v.as_ptr()) })
            .unwrap_or(false);
        if minimized {
            return Err(AccessibilityError::InvalidElement);
        }
        let title = attrs[0]
            .as_ref()
            // SAFETY: `v` is a live `CfOwned`; `cf_string_to_rust` checks `CFStringGetTypeID`.
            .and_then(|v| unsafe { cf_string_to_rust(v.as_ptr()) })
            .unwrap_or_default();
        let pos = attrs[1]
            .as_ref()
            // SAFETY: `v` is a live `CfOwned`; `ax_value_point` checks `AXValue` + `CGPoint`.
            .and_then(|v| unsafe { ax_value_point(v.as_ptr()) })
            .ok_or(AccessibilityError::InvalidElement)?;
        let size = attrs[2]
            .as_ref()
            // SAFETY: `v` is a live `CfOwned`; `ax_value_size` checks `AXValue` + `CGSize`.
            .and_then(|v| unsafe { ax_value_size(v.as_ptr()) })
            .ok_or(AccessibilityError::InvalidElement)?;
        let display_id = display_id_for_point(pos).ok_or(AccessibilityError::InvalidElement)?;
        Ok(AxWindowMetadata {
            title,
            x: pos.x,
            y: pos.y,
            width: size.width,
            height: size.height,
            display_id,
        })
    }

    fn observe_window_tree(
        &mut self,
        window: WindowHandle,
        expected_pid: i32,
        max_nodes: usize,
        max_depth: usize,
        deadline_ms: u64,
        action_priority_depth: &AtomicUsize,
    ) -> Result<AxObservedTree, AccessibilityError> {
        require_ax_trusted()?;
        if action_priority_depth.load(Ordering::Acquire) > 0 {
            return Err(AccessibilityError::YieldedForAction);
        }
        let root_ref = self
            .windows
            .get(&window.0)
            .ok_or(AccessibilityError::InvalidElement)?;
        // SAFETY: `root_ref` is a live retained `AXUIElementRef` in `self.windows`.
        let root_owned = unsafe { CfOwned::retain(root_ref.as_ptr()) }
            .ok_or(AccessibilityError::InvalidElement)?;

        let deadline = Instant::now() + Duration::from_millis(deadline_ms);
        let max_nodes = max_nodes.clamp(1, 256);

        let mut queue: VecDeque<(CfOwned, Option<u16>, usize)> = VecDeque::new();
        queue.push_back((root_owned, None, 0));

        let mut nodes = Vec::new();
        let mut allocated_handles: Vec<ElementHandle> = Vec::new();
        let mut truncated = false;

        let attr_names = [
            AX_ATTR_ROLE,
            AX_ATTR_SUBROLE,
            AX_ATTR_TITLE,
            AX_ATTR_DESCRIPTION,
            AX_ATTR_VALUE,
            AX_ATTR_ENABLED,
            AX_ATTR_FOCUSED,
            AX_ATTR_POSITION,
            AX_ATTR_SIZE,
            AX_ATTR_CHILDREN,
        ];

        while let Some((elem, parent_index, depth)) = queue.pop_front() {
            if action_priority_depth.load(Ordering::Acquire) > 0 {
                self.rollback_elements(allocated_handles);
                return Err(AccessibilityError::YieldedForAction);
            }
            if depth > 0 && Instant::now() >= deadline {
                truncated = true;
                break;
            }
            if nodes.len() >= max_nodes {
                truncated = true;
                break;
            }
            let pid = match ax_element_pid(elem.as_ptr().cast()) {
                Ok(pid) => pid,
                Err(err) => {
                    self.rollback_elements(allocated_handles);
                    return Err(err);
                }
            };
            if pid != expected_pid {
                if depth == 0 {
                    self.rollback_elements(allocated_handles);
                    return Err(AccessibilityError::InvalidElement);
                }
                truncated = true;
                continue;
            }
            let attrs = match read_multiple_ax_attrs(elem.as_ptr().cast(), &attr_names) {
                Ok(attrs) => attrs,
                Err(err) => {
                    self.rollback_elements(allocated_handles);
                    return Err(err);
                }
            };

            let role = attrs[0]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `cf_string_to_rust` checks `CFStringGetTypeID`.
                .and_then(|v| unsafe { cf_string_to_rust(v.as_ptr()) })
                .unwrap_or_default();
            let subrole = attrs[1]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `cf_string_to_rust` checks `CFStringGetTypeID`.
                .and_then(|v| unsafe { cf_string_to_rust(v.as_ptr()) });
            let title = attrs[2]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `cf_string_to_rust` checks `CFStringGetTypeID`.
                .and_then(|v| unsafe { cf_string_to_rust(v.as_ptr()) });
            let description = attrs[3]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `cf_string_to_rust` checks `CFStringGetTypeID`.
                .and_then(|v| unsafe { cf_string_to_rust(v.as_ptr()) });
            // Never project value for AXSecureTextField even inside raw observation.
            let is_secure =
                role == "AXSecureTextField" || subrole.as_deref() == Some("AXSecureTextField");
            let value = if is_secure {
                None
            } else {
                attrs[4]
                    .as_ref()
                    // SAFETY: `v` is a live `CfOwned`; `cf_value_to_string` verifies each `CFTypeID`.
                    .and_then(|v| unsafe { cf_value_to_string(v.as_ptr()) })
            };
            let enabled = attrs[5]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `cf_bool_to_rust` checks `CFBooleanGetTypeID`.
                .and_then(|v| unsafe { cf_bool_to_rust(v.as_ptr()) })
                .unwrap_or(false);
            let focused = attrs[6]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `cf_bool_to_rust` checks `CFBooleanGetTypeID`.
                .and_then(|v| unsafe { cf_bool_to_rust(v.as_ptr()) })
                .unwrap_or(false);
            let pos = attrs[7]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `ax_value_point` checks `AXValue` + `CGPoint`.
                .and_then(|v| unsafe { ax_value_point(v.as_ptr()) })
                .unwrap_or_default();
            let size = attrs[8]
                .as_ref()
                // SAFETY: `v` is a live `CfOwned`; `ax_value_size` checks `AXValue` + `CGSize`.
                .and_then(|v| unsafe { ax_value_size(v.as_ptr()) })
                .unwrap_or_default();

            let my_index = match u16::try_from(nodes.len()) {
                Ok(idx) => idx,
                Err(_) => {
                    self.rollback_elements(allocated_handles);
                    return Err(AccessibilityError::Unavailable);
                }
            };

            if let Some(children_cf) = &attrs[9]
                // SAFETY: `children_cf` is live; type ID verified before `CFArray*`.
                && unsafe { cf_type_matches(children_cf.as_ptr(), ffi::CFArrayGetTypeID()) }
            {
                // SAFETY: `children_cf` was verified to have `CFArrayGetTypeID()`.
                let child_count = unsafe { ffi::CFArrayGetCount(children_cf.as_ptr().cast()) };
                if child_count > 0 {
                    if depth >= max_depth {
                        truncated = true;
                    } else {
                        for i in 0..child_count {
                            // SAFETY: `0 <= i < child_count` is within `children_cf` bounds.
                            let child_raw = unsafe {
                                ffi::CFArrayGetValueAtIndex(children_cf.as_ptr().cast(), i)
                            };
                            // SAFETY: `child_raw` is borrowed from `children_cf`; verify `AXUIElementGetTypeID` before retaining.
                            if unsafe { cf_type_matches(child_raw, ffi::AXUIElementGetTypeID()) }
                                // SAFETY: Verified live `AXUIElementRef`; retain for BFS queue ownership.
                                && let Some(child_owned) = (unsafe { CfOwned::retain(child_raw) })
                            {
                                queue.push_back((child_owned, Some(my_index), depth + 1));
                            }
                        }
                    }
                }
            }

            let handle = match self.insert_element(elem) {
                Ok(h) => h,
                Err(err) => {
                    self.rollback_elements(allocated_handles);
                    return Err(err);
                }
            };
            allocated_handles.push(handle);
            nodes.push(AxObservedNodeRaw {
                handle,
                parent: parent_index,
                role,
                subrole,
                title,
                description,
                value,
                enabled,
                focused,
                x: pos.x,
                y: pos.y,
                width: size.width,
                height: size.height,
            });
        }

        if !queue.is_empty() {
            truncated = true;
        }
        Ok(AxObservedTree { nodes, truncated })
    }

    fn find_matching_element_index(
        &self,
        needle: ElementHandle,
        candidates: &[ElementHandle],
    ) -> Result<Option<usize>, AccessibilityError> {
        let needle_cf = self
            .elements
            .get(&needle.0)
            .ok_or(AccessibilityError::InvalidElement)?;
        for (idx, candidate) in candidates.iter().enumerate() {
            if let Some(cand_cf) = self.elements.get(&candidate.0)
                // SAFETY: Both `needle_cf` and `cand_cf` are live `CfOwned` objects on the worker thread.
                && unsafe { ffi::CFEqual(needle_cf.as_ptr(), cand_cf.as_ptr()) != 0 }
            {
                return Ok(Some(idx));
            }
        }
        Ok(None)
    }

    fn element_supports_ax_press(
        &self,
        element: ElementHandle,
    ) -> Result<bool, AccessibilityError> {
        require_ax_trusted()?;
        let elem = self
            .elements
            .get(&element.0)
            .ok_or(AccessibilityError::InvalidElement)?;
        let mut names_raw: CFArrayRef = ptr::null();
        // SAFETY: `elem` is a live retained `AXUIElementRef`; `&mut names_raw` receives a +1 owned `CFArrayRef`.
        let err = unsafe { ffi::AXUIElementCopyActionNames(elem.as_ptr().cast(), &mut names_raw) };
        if err == ffi::kAXErrorNoValue || err == ffi::kAXErrorAttributeUnsupported {
            return Ok(false);
        }
        if err != ffi::kAXErrorSuccess {
            return Err(map_ax_read_error(err));
        }
        // SAFETY: On `kAXErrorSuccess`, `names_raw` is null or +1 owned from Copy rule.
        let Some(names) = (unsafe { CfOwned::from_owned(names_raw.cast()) }) else {
            return Ok(false);
        };
        // SAFETY: `names` is live; type ID verified before `CFArray*`.
        if !unsafe { cf_type_matches(names.as_ptr(), ffi::CFArrayGetTypeID()) } {
            return Ok(false);
        }
        // SAFETY: `names` was verified to have `CFArrayGetTypeID()`.
        let count = unsafe { ffi::CFArrayGetCount(names.as_ptr().cast()) };
        for i in 0..count {
            // SAFETY: `0 <= i < count` is within `names` bounds.
            let item = unsafe { ffi::CFArrayGetValueAtIndex(names.as_ptr().cast(), i) };
            // SAFETY: `item` is a borrowed CF element; `cf_string_to_rust` verifies `CFStringGetTypeID`.
            if unsafe { cf_string_to_rust(item) }.as_deref() == Some(AX_ACTION_PRESS) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn element_supports_insert_text(
        &self,
        element: ElementHandle,
    ) -> Result<bool, AccessibilityError> {
        require_ax_trusted()?;
        let elem = self
            .elements
            .get(&element.0)
            .ok_or(AccessibilityError::InvalidElement)?;
        let key = cf_string_new(AX_WRITE_ATTR_SELECTED_TEXT)?;
        let mut settable: core_foundation_sys::base::Boolean = 0;
        // SAFETY: `elem` is a live `AXUIElementRef`, `key` is a valid `CFStringRef`, and `&mut settable` is writable.
        let err = unsafe {
            ffi::AXUIElementIsAttributeSettable(
                elem.as_ptr().cast(),
                key.as_ptr().cast(),
                &mut settable,
            )
        };
        match err {
            ffi::kAXErrorSuccess => Ok(settable != 0),
            ffi::kAXErrorNoValue | ffi::kAXErrorAttributeUnsupported => Ok(false),
            other => Err(map_ax_read_error(other)),
        }
    }

    fn recheck_element_for_action(
        &self,
        element: ElementHandle,
        window: WindowHandle,
        expected_pid: i32,
    ) -> Result<AxActionRecheck, AccessibilityError> {
        let trusted = is_ax_trusted_now();
        let session_state = read_session_state_now()?;
        let sleep_clocks = read_sleep_clocks_now()?;
        let hardware_idle_seconds = read_hardware_idle_seconds_now();
        let frontmost_pid =
            list_on_screen_layer0_windows_now().map(|owners| owners.first().map(|entry| entry.pid));

        let element_check = if !trusted {
            Err(AccessibilityError::NotTrusted)
        } else if session_state != OsSessionState::Active {
            Err(AccessibilityError::Unavailable)
        } else {
            self.recheck_live_element(element, window, expected_pid)
        };

        Ok(AxActionRecheck {
            trusted,
            session_state,
            sleep_clocks,
            hardware_idle_seconds,
            frontmost_pid,
            element: element_check,
        })
    }

    fn recheck_live_element(
        &self,
        element: ElementHandle,
        window: WindowHandle,
        expected_pid: i32,
    ) -> Result<AxElementRecheck, AccessibilityError> {
        let elem = self
            .elements
            .get(&element.0)
            .ok_or(AccessibilityError::InvalidElement)?;
        let win = self
            .windows
            .get(&window.0)
            .ok_or(AccessibilityError::InvalidElement)?;
        let elem_pid = ax_element_pid(elem.as_ptr().cast())?;
        let attrs = read_multiple_ax_attrs(
            elem.as_ptr().cast(),
            &[AX_ATTR_WINDOW, AX_ATTR_ROLE, AX_ATTR_ENABLED],
        )?;
        let belongs_to_window = attrs[0]
            .as_ref()
            // SAFETY: Both `w` and `win` are live `CfOwned` objects on the worker thread.
            .is_some_and(|w| unsafe { ffi::CFEqual(w.as_ptr(), win.as_ptr()) != 0 });
        let role = attrs[1]
            .as_ref()
            // SAFETY: `v` is a live `CfOwned`; `cf_string_to_rust` checks `CFStringGetTypeID`.
            .and_then(|v| unsafe { cf_string_to_rust(v.as_ptr()) })
            .unwrap_or_default();
        let enabled = attrs[2]
            .as_ref()
            // SAFETY: `v` is a live `CfOwned`; `cf_bool_to_rust` checks `CFBooleanGetTypeID`.
            .and_then(|v| unsafe { cf_bool_to_rust(v.as_ptr()) })
            .unwrap_or(false);
        Ok(AxElementRecheck {
            pid_matches: elem_pid == expected_pid,
            belongs_to_window,
            role,
            enabled,
        })
    }

    fn perform_ax_press(&self, element: ElementHandle) -> Result<(), AccessibilityError> {
        let Some(elem) = self.elements.get(&element.0) else {
            return Err(if is_ax_trusted_now() {
                AccessibilityError::InvalidElement
            } else {
                AccessibilityError::NotTrusted
            });
        };
        let action = cf_string_new(AX_ACTION_PRESS)?;
        // SAFETY: `elem` is a live retained `AXUIElementRef` and `action` is a valid `CFStringRef`.
        let err =
            unsafe { ffi::AXUIElementPerformAction(elem.as_ptr().cast(), action.as_ptr().cast()) };
        map_ax_write_status(err)
    }

    fn perform_insert_text(
        &self,
        element: ElementHandle,
        text: &str,
    ) -> Result<(), AccessibilityError> {
        let Some(elem) = self.elements.get(&element.0) else {
            return Err(if is_ax_trusted_now() {
                AccessibilityError::InvalidElement
            } else {
                AccessibilityError::NotTrusted
            });
        };
        let attr = cf_string_new(AX_WRITE_ATTR_SELECTED_TEXT)?;
        let value = cf_string_new(text)?;
        // SAFETY: `elem` is a live retained `AXUIElementRef`, and `attr`/`value` are valid `CFStringRef`s.
        let err = unsafe {
            ffi::AXUIElementSetAttributeValue(
                elem.as_ptr().cast(),
                attr.as_ptr().cast(),
                value.as_ptr(),
            )
        };
        map_ax_write_status(err)
    }
}

enum WorkerRequest {
    IsTrusted(mpsc::Sender<Result<bool, AccessibilityError>>),
    RequestPermission(mpsc::Sender<Result<bool, AccessibilityError>>),
    QuerySessionState(mpsc::Sender<Result<OsSessionState, AccessibilityError>>),
    ReadSleepClocks(mpsc::Sender<Result<SleepClockSample, AccessibilityError>>),
    HardwareIdleSeconds(mpsc::Sender<Result<f64, AccessibilityError>>),
    SelfCodeIdentity(mpsc::Sender<Result<CodeSigningIdentity, AccessibilityError>>),
    ProcessCodeIdentity {
        pid: i32,
        reply: mpsc::Sender<Result<CodeSigningIdentity, AccessibilityError>>,
    },
    ListOnScreenLayer0(mpsc::Sender<Result<Vec<OnScreenWindowOwner>, AccessibilityError>>),
    ListAppWindows {
        pid: i32,
        reply: mpsc::Sender<Result<Vec<AxWindowSnapshot>, AccessibilityError>>,
    },
    RevalidateWindow {
        handle: WindowHandle,
        expected_pid: i32,
        reply: mpsc::Sender<Result<AxWindowMetadata, AccessibilityError>>,
    },
    ReleaseWindow {
        handle: WindowHandle,
        reply: mpsc::Sender<()>,
    },
    ReleaseElements {
        handles: Vec<ElementHandle>,
        reply: mpsc::Sender<()>,
    },
    ClearAllHandles(mpsc::Sender<()>),
    ObserveWindowTree {
        window: WindowHandle,
        expected_pid: i32,
        max_nodes: usize,
        max_depth: usize,
        deadline_ms: u64,
        reply: mpsc::Sender<Result<AxObservedTree, AccessibilityError>>,
    },
    FindMatchingElement {
        needle: ElementHandle,
        candidates: Vec<ElementHandle>,
        reply: mpsc::Sender<Result<Option<usize>, AccessibilityError>>,
    },
    SupportsAxPress {
        element: ElementHandle,
        reply: mpsc::Sender<Result<bool, AccessibilityError>>,
    },
    SupportsInsertText {
        element: ElementHandle,
        reply: mpsc::Sender<Result<bool, AccessibilityError>>,
    },
    RecheckForAction {
        element: ElementHandle,
        window: WindowHandle,
        expected_pid: i32,
        reply: mpsc::Sender<Result<AxActionRecheck, AccessibilityError>>,
    },
    PerformAxPress {
        element: ElementHandle,
        reply: mpsc::Sender<Result<(), AccessibilityError>>,
    },
    PerformInsertText {
        element: ElementHandle,
        text: String,
        reply: mpsc::Sender<Result<(), AccessibilityError>>,
    },
    Shutdown,
}

struct PriorityQueue {
    high: VecDeque<WorkerRequest>,
    normal: VecDeque<WorkerRequest>,
    closed: bool,
}

pub(crate) struct ActionPriorityInnerGuard<'a> {
    worker: Option<&'a WorkerBridge>,
}

impl<'a> ActionPriorityInnerGuard<'a> {
    pub(crate) fn new(worker: Option<&'a WorkerBridge>) -> Self {
        if let Some(worker) = worker {
            worker.action_priority_depth.fetch_add(1, Ordering::AcqRel);
        }
        Self { worker }
    }
}

impl Drop for ActionPriorityInnerGuard<'_> {
    fn drop(&mut self) {
        if let Some(worker) = self.worker {
            let prev = worker.action_priority_depth.fetch_sub(1, Ordering::AcqRel);
            if prev == 1 {
                // Serialize against the worker thread's predicate check + `cv.wait` under `queue.0`
                // so a concurrent `normal` request can never miss the wakeup signal.
                let _lock = worker.queue.0.lock();
                worker.queue.1.notify_all();
            }
        }
    }
}

pub(crate) struct WorkerBridge {
    queue: Arc<(Mutex<PriorityQueue>, Condvar)>,
    action_priority_depth: Arc<AtomicUsize>,
    join: Option<JoinHandle<()>>,
}

impl WorkerBridge {
    pub(crate) fn spawn() -> Result<Self, AccessibilityError> {
        let queue = Arc::new((
            Mutex::new(PriorityQueue {
                high: VecDeque::new(),
                normal: VecDeque::new(),
                closed: false,
            }),
            Condvar::new(),
        ));
        let action_priority_depth = Arc::new(AtomicUsize::new(0));
        let worker_queue = Arc::clone(&queue);
        let worker_priority_depth = Arc::clone(&action_priority_depth);
        let (init_tx, init_rx) = mpsc::channel();

        let join = thread::Builder::new()
            .name("wrok-macos-ax".to_owned())
            .spawn(move || {
                // Configure global 1.0s AX IPC timeout on the dedicated worker thread before any
                // AX request runs (`spec revision R491`).
                let init_result = (|| -> Result<(), AccessibilityError> {
                    // SAFETY: `AXUIElementCreateSystemWide` takes no arguments and returns +1 owned handle.
                    let sys_raw = unsafe { ffi::AXUIElementCreateSystemWide() };
                    // SAFETY: `sys_raw` is null or +1 owned from Create rule.
                    let sys = unsafe { CfOwned::from_owned(sys_raw.cast()) }
                        .ok_or(AccessibilityError::Unavailable)?;
                    // SAFETY: `sys` is a live `AXUIElementRef` and `AX_MESSAGING_TIMEOUT_SECONDS` is finite positive.
                    let err = unsafe {
                        ffi::AXUIElementSetMessagingTimeout(
                            sys.as_ptr().cast(),
                            AX_MESSAGING_TIMEOUT_SECONDS,
                        )
                    };
                    if err != ffi::kAXErrorSuccess {
                        return Err(AccessibilityError::Unavailable);
                    }
                    Ok(())
                })();
                let _ = init_tx.send(init_result);
                if init_result.is_err() {
                    return;
                }

                let mut state = WorkerState::new();
                loop {
                    let req = {
                        let (lock, cv) = &*worker_queue;
                        let Ok(mut q) = lock.lock() else {
                            break;
                        };
                        loop {
                            if let Some(high) = q.high.pop_front() {
                                break high;
                            }
                            if worker_priority_depth.load(Ordering::Acquire) == 0
                                && let Some(normal) = q.normal.pop_front()
                            {
                                break normal;
                            }
                            if q.closed && q.high.is_empty() {
                                return;
                            }
                            let Ok(guard) = cv.wait(q) else {
                                return;
                            };
                            q = guard;
                        }
                    };

                    match req {
                        WorkerRequest::IsTrusted(tx) => {
                            let _ = tx.send(Ok(is_ax_trusted_now()));
                        }
                        WorkerRequest::RequestPermission(tx) => {
                            let _ = tx.send(request_accessibility_permission_now());
                        }
                        WorkerRequest::QuerySessionState(tx) => {
                            let _ = tx.send(read_session_state_now());
                        }
                        WorkerRequest::ReadSleepClocks(tx) => {
                            let _ = tx.send(read_sleep_clocks_now());
                        }
                        WorkerRequest::HardwareIdleSeconds(tx) => {
                            let _ = tx.send(read_hardware_idle_seconds_now());
                        }
                        WorkerRequest::SelfCodeIdentity(tx) => {
                            let _ = tx.send(read_self_code_identity());
                        }
                        WorkerRequest::ProcessCodeIdentity { pid, reply } => {
                            let _ = reply.send(read_process_code_identity(pid));
                        }
                        WorkerRequest::ListOnScreenLayer0(tx) => {
                            let _ = tx.send(list_on_screen_layer0_windows_now());
                        }
                        WorkerRequest::ListAppWindows { pid, reply } => {
                            let _ = reply
                                .send(state.list_application_windows(pid, &worker_priority_depth));
                        }
                        WorkerRequest::RevalidateWindow {
                            handle,
                            expected_pid,
                            reply,
                        } => {
                            let _ = reply.send(state.revalidate_window(handle, expected_pid));
                        }
                        WorkerRequest::ReleaseWindow { handle, reply } => {
                            state.windows.remove(&handle.0);
                            let _ = reply.send(());
                        }
                        WorkerRequest::ReleaseElements { handles, reply } => {
                            for h in handles {
                                state.elements.remove(&h.0);
                            }
                            let _ = reply.send(());
                        }
                        WorkerRequest::ClearAllHandles(tx) => {
                            state.windows.clear();
                            state.elements.clear();
                            let _ = tx.send(());
                        }
                        WorkerRequest::ObserveWindowTree {
                            window,
                            expected_pid,
                            max_nodes,
                            max_depth,
                            deadline_ms,
                            reply,
                        } => {
                            let _ = reply.send(state.observe_window_tree(
                                window,
                                expected_pid,
                                max_nodes,
                                max_depth,
                                deadline_ms,
                                &worker_priority_depth,
                            ));
                        }
                        WorkerRequest::FindMatchingElement {
                            needle,
                            candidates,
                            reply,
                        } => {
                            let _ =
                                reply.send(state.find_matching_element_index(needle, &candidates));
                        }
                        WorkerRequest::SupportsAxPress { element, reply } => {
                            let _ = reply.send(state.element_supports_ax_press(element));
                        }
                        WorkerRequest::SupportsInsertText { element, reply } => {
                            let _ = reply.send(state.element_supports_insert_text(element));
                        }
                        WorkerRequest::RecheckForAction {
                            element,
                            window,
                            expected_pid,
                            reply,
                        } => {
                            let _ = reply.send(state.recheck_element_for_action(
                                element,
                                window,
                                expected_pid,
                            ));
                        }
                        WorkerRequest::PerformAxPress { element, reply } => {
                            let _ = reply.send(state.perform_ax_press(element));
                        }
                        WorkerRequest::PerformInsertText {
                            element,
                            text,
                            reply,
                        } => {
                            let _ = reply.send(state.perform_insert_text(element, &text));
                        }
                        WorkerRequest::Shutdown => break,
                    }
                }
            })
            .map_err(|_| AccessibilityError::Unavailable)?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                queue,
                action_priority_depth,
                join: Some(join),
            }),
            _ => {
                let _ = join.join();
                Err(AccessibilityError::Unavailable)
            }
        }
    }

    fn enqueue(&self, high: bool, req: WorkerRequest) -> Result<(), AccessibilityError> {
        let (lock, cv) = &*self.queue;
        let mut q = lock.lock().map_err(|_| AccessibilityError::Unavailable)?;
        if q.closed {
            return Err(AccessibilityError::Unavailable);
        }
        if high {
            q.high.push_back(req);
        } else {
            q.normal.push_back(req);
        }
        cv.notify_one();
        Ok(())
    }

    fn call_normal<T>(
        &self,
        build: impl FnOnce(mpsc::Sender<T>) -> WorkerRequest,
    ) -> Result<T, AccessibilityError> {
        let (tx, rx) = mpsc::channel();
        self.enqueue(false, build(tx))?;
        rx.recv().map_err(|_| AccessibilityError::Unavailable)
    }

    fn call_high<T>(
        &self,
        build: impl FnOnce(mpsc::Sender<T>) -> WorkerRequest,
    ) -> Result<T, AccessibilityError> {
        let (tx, rx) = mpsc::channel();
        self.enqueue(true, build(tx))?;
        rx.recv().map_err(|_| AccessibilityError::Unavailable)
    }

    pub(crate) fn current_uid(&self) -> u32 {
        // SAFETY: `libc::getuid` takes no arguments and always succeeds.
        unsafe { libc::getuid() }
    }

    pub(crate) fn is_trusted(&self) -> Result<bool, AccessibilityError> {
        self.call_high(WorkerRequest::IsTrusted)?
    }

    pub(crate) fn request_accessibility_permission(&self) -> Result<bool, AccessibilityError> {
        self.call_normal(WorkerRequest::RequestPermission)?
    }

    pub(crate) fn query_session_state(&self) -> Result<OsSessionState, AccessibilityError> {
        self.call_high(WorkerRequest::QuerySessionState)?
    }

    pub(crate) fn read_sleep_clocks(&self) -> Result<SleepClockSample, AccessibilityError> {
        self.call_high(WorkerRequest::ReadSleepClocks)?
    }

    pub(crate) fn seconds_since_last_hardware_input(&self) -> Result<f64, AccessibilityError> {
        self.call_high(WorkerRequest::HardwareIdleSeconds)?
    }

    pub(crate) fn self_code_identity(&self) -> Result<CodeSigningIdentity, AccessibilityError> {
        self.call_normal(WorkerRequest::SelfCodeIdentity)?
    }

    pub(crate) fn process_code_identity(
        &self,
        pid: i32,
    ) -> Result<CodeSigningIdentity, AccessibilityError> {
        self.call_normal(|reply| WorkerRequest::ProcessCodeIdentity { pid, reply })?
    }

    pub(crate) fn list_on_screen_layer0_windows(
        &self,
    ) -> Result<Vec<OnScreenWindowOwner>, AccessibilityError> {
        self.call_normal(WorkerRequest::ListOnScreenLayer0)?
    }

    pub(crate) fn list_application_windows(
        &self,
        pid: i32,
    ) -> Result<Vec<AxWindowSnapshot>, AccessibilityError> {
        if self.action_priority_depth.load(Ordering::Acquire) > 0 {
            return Err(AccessibilityError::YieldedForAction);
        }
        self.call_normal(|reply| WorkerRequest::ListAppWindows { pid, reply })?
    }

    pub(crate) fn revalidate_window(
        &self,
        handle: WindowHandle,
        expected_pid: i32,
    ) -> Result<AxWindowMetadata, AccessibilityError> {
        self.call_normal(|reply| WorkerRequest::RevalidateWindow {
            handle,
            expected_pid,
            reply,
        })?
    }

    pub(crate) fn release_window(&self, handle: WindowHandle) -> Result<(), AccessibilityError> {
        self.call_normal(|reply| WorkerRequest::ReleaseWindow { handle, reply })
    }

    pub(crate) fn release_elements(
        &self,
        handles: Vec<ElementHandle>,
    ) -> Result<(), AccessibilityError> {
        self.call_normal(|reply| WorkerRequest::ReleaseElements { handles, reply })
    }

    pub(crate) fn clear_all_handles(&self) -> Result<(), AccessibilityError> {
        self.call_normal(WorkerRequest::ClearAllHandles)
    }

    pub(crate) fn observe_window_tree(
        &self,
        window: WindowHandle,
        expected_pid: i32,
        max_nodes: usize,
        max_depth: usize,
        deadline_ms: u64,
    ) -> Result<AxObservedTree, AccessibilityError> {
        if self.action_priority_depth.load(Ordering::Acquire) > 0 {
            return Err(AccessibilityError::YieldedForAction);
        }
        self.call_normal(|reply| WorkerRequest::ObserveWindowTree {
            window,
            expected_pid,
            max_nodes,
            max_depth,
            deadline_ms,
            reply,
        })?
    }

    pub(crate) fn find_matching_element_index(
        &self,
        needle: ElementHandle,
        candidates: Vec<ElementHandle>,
    ) -> Result<Option<usize>, AccessibilityError> {
        self.call_normal(|reply| WorkerRequest::FindMatchingElement {
            needle,
            candidates,
            reply,
        })?
    }

    pub(crate) fn element_supports_ax_press(
        &self,
        element: ElementHandle,
    ) -> Result<bool, AccessibilityError> {
        self.call_normal(|reply| WorkerRequest::SupportsAxPress { element, reply })?
    }

    pub(crate) fn element_supports_insert_text(
        &self,
        element: ElementHandle,
    ) -> Result<bool, AccessibilityError> {
        self.call_normal(|reply| WorkerRequest::SupportsInsertText { element, reply })?
    }

    pub(crate) fn recheck_element_for_action(
        &self,
        element: ElementHandle,
        window: WindowHandle,
        expected_pid: i32,
    ) -> Result<AxActionRecheck, AccessibilityError> {
        let _guard = ActionPriorityInnerGuard::new(Some(self));
        self.call_high(|reply| WorkerRequest::RecheckForAction {
            element,
            window,
            expected_pid,
            reply,
        })?
    }

    pub(crate) fn perform_ax_press(
        &self,
        element: ElementHandle,
    ) -> Result<(), AccessibilityError> {
        let _guard = ActionPriorityInnerGuard::new(Some(self));
        self.call_high(|reply| WorkerRequest::PerformAxPress { element, reply })?
    }

    pub(crate) fn perform_insert_text(
        &self,
        element: ElementHandle,
        text: String,
    ) -> Result<(), AccessibilityError> {
        let _guard = ActionPriorityInnerGuard::new(Some(self));
        self.call_high(|reply| WorkerRequest::PerformInsertText {
            element,
            text,
            reply,
        })?
    }
}

impl Drop for WorkerBridge {
    fn drop(&mut self) {
        if let Ok(mut q) = self.queue.0.lock() {
            q.closed = true;
            q.high.push_back(WorkerRequest::Shutdown);
            self.queue.1.notify_all();
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
pub(crate) fn assert_cf_value_conversion_rules() {
    // Integer CFNumber -> decimal integer string.
    let int_val: i64 = 42;
    // SAFETY: `&int_val` matches `kCFNumberSInt64Type`; returned object is +1 owned.
    let int_raw = unsafe {
        ffi::CFNumberCreate(
            ffi::default_allocator(),
            ffi::kCFNumberSInt64Type,
            (&int_val as *const i64).cast::<c_void>(),
        )
    };
    // SAFETY: `int_raw` is +1 owned from Create rule.
    let int_cf = unsafe { CfOwned::from_owned(int_raw.cast()) }.expect("int CFNumber");
    // SAFETY: `int_cf` is a live `CFNumberRef`.
    assert_eq!(
        unsafe { cf_value_to_string(int_cf.as_ptr()) }.as_deref(),
        Some("42")
    );

    // Fractional Float64 CFNumber -> preserves decimal via Float64 fallback.
    let float_val: f64 = 0.5;
    // SAFETY: `&float_val` matches `kCFNumberFloat64Type`; returned object is +1 owned.
    let float_raw = unsafe {
        ffi::CFNumberCreate(
            ffi::default_allocator(),
            ffi::kCFNumberFloat64Type,
            (&float_val as *const f64).cast::<c_void>(),
        )
    };
    // SAFETY: `float_raw` is +1 owned from Create rule.
    let float_cf = unsafe { CfOwned::from_owned(float_raw.cast()) }.expect("float CFNumber");
    // SAFETY: `float_cf` is a live `CFNumberRef`.
    assert_eq!(
        unsafe { cf_value_to_string(float_cf.as_ptr()) }.as_deref(),
        Some("0.5")
    );

    // CFBoolean -> "true".
    // SAFETY: `kCFBooleanTrue` is a static immutable CoreFoundation `CFBooleanRef`.
    assert_eq!(
        unsafe { cf_value_to_string(ffi::kCFBooleanTrue.cast()) }.as_deref(),
        Some("true")
    );

    // CFString -> UTF-8 string.
    let str_cf = cf_string_new("hello-ax").expect("CFString");
    // SAFETY: `str_cf` is a live `CFStringRef`.
    assert_eq!(
        unsafe { cf_value_to_string(str_cf.as_ptr()) }.as_deref(),
        Some("hello-ax")
    );
}
