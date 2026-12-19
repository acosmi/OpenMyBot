//! Hand-written macOS C FFI declarations strictly restricted to the closed symbol allowlist
//! (`spec revision R491`).
//!
//! Every framework symbol declared here is verified by `tools/check-macos-native-symbols.sh`
//! against Mach-O undefined symbols in this crate's `rlib`. No CGEvent posting/creation/tap or
//! screen-capture symbols may ever appear in this crate.

#![allow(non_camel_case_types, non_upper_case_globals)]

use core::ffi::c_void;
use core::ptr;

use core_foundation_sys::base::{Boolean, CFAllocatorRef, CFIndex, CFTypeID, CFTypeRef};
use core_foundation_sys::string::CFStringEncoding;

pub type AXUIElementRef = *const c_void;
pub type AXValueRef = *const c_void;
pub type AXError = i32;
pub type AXValueType = u32;
pub type CFArrayRef = *const c_void;
pub type CFDictionaryRef = *const c_void;
pub type CFStringRef = *const c_void;
pub type CFNumberRef = *const c_void;
pub type CFBooleanRef = *const c_void;
pub type SecCodeRef = *const c_void;
pub type OSStatus = i32;
pub type CGDirectDisplayID = u32;
pub type CGWindowID = u32;
pub type CGWindowListOption = u32;
pub type CGEventSourceStateID = i32;
pub type CGEventType = u32;

pub const kAXErrorSuccess: AXError = 0;
pub const kAXErrorInvalidUIElement: AXError = -25202;
pub const kAXErrorCannotComplete: AXError = -25204;
pub const kAXErrorAttributeUnsupported: AXError = -25205;
pub const kAXErrorAPIDisabled: AXError = -25211;
pub const kAXErrorNoValue: AXError = -25212;

pub const kAXValueTypeCGPoint: AXValueType = 1;
pub const kAXValueTypeCGSize: AXValueType = 2;

pub const kCFStringEncodingUTF8: CFStringEncoding = 0x0800_0100;
pub const kCFNumberSInt32Type: CFIndex = 3;
pub const kCFNumberSInt64Type: CFIndex = 4;
pub const kCFNumberFloat64Type: CFIndex = 6;

pub const kCGNullWindowID: CGWindowID = 0;
pub const kCGWindowListOptionOnScreenOnly: CGWindowListOption = 1 << 0;
pub const kCGWindowListExcludeDesktopElements: CGWindowListOption = 1 << 4;

pub const kCGEventSourceStateHIDSystemState: CGEventSourceStateID = 1;
pub const kCGEventLeftMouseDown: CGEventType = 1;
pub const kCGEventRightMouseDown: CGEventType = 3;
pub const kCGEventKeyDown: CGEventType = 10;
pub const kCGEventOtherMouseDown: CGEventType = 25;

pub const kSecCSDefaultFlags: u32 = 0;
pub const kSecCSSigningInformation: u32 = 1 << 1;
pub const errSecSuccess: OSStatus = 0;

pub const PROC_PIDPATHINFO_MAXSIZE: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CGPoint {
    pub x: f64,
    pub y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct CGSize {
    pub width: f64,
    pub height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct CFRange {
    pub location: CFIndex,
    pub length: CFIndex,
}

#[repr(C)]
pub struct CFArrayCallBacks {
    _private: [u8; 0],
}

#[repr(C)]
pub struct CFDictionaryKeyCallBacks {
    _private: [u8; 0],
}

#[repr(C)]
pub struct CFDictionaryValueCallBacks {
    _private: [u8; 0],
}

// SAFETY: Declarations match Apple macOS `ApplicationServices` / `HIServices` C ABI headers
// (`AXUIElement.h`, `AXValue.h`). Callers in `macos.rs` confine every `AXUIElementRef` and
// `AXValueRef` to the crate's single dedicated worker thread, pass valid non-null pointers, and
// release every owned (`Create`/`Copy`) CF object via `CfOwned`.
#[link(name = "ApplicationServices", kind = "framework")]
unsafe extern "C" {
    pub static kAXTrustedCheckOptionPrompt: CFStringRef;

    pub fn AXIsProcessTrusted() -> Boolean;
    pub fn AXIsProcessTrustedWithOptions(options: CFDictionaryRef) -> Boolean;
    pub fn AXUIElementCreateSystemWide() -> AXUIElementRef;
    pub fn AXUIElementCreateApplication(pid: libc::pid_t) -> AXUIElementRef;
    pub fn AXUIElementSetMessagingTimeout(
        element: AXUIElementRef,
        timeout_in_seconds: f32,
    ) -> AXError;
    pub fn AXUIElementGetTypeID() -> CFTypeID;
    pub fn AXUIElementCopyAttributeValue(
        element: AXUIElementRef,
        attribute: CFStringRef,
        value: *mut CFTypeRef,
    ) -> AXError;
    pub fn AXUIElementCopyMultipleAttributeValues(
        element: AXUIElementRef,
        attributes: CFArrayRef,
        options: u32,
        values: *mut CFArrayRef,
    ) -> AXError;
    pub fn AXUIElementCopyActionNames(element: AXUIElementRef, names: *mut CFArrayRef) -> AXError;
    pub fn AXUIElementIsAttributeSettable(
        element: AXUIElementRef,
        attribute: CFStringRef,
        settable: *mut Boolean,
    ) -> AXError;
    pub fn AXUIElementGetPid(element: AXUIElementRef, pid: *mut libc::pid_t) -> AXError;
    pub fn AXUIElementPerformAction(element: AXUIElementRef, action: CFStringRef) -> AXError;
    pub fn AXUIElementSetAttributeValue(
        element: AXUIElementRef,
        attribute: CFStringRef,
        value: CFTypeRef,
    ) -> AXError;
    pub fn AXValueGetTypeID() -> CFTypeID;
    pub fn AXValueGetType(value: AXValueRef) -> AXValueType;
    pub fn AXValueGetValue(
        value: AXValueRef,
        value_type: AXValueType,
        value_ptr: *mut c_void,
    ) -> Boolean;
}

// SAFETY: Declarations match Apple macOS `CoreGraphics` C ABI headers (`CGWindow.h`,
// `CGDirectDisplay.h`, `CGSession.h`, `CGEventSource.h`). Callers check return codes, type IDs,
// and release owned (`Copy`) CF results on the worker thread.
#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    pub static kCGWindowOwnerPID: CFStringRef;
    pub static kCGWindowLayer: CFStringRef;
    pub static kCGWindowOwnerName: CFStringRef;

    pub fn CGWindowListCopyWindowInfo(
        option: CGWindowListOption,
        relative_to_window: CGWindowID,
    ) -> CFArrayRef;
    pub fn CGGetDisplaysWithPoint(
        point: CGPoint,
        max_displays: u32,
        displays: *mut CGDirectDisplayID,
        matching_display_count: *mut u32,
    ) -> i32;
    pub fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    pub fn CGEventSourceSecondsSinceLastEventType(
        state_id: CGEventSourceStateID,
        event_type: CGEventType,
    ) -> f64;
}

// SAFETY: Declarations match Apple macOS `Security` C ABI headers (`SecCode.h`, `SecRequirement.h`).
// Callers pass valid `CFDictionaryRef`/`SecCodeRef` values on the worker thread, check `OSStatus`,
// and release owned (`Copy`) objects via `CfOwned`.
#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    pub static kSecGuestAttributePid: CFStringRef;
    pub static kSecCodeInfoIdentifier: CFStringRef;
    pub static kSecCodeInfoTeamIdentifier: CFStringRef;

    pub fn SecCodeCopySelf(flags: u32, self_code: *mut SecCodeRef) -> OSStatus;
    pub fn SecCodeCopyGuestWithAttributes(
        host: SecCodeRef,
        attributes: CFDictionaryRef,
        flags: u32,
        guest: *mut SecCodeRef,
    ) -> OSStatus;
    pub fn SecCodeCopySigningInformation(
        code: SecCodeRef,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> OSStatus;
}

// SAFETY: Declarations match Apple macOS `CoreFoundation` C ABI headers (`CFBase.h`, `CFArray.h`,
// `CFDictionary.h`, `CFString.h`, `CFNumber.h`). Callers validate `CFTypeID` before casting any
// returned `CFTypeRef`, pass exact buffer/array lengths, and balance `Create`/`Copy`/`CFRetain`
// with `CFRelease` on the worker thread.
#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub static kCFBooleanTrue: CFBooleanRef;
    pub static kCFTypeArrayCallBacks: CFArrayCallBacks;
    pub static kCFTypeDictionaryKeyCallBacks: CFDictionaryKeyCallBacks;
    pub static kCFTypeDictionaryValueCallBacks: CFDictionaryValueCallBacks;

    pub fn CFRetain(cf: CFTypeRef) -> CFTypeRef;
    pub fn CFRelease(cf: CFTypeRef);
    pub fn CFEqual(cf1: CFTypeRef, cf2: CFTypeRef) -> Boolean;
    pub fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;

    pub fn CFArrayCreate(
        allocator: CFAllocatorRef,
        values: *const *const c_void,
        num_values: CFIndex,
        callbacks: *const CFArrayCallBacks,
    ) -> CFArrayRef;
    pub fn CFArrayGetCount(array: CFArrayRef) -> CFIndex;
    pub fn CFArrayGetValueAtIndex(array: CFArrayRef, idx: CFIndex) -> *const c_void;
    pub fn CFArrayGetTypeID() -> CFTypeID;

    pub fn CFDictionaryCreate(
        allocator: CFAllocatorRef,
        keys: *const *const c_void,
        values: *const *const c_void,
        num_values: CFIndex,
        key_callbacks: *const CFDictionaryKeyCallBacks,
        value_callbacks: *const CFDictionaryValueCallBacks,
    ) -> CFDictionaryRef;
    pub fn CFDictionaryGetValue(dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
    pub fn CFDictionaryGetTypeID() -> CFTypeID;

    pub fn CFStringGetTypeID() -> CFTypeID;
    pub fn CFStringGetLength(string: CFStringRef) -> CFIndex;
    pub fn CFStringGetBytes(
        string: CFStringRef,
        range: CFRange,
        encoding: CFStringEncoding,
        loss_byte: u8,
        is_external_representation: Boolean,
        buffer: *mut u8,
        max_buf_len: CFIndex,
        used_buf_len: *mut CFIndex,
    ) -> CFIndex;
    pub fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        num_bytes: CFIndex,
        encoding: CFStringEncoding,
        is_external_representation: Boolean,
    ) -> CFStringRef;

    pub fn CFNumberGetTypeID() -> CFTypeID;
    pub fn CFNumberGetValue(
        number: CFNumberRef,
        the_type: CFIndex,
        value_ptr: *mut c_void,
    ) -> Boolean;
    pub fn CFNumberCreate(
        allocator: CFAllocatorRef,
        the_type: CFIndex,
        value_ptr: *const c_void,
    ) -> CFNumberRef;

    pub fn CFBooleanGetTypeID() -> CFTypeID;
    pub fn CFBooleanGetValue(boolean: CFBooleanRef) -> Boolean;
}

// SAFETY: Declaration matches macOS `libproc.h` (`proc_pidpath`). Caller passes a positive PID,
// a valid writable byte buffer of `PROC_PIDPATHINFO_MAXSIZE` bytes, and checks the returned byte
// count before slicing.
unsafe extern "C" {
    pub fn proc_pidpath(pid: libc::c_int, buffer: *mut c_void, buffersize: u32) -> libc::c_int;
}

/// CoreFoundation default allocator (`NULL`, avoids linking `_kCFAllocatorDefault`).
#[inline]
pub const fn default_allocator() -> CFAllocatorRef {
    ptr::null()
}
