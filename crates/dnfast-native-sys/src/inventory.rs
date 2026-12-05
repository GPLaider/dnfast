// SPDX-License-Identifier: GPL-2.0-or-later
use std::ffi::{CStr, c_char};
use std::ptr::NonNull;

use sha2::{Digest, Sha256};

use crate::keyring::RawKeyring;
use crate::{
    Context, Keyring, NativeError, RawContext, RawError, c_string, empty_error, status_error,
};

#[repr(C)]
struct RawInventoryRecord {
    name: *const c_char,
    version: *const c_char,
    release: *const c_char,
    arch: *const c_char,
    vendor: *const c_char,
    epoch: u32,
    db_instance: u64,
    install_time: u64,
    immutable_header: *const u8,
    immutable_header_size: usize,
}

unsafe extern "C" {
    fn dnfast_inventory_read_cached(
        context: *mut RawContext,
        root: *const c_char,
        expected_cookie: *const c_char,
        cache_hit: *mut u8,
        error: *mut RawError,
    ) -> i32;
    fn dnfast_inventory_verify_db(
        context: *mut RawContext,
        root: *const c_char,
        error: *mut RawError,
    ) -> i32;
    fn dnfast_inventory_backend(context: *const RawContext) -> *const c_char;
    fn dnfast_inventory_cookie(context: *const RawContext) -> *const c_char;
    fn dnfast_inventory_rpm_version(context: *const RawContext) -> *const c_char;
    fn dnfast_inventory_count(context: *const RawContext) -> usize;
    fn dnfast_inventory_get(context: *const RawContext, index: usize) -> *const RawInventoryRecord;
    fn dnfast_inventory_write_begin(
        context: *mut RawContext,
        keyring: *mut RawKeyring,
        root: *const c_char,
        timeout_milliseconds: u64,
        error: *mut RawError,
    ) -> i32;
    fn dnfast_inventory_read_locked_cached(
        context: *mut RawContext,
        expected_cookie: *const c_char,
        cache_hit: *mut u8,
        error: *mut RawError,
    ) -> i32;
    fn dnfast_inventory_read_locked_selected(
        context: *mut RawContext,
        names: *const *const c_char,
        name_count: usize,
        error: *mut RawError,
    ) -> i32;
    fn dnfast_inventory_write_end(context: *mut RawContext);
    fn dnfast_inventory_rpm_run_count(context: *const RawContext) -> u64;
    fn dnfast_inventory_test_count(context: *const RawContext) -> u64;
    fn dnfast_inventory_real_count(context: *const RawContext) -> u64;
    fn dnfast_inventory_test_run(
        context: *mut RawContext,
        result: *mut i32,
        error: *mut RawError,
    ) -> i32;
    fn dnfast_inventory_run(
        context: *mut RawContext,
        result: *mut i32,
        error: *mut RawError,
    ) -> i32;
    fn dnfast_inventory_keyring_sequence(context: *const RawContext) -> u64;
    fn dnfast_inventory_rpmdb_sequence(context: *const RawContext) -> u64;
    #[cfg(feature = "test-fixtures")]
    fn dnfast_inventory_fixture_fail_next_test(context: *mut RawContext);
    #[cfg(feature = "test-fixtures")]
    fn dnfast_inventory_fixture_reset_global_counts();
    #[cfg(feature = "test-fixtures")]
    fn dnfast_inventory_fixture_global_test_count() -> u64;
    #[cfg(feature = "test-fixtures")]
    fn dnfast_inventory_fixture_global_real_count() -> u64;
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Inventory {
    pub backend: String,
    pub rpm_version: String,
    pub packages: Vec<InventoryPackage>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct InventoryRead {
    pub cookie: String,
    pub inventory: Option<Inventory>,
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct InventoryPackage {
    pub name: String,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub vendor: String,
    pub epoch: u32,
    pub db_instance: u64,
    pub install_time: u64,
    pub immutable_header_sha256: String,
}

impl Context {
    pub fn verify_inventory_db(&mut self, root: &str) -> Result<(), NativeError> {
        let root = c_string(root)?;
        let mut error = empty_error();
        // SAFETY: root and error are live for the synchronous call, and unique
        // context access enforces the native thread-affinity contract.
        let status =
            unsafe { dnfast_inventory_verify_db(self.raw.as_ptr(), root.as_ptr(), &mut error) };
        if status == 0 {
            Ok(())
        } else {
            Err(status_error(status, &mut error))
        }
    }

    pub fn read_inventory(&mut self, root: &str) -> Result<Inventory, NativeError> {
        self.read_inventory_cached(root, None)?
            .inventory
            .ok_or_else(null_result)
    }

    pub fn read_inventory_cached(
        &mut self,
        root: &str,
        expected_cookie: Option<&str>,
    ) -> Result<InventoryRead, NativeError> {
        let root = c_string(root)?;
        let expected_cookie = expected_cookie.map(c_string).transpose()?;
        let mut error = empty_error();
        let mut cache_hit = 0_u8;
        // SAFETY: [Category 8 — FFI boundary UB] root and error are live for
        // the synchronous call; the optional cookie pointer is either null or
        // references a live CString, and unique access serializes mutation.
        let status = unsafe {
            dnfast_inventory_read_cached(
                self.raw.as_ptr(),
                root.as_ptr(),
                expected_cookie
                    .as_ref()
                    .map_or(std::ptr::null(), |value| value.as_ptr()),
                &mut cache_hit,
                &mut error,
            )
        };
        if status != 0 {
            return Err(status_error(status, &mut error));
        }
        // SAFETY: the context owns the cookie until its next mutation.
        let cookie = unsafe { copy_string(dnfast_inventory_cookie(self.raw.as_ptr()))? };
        let inventory = if cache_hit == 0 {
            Some(self.copy_inventory()?)
        } else {
            None
        };
        Ok(InventoryRead { cookie, inventory })
    }

    pub fn begin_inventory_write(
        &mut self,
        keyring: &Keyring,
        root: &str,
        timeout: std::time::Duration,
    ) -> Result<(), NativeError> {
        let root = c_string(root)?;
        let mut error = empty_error();
        // SAFETY: [Category 8 — FFI boundary UB] arguments are live for the
        // synchronous call and the native context is uniquely borrowed.
        let milliseconds = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
        let status = unsafe {
            dnfast_inventory_write_begin(
                self.raw.as_ptr(),
                keyring.raw.as_ptr(),
                root.as_ptr(),
                milliseconds,
                &mut error,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(status_error(status, &mut error))
        }
    }

    pub fn read_locked_inventory(&mut self) -> Result<Inventory, NativeError> {
        self.read_locked_inventory_cached(None)?
            .inventory
            .ok_or_else(null_result)
    }

    pub fn read_locked_inventory_cached(
        &mut self,
        expected_cookie: Option<&str>,
    ) -> Result<InventoryRead, NativeError> {
        let expected_cookie = expected_cookie.map(c_string).transpose()?;
        let mut error = empty_error();
        let mut cache_hit = 0_u8;
        // SAFETY: [Category 8 — FFI boundary UB] unique access and the native
        // write-context state satisfy the synchronous call contract; the
        // optional cookie is null or a live CString.
        let status = unsafe {
            dnfast_inventory_read_locked_cached(
                self.raw.as_ptr(),
                expected_cookie
                    .as_ref()
                    .map_or(std::ptr::null(), |value| value.as_ptr()),
                &mut cache_hit,
                &mut error,
            )
        };
        if status != 0 {
            return Err(status_error(status, &mut error));
        }
        // SAFETY: the context owns the cookie until its next mutation.
        let cookie = unsafe { copy_string(dnfast_inventory_cookie(self.raw.as_ptr()))? };
        let inventory = if cache_hit == 0 {
            Some(self.copy_inventory()?)
        } else {
            None
        };
        Ok(InventoryRead { cookie, inventory })
    }

    pub fn read_locked_inventory_selected(
        &mut self,
        names: &[&str],
    ) -> Result<InventoryRead, NativeError> {
        if names.is_empty() || names.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(NativeError {
                status: 1,
                component: "rpmdb".into(),
                symbol: String::new(),
                message: "selected inventory names are not canonical".into(),
            });
        }
        let encoded = names
            .iter()
            .map(|name| c_string(name))
            .collect::<Result<Vec<_>, _>>()?;
        let pointers = encoded.iter().map(|name| name.as_ptr()).collect::<Vec<_>>();
        let mut error = empty_error();
        // SAFETY: every pointer references a live CString for the synchronous
        // call, and unique context access serializes the native inventory buffer.
        let status = unsafe {
            dnfast_inventory_read_locked_selected(
                self.raw.as_ptr(),
                pointers.as_ptr(),
                pointers.len(),
                &mut error,
            )
        };
        if status != 0 {
            return Err(status_error(status, &mut error));
        }
        // SAFETY: the context owns the cookie until its next mutation.
        let cookie = unsafe { copy_string(dnfast_inventory_cookie(self.raw.as_ptr()))? };
        Ok(InventoryRead {
            cookie,
            inventory: Some(self.copy_inventory()?),
        })
    }

    pub fn end_inventory_write(&mut self) {
        // SAFETY: [Category 8 — FFI boundary UB] teardown is idempotent on this
        // live, uniquely borrowed context.
        unsafe { dnfast_inventory_write_end(self.raw.as_ptr()) }
    }

    pub fn rpm_run_count(&self) -> u64 {
        // SAFETY: [Category 8 — FFI boundary UB] immutable getter on live context.
        unsafe { dnfast_inventory_rpm_run_count(self.raw.as_ptr()) }
    }

    pub fn run_counts(&self) -> (u64, u64) {
        // SAFETY: [Category 8 — FFI boundary UB] immutable getters on live context.
        unsafe {
            (
                dnfast_inventory_test_count(self.raw.as_ptr()),
                dnfast_inventory_real_count(self.raw.as_ptr()),
            )
        }
    }

    pub fn test_run(&mut self) -> Result<i32, NativeError> {
        let mut error = empty_error();
        let mut result = 0;
        // SAFETY: [Category 8 — FFI boundary UB] unique live context and both
        // out-parameters remain initialized and live for the call.
        let status =
            unsafe { dnfast_inventory_test_run(self.raw.as_ptr(), &mut result, &mut error) };
        if status == 0 {
            Ok(result)
        } else {
            Err(status_error(status, &mut error))
        }
    }

    pub fn inventory_call_order(&self) -> (u64, u64) {
        // SAFETY: [Category 8 — FFI boundary UB] immutable getters on live context.
        unsafe {
            (
                dnfast_inventory_keyring_sequence(self.raw.as_ptr()),
                dnfast_inventory_rpmdb_sequence(self.raw.as_ptr()),
            )
        }
    }

    pub fn run(&mut self) -> Result<i32, NativeError> {
        let mut error = empty_error();
        let mut result = 0;
        // SAFETY: [Category 8 — FFI boundary UB] unique live context and both
        // out-parameters remain initialized for the non-cancellable call.
        let status = unsafe { dnfast_inventory_run(self.raw.as_ptr(), &mut result, &mut error) };
        if status == 0 {
            Ok(result)
        } else {
            Err(status_error(status, &mut error))
        }
    }

    #[cfg(feature = "test-fixtures")]
    pub fn fixture_fail_next_test(&mut self) {
        // SAFETY: [Category 8 — FFI boundary UB] fixture flag mutation on the
        // unique live context occurs before any concurrent native call.
        unsafe { dnfast_inventory_fixture_fail_next_test(self.raw.as_ptr()) }
    }

    fn copy_inventory(&self) -> Result<Inventory, NativeError> {
        // SAFETY: context-owned strings are copied before any later mutation.
        let backend = unsafe { copy_string(dnfast_inventory_backend(self.raw.as_ptr()))? };
        // SAFETY: context-owned strings are copied before any later mutation.
        let rpm_version = unsafe { copy_string(dnfast_inventory_rpm_version(self.raw.as_ptr()))? };
        // SAFETY: self.raw is live and uniquely borrowed.
        let count = unsafe { dnfast_inventory_count(self.raw.as_ptr()) };
        let mut packages = Vec::with_capacity(count);
        for index in 0..count {
            packages.push(self.copy_package(index)?);
        }
        Ok(Inventory {
            backend,
            rpm_version,
            packages,
        })
    }

    fn copy_package(&self, index: usize) -> Result<InventoryPackage, NativeError> {
        // SAFETY: caller's index is bounded by the previously returned count.
        let raw = unsafe { dnfast_inventory_get(self.raw.as_ptr(), index) };
        let raw = NonNull::new(raw.cast_mut()).ok_or_else(null_result)?;
        // SAFETY: record storage remains live and immutable during this copy.
        let item = unsafe { raw.as_ref() };
        if item.immutable_header.is_null() || item.immutable_header_size == 0 {
            return Err(null_result());
        }
        // SAFETY: native contract exposes this exact initialized byte range.
        let bytes = unsafe {
            std::slice::from_raw_parts(item.immutable_header, item.immutable_header_size)
        };
        Ok(InventoryPackage {
            // SAFETY: record strings are live NUL-terminated allocations.
            name: unsafe { copy_string(item.name)? },
            // SAFETY: record strings are live NUL-terminated allocations.
            version: unsafe { copy_string(item.version)? },
            // SAFETY: record strings are live NUL-terminated allocations.
            release: unsafe { copy_string(item.release)? },
            // SAFETY: record strings are live NUL-terminated allocations.
            arch: unsafe { copy_string(item.arch)? },
            // SAFETY: record strings are live NUL-terminated allocations.
            vendor: unsafe { copy_string(item.vendor)? },
            epoch: item.epoch,
            db_instance: item.db_instance,
            install_time: item.install_time,
            immutable_header_sha256: format!("{:x}", Sha256::digest(bytes)),
        })
    }
}

fn null_result() -> NativeError {
    NativeError {
        status: 7,
        component: "dnfast".into(),
        symbol: "inventory".into(),
        message: "native inventory result was null".into(),
    }
}

unsafe fn copy_string(pointer: *const c_char) -> Result<String, NativeError> {
    if pointer.is_null() {
        return Err(null_result());
    }
    // SAFETY: caller establishes a live NUL-terminated native string.
    unsafe { CStr::from_ptr(pointer) }
        .to_str()
        .map(str::to_owned)
        .map_err(|_| NativeError {
            status: 7,
            component: "rpmdb".into(),
            symbol: "utf8".into(),
            message: "installed header contains non-UTF-8 text".into(),
        })
}

#[cfg(feature = "test-fixtures")]
pub(crate) unsafe fn fixture_reset_global_counts() {
    // SAFETY: caller restricts this fixture-only global operation to serialized QA.
    unsafe { dnfast_inventory_fixture_reset_global_counts() }
}

#[cfg(feature = "test-fixtures")]
pub(crate) unsafe fn fixture_global_counts() -> (u64, u64) {
    // SAFETY: atomic getters require no caller-provided memory.
    unsafe {
        (
            dnfast_inventory_fixture_global_test_count(),
            dnfast_inventory_fixture_global_real_count(),
        )
    }
}

#[cfg(feature = "test-fixtures")]
pub fn fixture_reset_inventory_counts() {
    // SAFETY: [Category 8 — FFI boundary UB] atomic native fixture reset has no pointers.
    unsafe { fixture_reset_global_counts() }
}

#[cfg(feature = "test-fixtures")]
pub fn fixture_inventory_counts() -> (u64, u64) {
    // SAFETY: [Category 8 — FFI boundary UB] atomic native fixture getters have no pointers.
    unsafe { fixture_global_counts() }
}
