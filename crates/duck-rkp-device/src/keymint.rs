//! Qualcomm KeymasterUtils ABI observed in the supplied arm64 client. Object layout
//! and symbols vary with firmware; existence checks cannot establish ABI compatibility.
//! Calls run in a disposable subprocess so vendor output and crashes stay isolated.
//!
//! Newer firmware keeps one library-owned `0xA000`-byte buffer for both the request and the
//! response and exposes it through `init`/`sendCmd`. The older `send_cmd` takes two caller
//! buffers and no longer produces a response on such firmware, so the pair is preferred
//! whenever both symbols resolve.

use std::{ffi::c_void, mem::MaybeUninit};

use anyhow::{Context, Result, bail};
use libloading::Library;

use crate::{
    error::DeviceRkpError,
    protocol::{BUFFER_SIZE, response_payload},
    status::LIBRARY_PATH,
};

type Constructor = unsafe extern "C" fn(*mut c_void, i32);
type Destructor = unsafe extern "C" fn(*mut c_void);
type RawSendCommand = unsafe extern "C" fn(*mut c_void, *mut c_void, u32, *mut c_void, u32) -> i32;
/// `init(command, payload)` clears the shared buffer, writes the little-endian command word
/// and returns the payload region immediately behind it.
type InitSharedBuffer = unsafe extern "C" fn(*mut c_void, u32, *mut Blob);
/// `sendCmd(payload, response)` sends the shared-buffer request and returns the response
/// payload; a nonzero TA status has already been folded into its return value.
type SendSharedBuffer = unsafe extern "C" fn(*mut c_void, *const Blob, *mut Blob) -> i32;

const CONSTRUCTOR: &[u8] = b"_ZN14keymasterutils14KeymasterUtilsC1E26keymaster_security_level_t\0";
const DESTRUCTOR: &[u8] = b"_ZN14keymasterutils14KeymasterUtilsD1Ev\0";
const RAW_SEND: &[u8] = b"_ZN14keymasterutils14KeymasterUtils8send_cmdEPvjS1_j\0";
const INIT_SHARED: &[u8] = b"_ZN14keymasterutils14KeymasterUtils4initEjP16keymaster_blob_t\0";
const SEND_SHARED: &[u8] = b"_ZN14keymasterutils14KeymasterUtils7sendCmdERK16keymaster_blob_tPS1_\0";

/// Forces the legacy call even when the shared-buffer pair resolves.
const LEGACY_ENV: &str = "DUCK_RKP_KM_LEGACY";
/// The library reports a transport failure with this negative value.
const SEND_FAILED: i32 = -1000;

/// The bionic `keymaster_blob_t`: a byte pointer and its length.
#[repr(C)]
struct Blob {
    data: *const u8,
    length: usize,
}

// The reference client allocates 0x40 bytes for this vendor class. Keep allocation
// aligned and never inspect its fields; only its constructor/destructor may own them.
#[repr(C, align(16))]
struct VendorObject([MaybeUninit<u8>; 0x40]);

struct Session {
    object: Box<VendorObject>,
    destructor: Destructor,
    raw_send: RawSendCommand,
    shared: Option<(InitSharedBuffer, SendSharedBuffer)>,
    _library: Library,
}

impl Session {
    fn open() -> Result<Self> {
        // SAFETY: only this adapter resolves the fixed vendor ABI. It is called only
        // on Android arm64 and in an isolated worker; unsupported firmware may fail.
        let library: Library = unsafe {
            libloading::os::unix::Library::open(
                Some(LIBRARY_PATH),
                libc::RTLD_NOW | libc::RTLD_LOCAL,
            )
        }
        .context("load KeymasterUtils")?
        .into();
        let constructor = *unsafe { library.get::<Constructor>(CONSTRUCTOR) }
            .context("resolve KeymasterUtils constructor")?;
        let destructor = *unsafe { library.get::<Destructor>(DESTRUCTOR) }
            .context("resolve KeymasterUtils destructor")?;
        let raw_send = *unsafe { library.get::<RawSendCommand>(RAW_SEND) }
            .context("resolve KeymasterUtils send_cmd")?;
        // SAFETY: symbols are resolved only; nothing is called yet.
        let shared = match (
            unsafe { library.get::<InitSharedBuffer>(INIT_SHARED) },
            unsafe { library.get::<SendSharedBuffer>(SEND_SHARED) },
        ) {
            (Ok(init), Ok(send)) => Some((*init, *send)),
            _ => None,
        };
        let mut object = Box::new(VendorObject([MaybeUninit::new(0); 0x40]));
        // SAFETY: aligned writable storage stays at a stable address until Drop.
        // security_level 1 is TRUSTED_ENVIRONMENT in the observed vendor interface.
        unsafe { constructor(object.as_mut() as *mut VendorObject as *mut c_void, 1) };
        Ok(Self {
            object,
            destructor,
            raw_send,
            shared,
            _library: library,
        })
    }

    fn request(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let shared = self.shared;
        if std::env::var_os(LEGACY_ENV).is_some() {
            return self.raw_request(request);
        }
        match shared {
            Some((init, send)) => self.shared_request(init, send, request),
            None => self.raw_request(request),
        }
    }

    /// One command through the library-owned shared buffer, the layout current firmware
    /// expects: `[LE32 command][payload]` in front, `[LE32 status][LE32 length][payload]`
    /// behind the aligned request.
    fn shared_request(
        &mut self,
        init: InitSharedBuffer,
        send: SendSharedBuffer,
        request: &[u8],
    ) -> Result<Vec<u8>> {
        let Some((command, payload)) = request.split_first_chunk::<4>() else {
            bail!("request is missing its command header");
        };
        let command = u32::from_le_bytes(*command);
        let mut input = Blob {
            data: std::ptr::null(),
            length: 0,
        };
        // SAFETY: live instance; the returned pointer addresses the library's own buffer.
        unsafe { init(self.object.as_mut() as *mut VendorObject as *mut c_void, command, &mut input) };
        if input.data.is_null() || input.length == 0 {
            return Err(
                DeviceRkpError::InvalidResponse("KeymasterUtils::init returned no buffer".into())
                    .into(),
            );
        }
        if payload.len() > input.length {
            bail!("request is too large for the Keymaster shared buffer");
        }
        // SAFETY: the destination is the library buffer and the copy is bounds-checked.
        unsafe {
            std::ptr::copy_nonoverlapping(
                payload.as_ptr(),
                input.data as *mut u8,
                payload.len(),
            );
        }
        input.length = payload.len();
        let mut output = Blob {
            data: std::ptr::null(),
            length: 0,
        };
        // SAFETY: live instance; both blobs stay inside the library buffer for the call.
        let status = unsafe {
            send(
                self.object.as_mut() as *mut VendorObject as *mut c_void,
                &input,
                &mut output,
            )
        };
        if status != 0 {
            return Err(send_error(status).into());
        }
        if output.data.is_null() || output.length == 0 || output.length > BUFFER_SIZE {
            return Err(DeviceRkpError::InvalidResponse(format!(
                "empty KeyMint response of {} bytes",
                output.length
            ))
            .into());
        }
        // SAFETY: the library reported a nonempty payload inside its own buffer.
        Ok(unsafe { std::slice::from_raw_parts(output.data, output.length) }.to_vec())
    }

    /// The pre-shared-buffer call: two caller-owned buffers, one round trip, no framing
    /// checks. Older firmware still answers it, so it stays as the fallback.
    fn raw_request(&mut self, request: &[u8]) -> Result<Vec<u8>> {
        let mut request = request.to_vec();
        // A nonzero status sentinel prevents untouched response storage looking valid.
        let mut response = vec![0; BUFFER_SIZE];
        response[..4].copy_from_slice(&i32::MIN.to_le_bytes());
        // SAFETY: live class instance and disjoint writable buffers remain valid for
        // the synchronous call. Both sizes fit u32 and match their allocations.
        let status = unsafe {
            (self.raw_send)(
                self.object.as_mut() as *mut VendorObject as *mut c_void,
                request.as_mut_ptr().cast(),
                request.len() as u32,
                response.as_mut_ptr().cast(),
                response.len() as u32,
            )
        };
        if status != 0 {
            return Err(send_error(status).into());
        }
        response_payload(&response)
    }
}

/// A negative value from the vendor layer is a transport failure, not a TA decision.
fn send_error(status: i32) -> DeviceRkpError {
    if status == SEND_FAILED {
        DeviceRkpError::Transport(format!("KeymasterUtils send command failed with {status}"))
    } else {
        DeviceRkpError::Rejected(status)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: destructor runs once while both the object and library are live.
        unsafe { (self.destructor)(self.object.as_mut() as *mut VendorObject as *mut c_void) };
    }
}

pub(crate) fn request(bytes: &[u8]) -> Result<Vec<u8>> {
    Session::open()?.request(bytes)
}
