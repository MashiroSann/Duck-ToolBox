//! Qualcomm KeymasterUtils ABI observed in the supplied arm64 client. Object layout
//! and symbols vary with firmware; existence checks cannot establish ABI compatibility.
//! Calls run in a disposable subprocess so vendor output and crashes stay isolated.
//!
//! Current firmware builds the MINK session inside the constructor: one library-owned
//! `0xA000`-byte buffer holds the request and the response, and the constructor already
//! sends `GET_VERSION`/`SET_VERSION` through it. This adapter mirrors that layout and
//! reports what each framing produced, because a firmware that answers one command can
//! still ignore another.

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
/// `sendCmd(payload, response)` sends the shared-buffer request with the response placed at
/// the next four-byte boundary and returns the payload the library parsed back.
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
/// A command every Qualcomm KeyMint TA answers, used to prove the channel still replies.
const CONTROL_COMMAND: u32 = 0x311f;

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

struct Shared {
    init: InitSharedBuffer,
    send: SendSharedBuffer,
}

struct Session {
    object: Box<VendorObject>,
    destructor: Destructor,
    raw_send: RawSendCommand,
    shared: Option<Shared>,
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
            (Ok(init), Ok(send)) => Some(Shared {
                init: *init,
                send: *send,
            }),
            _ => None,
        };
        let mut object = Box::new(VendorObject([MaybeUninit::new(0); 0x40]));
        // SAFETY: aligned writable storage stays at a stable address until Drop. The
        // constructor opens the MINK session and aborts the worker if that fails, so a
        // returned object means the channel and its version exchange already worked.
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
        let Some((command, payload)) = request.split_first_chunk::<4>() else {
            bail!("request is missing its command header");
        };
        let command = u32::from_le_bytes(*command);
        if std::env::var_os(LEGACY_ENV).is_some() || self.shared.is_none() {
            return self.raw_request(request);
        }

        // The constructor frames commands with the response immediately behind the request;
        // `sendCmd` frames it at the next four-byte boundary. Try both before falling back,
        // and report the control command so an ignored opcode is distinguishable from a
        // broken channel.
        let Some((init, send)) = self.shared.as_ref().map(|shared| (shared.init, shared.send))
        else {
            return self.raw_request(request);
        };
        let mut notes = Vec::new();
        match self.tight_request(init, command, payload) {
            Ok(payload) => return Ok(payload),
            Err(error) if rejected(&error) => return Err(error),
            Err(error) => notes.push(format!("tight: {error:#}")),
        }
        notes.push(format!("control 0x{CONTROL_COMMAND:x}: {}", self.control(init)));
        match self.aligned_request(init, send, command, payload) {
            Ok(payload) => return Ok(payload),
            Err(error) if rejected(&error) => return Err(error),
            Err(error) => notes.push(format!("aligned: {error:#}")),
        }
        match self.raw_request(request) {
            Ok(payload) => Ok(payload),
            Err(error) if rejected(&error) => Err(error),
            Err(error) => {
                notes.push(format!("separate buffers: {error:#}"));
                bail!("{}", notes.join("; "))
            }
        }
    }

    /// Writes the command into the shared buffer and reads the response from the byte right
    /// after the request, the layout the constructor uses for `GET_VERSION`.
    fn tight_request(&mut self, init: InitSharedBuffer, command: u32, payload: &[u8]) -> Result<Vec<u8>> {
        let (base, capacity) = self.prepare(init, command, payload)?;
        let length = 4 + payload.len();
        if length > capacity {
            bail!("request does not fit the shared buffer");
        }
        // SAFETY: `prepare` bounds the request and the capacity stays inside the buffer.
        let response = unsafe { base.add(length) };
        let room = capacity - length;
        // SAFETY: one synchronous vendor call over the same live shared buffer.
        let status = unsafe {
            (self.raw_send)(
                self.object.as_mut() as *mut VendorObject as *mut c_void,
                base.cast(),
                length as u32,
                response.cast(),
                room as u32,
            )
        };
        if status != 0 {
            return Err(send_error(status).into());
        }
        // SAFETY: the response region starts inside the buffer and holds `room` bytes.
        unsafe { read_response(response, room) }
    }

    /// Uses the library helper, which places the response at the next four-byte boundary.
    fn aligned_request(
        &mut self,
        init: InitSharedBuffer,
        send: SendSharedBuffer,
        command: u32,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let mut input = Blob {
            data: std::ptr::null(),
            length: 0,
        };
        // SAFETY: live instance; the returned pointer addresses the library's own buffer.
        unsafe { init(self.object.as_mut() as *mut VendorObject as *mut c_void, command, &mut input) };
        if input.data.is_null() || input.length == 0 {
            bail!("init returned no shared buffer");
        }
        if payload.len() > input.length {
            bail!("request does not fit the shared buffer");
        }
        // SAFETY: destination is the library buffer and the copy is bounds-checked.
        unsafe { std::ptr::copy_nonoverlapping(payload.as_ptr(), input.data as *mut u8, payload.len()) };
        input.length = payload.len();
        let mut output = Blob {
            data: std::ptr::null(),
            length: 0,
        };
        // SAFETY: live instance; both blobs stay inside the library buffer for the call.
        let status = unsafe { send(self.object.as_mut() as *mut VendorObject as *mut c_void, &input, &mut output) };
        if status != 0 {
            return Err(send_error(status).into());
        }
        if output.data.is_null() || output.length == 0 || output.length > BUFFER_SIZE {
            bail!("empty response of {} bytes", output.length);
        }
        // SAFETY: the library reported a nonempty payload inside its own buffer.
        Ok(unsafe { std::slice::from_raw_parts(output.data, output.length) }.to_vec())
    }

    /// Clears the shared buffer, writes the command word and the payload, and returns the
    /// buffer start with its capacity.
    fn prepare(
        &mut self,
        init: InitSharedBuffer,
        command: u32,
        payload: &[u8],
    ) -> Result<(*mut u8, usize)> {
        let mut blob = Blob {
            data: std::ptr::null(),
            length: 0,
        };
        // SAFETY: live instance; the library owns the buffer this returns.
        unsafe { init(self.object.as_mut() as *mut VendorObject as *mut c_void, command, &mut blob) };
        if blob.data.is_null() || blob.length == 0 {
            bail!("init returned no shared buffer");
        }
        if payload.len() > blob.length {
            bail!("request does not fit the shared buffer");
        }
        // SAFETY: `init` writes the command word at the four bytes before the payload.
        let base = unsafe { (blob.data as *mut u8).sub(4) };
        // SAFETY: destination is the library buffer and the copy is bounds-checked.
        unsafe { std::ptr::copy_nonoverlapping(payload.as_ptr(), blob.data as *mut u8, payload.len()) };
        Ok((base, blob.length + 4))
    }

    /// Sends a command the TA is expected to answer, so an ignored opcode is not mistaken
    /// for a dead channel.
    fn control(&mut self, init: InitSharedBuffer) -> String {
        match self.tight_request(init, CONTROL_COMMAND, &[]) {
            Ok(payload) => format!("{} bytes", payload.len()),
            Err(error) => format!("{error:#}"),
        }
    }

    /// The pre-shared-buffer call: two caller-owned buffers, one round trip, no framing
    /// checks. Older firmware still answers it, so it stays as the last resort.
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

/// Reads `[LE32 status][LE32 length][payload]` out of a response region.
///
/// # Safety
///
/// `response` must address at least `room` readable bytes.
unsafe fn read_response(response: *const u8, room: usize) -> Result<Vec<u8>> {
    if room < 8 {
        bail!("response region is only {room} bytes");
    }
    // SAFETY: the caller guarantees `room` readable bytes at an aligned-ish address; the
    // vendor layer only ever writes 32-bit headers here.
    let status = i32::from_le_bytes(unsafe {
        std::slice::from_raw_parts(response, 4).try_into().unwrap()
    });
    if status != 0 {
        return Err(DeviceRkpError::Rejected(status).into());
    }
    // SAFETY: the same region holds the length word.
    let length = u32::from_le_bytes(unsafe {
        std::slice::from_raw_parts(response.add(4), 4)
            .try_into()
            .unwrap()
    }) as usize;
    if length == 0 || length > room - 8 {
        bail!("empty response (length {length})");
    }
    // SAFETY: the header declares `length` bytes inside the same region.
    Ok(unsafe { std::slice::from_raw_parts(response.add(8), length) }.to_vec())
}

/// A TA decision ends the search; a framing or transport problem does not.
fn rejected(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        matches!(
            cause.downcast_ref::<DeviceRkpError>(),
            Some(DeviceRkpError::Rejected(_))
        )
    })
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
