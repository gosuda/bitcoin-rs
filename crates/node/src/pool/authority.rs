use std::io::{self, Read as _};
use std::path::Path;

use bitcoin_rs_wire::mining::pool::stratum::sv2::AuthorityKeypair;
use thiserror::Error;
use zeroize::Zeroizing;

const KEY_BYTES: usize = 32;
const KEY_HEX_LEN: usize = KEY_BYTES * 2;
const MAX_KEY_FILE_BYTES: usize = 256;
const MAX_KEY_FILE_READ: u64 = 257;

#[derive(Debug, Error)]
pub enum AuthorityKeyError {
    #[error("could not open or read the SV2 authority key: {0}")]
    Io(#[from] io::Error),
    #[error(
        "the SV2 authority key must contain a 32-byte hex public key followed by a 32-byte hex secret key"
    )]
    InvalidFormat,
    #[cfg(unix)]
    #[error("the SV2 authority key must be a regular file with mode 0600")]
    InsecureFile,
    #[cfg(windows)]
    #[error(
        "the SV2 authority key must be a regular file with a protected owner-only read/write DACL"
    )]
    InsecureFile,
    #[cfg(not(any(unix, windows)))]
    #[error("the SV2 authority key must be a regular file")]
    InsecureFile,
}

pub(crate) fn load(path: &Path) -> Result<AuthorityKeypair, AuthorityKeyError> {
    let file = open_private_file(path)?;
    let mut contents = Zeroizing::new(Vec::with_capacity(MAX_KEY_FILE_BYTES + 1));
    file.take(MAX_KEY_FILE_READ).read_to_end(&mut contents)?;
    if contents.len() > MAX_KEY_FILE_BYTES {
        return Err(AuthorityKeyError::InvalidFormat);
    }

    let text = std::str::from_utf8(&contents).map_err(|_| AuthorityKeyError::InvalidFormat)?;
    let mut fields = text.split_ascii_whitespace();
    let public_text = fields.next().ok_or(AuthorityKeyError::InvalidFormat)?;
    let secret_text = fields.next().ok_or(AuthorityKeyError::InvalidFormat)?;
    if fields.next().is_some() {
        return Err(AuthorityKeyError::InvalidFormat);
    }

    let mut public = [0; KEY_BYTES];
    decode_key_into(public_text, &mut public)?;
    let mut secret = Zeroizing::new([0; KEY_BYTES]);
    decode_key_into(secret_text, &mut secret)?;
    Ok(AuthorityKeypair::from_bytes(public, secret))
}

fn decode_key_into(text: &str, key: &mut [u8; KEY_BYTES]) -> Result<(), AuthorityKeyError> {
    if text.len() != KEY_HEX_LEN {
        return Err(AuthorityKeyError::InvalidFormat);
    }
    let digits = text.as_bytes();
    for (index, destination) in key.iter_mut().enumerate() {
        let high = bitcoin_rs_consensus::primitives::hex::hex_nibble(digits[index * 2])
            .ok_or(AuthorityKeyError::InvalidFormat)?;
        let low = bitcoin_rs_consensus::primitives::hex::hex_nibble(digits[index * 2 + 1])
            .ok_or(AuthorityKeyError::InvalidFormat)?;
        *destination = (high << 4) | low;
    }
    Ok(())
}

#[cfg(unix)]
fn open_private_file(path: &Path) -> Result<std::fs::File, AuthorityKeyError> {
    use std::os::unix::fs::PermissionsExt as _;

    use rustix::fs::{Mode, OFlags};

    let descriptor = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(io::Error::from)?;
    let file = std::fs::File::from(descriptor);
    let metadata = file.metadata()?;
    if !metadata.file_type().is_file() || metadata.permissions().mode() & 0o7777 != 0o600 {
        return Err(AuthorityKeyError::InsecureFile);
    }
    Ok(file)
}

#[cfg(windows)]
use windows::open_private_file;

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::fs::File;
    use std::mem::{offset_of, size_of_val};
    use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
    use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetLengthSid,
        GetSecurityDescriptorControl, GetTokenInformation, IsValidAcl, OWNER_SECURITY_INFORMATION,
        SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
        FILE_GENERIC_WRITE, FILE_SHARE_READ, FILE_TYPE_DISK, GetFileType, SECURITY_ANONYMOUS,
    };
    use windows_sys::Win32::System::SystemServices::ACCESS_ALLOWED_ACE_TYPE;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::AuthorityKeyError::InsecureFile;
    use super::{AuthorityKeyError, Path, io};

    pub(super) fn open_private_file(path: &Path) -> Result<File, AuthorityKeyError> {
        let file = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .security_qos_flags(SECURITY_ANONYMOUS)
            .open(path)?;
        // SAFETY: file owns this handle for the duration of the query.
        if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
            return Err(InsecureFile);
        }
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(InsecureFile);
        }
        check_private_dacl(&file)?;
        Ok(file)
    }

    pub(super) fn process_user(buffer: &mut [usize; 32]) -> io::Result<&TOKEN_USER> {
        let mut handle = null_mut();
        // SAFETY: the process pseudo-handle has no caller-managed lifetime or close obligation.
        let process = unsafe { GetCurrentProcess() };
        // SAFETY: the current process pseudo-handle is valid and handle is an output slot.
        if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful OpenProcessToken transfers a fresh, closable handle.
        let token = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut written = 0;
        let capacity = u32::try_from(size_of_val(buffer)).map_err(io::Error::other)?;
        // SAFETY: buffer is pointer-aligned and writable for capacity bytes; token is live.
        let success = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                buffer.as_mut_ptr().cast(),
                capacity,
                &mut written,
            )
        };
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the exclusive, pointer-aligned buffer now holds an initialized TOKEN_USER and its SID.
        Ok(unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() })
    }

    struct SecurityDescriptor(*mut c_void);

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            // SAFETY: GetSecurityInfo allocated this descriptor for one LocalFree.
            let _ = unsafe { LocalFree(self.0) };
        }
    }

    fn check_private_dacl(file: &File) -> Result<(), AuthorityKeyError> {
        let mut buffer = [0; 32];
        let user = process_user(&mut buffer)?.User.Sid;
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: file is live; all requested outputs have writable, independent slots.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status.cast_signed()).into());
        }
        let descriptor = SecurityDescriptor(descriptor);
        if owner.is_null() || dacl.is_null() {
            return Err(InsecureFile);
        }
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: descriptor owns the successful query's security descriptor and both outputs live.
        let success =
            unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) };
        if success == 0 || control & SE_DACL_PROTECTED == 0 {
            return Err(InsecureFile);
        }
        // SAFETY: owner and user point into the live descriptor and token buffer respectively.
        if unsafe { EqualSid(owner, user) } == 0 {
            return Err(InsecureFile);
        }
        // SAFETY: dacl is the non-null ACL returned inside the live descriptor.
        if unsafe { IsValidAcl(dacl) } == 0 {
            return Err(InsecureFile);
        }
        // SAFETY: the live, immutable descriptor contains this aligned, validated ACL header.
        if unsafe { (*dacl).AceCount } != 1 {
            return Err(InsecureFile);
        }
        let mut entry = null_mut();
        // SAFETY: the validated ACL has one entry and entry is a writable output slot.
        if unsafe { GetAce(dacl, 0, &mut entry) } == 0 {
            return Err(InsecureFile);
        }
        // SAFETY: the live, immutable ACL contains the DWORD-aligned, initialized header from GetAce.
        let header = unsafe { &*entry.cast::<ACE_HEADER>() };
        // SAFETY: TokenUser returned a valid SID backed by buffer.
        let sid_len = usize::try_from(unsafe { GetLengthSid(user) }).map_err(|_| InsecureFile)?;
        const SID_OFFSET: usize = offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
            || header.AceFlags != 0
            || usize::from(header.AceSize) != SID_OFFSET + sid_len
        {
            return Err(InsecureFile);
        }
        // SAFETY: the live, immutable ACL holds a DWORD-aligned allow ACE of the checked size.
        let ace = unsafe { &*entry.cast::<ACCESS_ALLOWED_ACE>() };
        // SAFETY: this immutable ACE in the live ACL has exactly sid_len initialized bytes after SID_OFFSET.
        let trustee =
            unsafe { std::slice::from_raw_parts(entry.cast::<u8>().add(SID_OFFSET), sid_len) };
        // SAFETY: the live, immutable token buffer holds the byte-aligned SID of length sid_len.
        let expected = unsafe { std::slice::from_raw_parts(user.cast::<u8>(), sid_len) };
        if ace.Mask != (FILE_GENERIC_READ | FILE_GENERIC_WRITE) || trustee != expected {
            return Err(InsecureFile);
        }
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
fn open_private_file(_path: &Path) -> Result<std::fs::File, AuthorityKeyError> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "secure SV2 authority-key loading is unavailable on this platform",
    )
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt as _;

    const PUBLIC_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const SECRET_HEX: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn write_key_file(
        directory: &Path,
        name: &str,
        contents: &[u8],
        mode: u32,
    ) -> std::path::PathBuf {
        let path = directory.join(name);
        std::fs::write(&path, contents)
            .unwrap_or_else(|error| panic!("fixture key file must be writable: {error}"));
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("fixture key file mode must be settable: {error}"));
        #[cfg(not(unix))]
        let _ = mode;
        path
    }

    fn valid_contents() -> Vec<u8> {
        format!("{PUBLIC_HEX} {SECRET_HEX}\n").into_bytes()
    }

    // POOL-04
    #[cfg(unix)]
    #[test]
    fn load_accepts_exactly_two_hex_fields_in_a_0600_regular_file() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test scratch directory must exist: {error}"));
        let path = write_key_file(directory.path(), "authority.key", &valid_contents(), 0o600);
        let pair = load(&path).unwrap_or_else(|error| {
            panic!("a 0600 regular file with two key fields must load: {error:?}")
        });
        assert_eq!(pair.public(), &[0x11; KEY_BYTES]);
        let rendered = format!("{pair:?}");
        assert!(
            rendered.contains("<redacted>"),
            "stored secret must be redacted in Debug: {rendered}"
        );
        assert!(
            !rendered.contains(SECRET_HEX),
            "stored secret hex must never reach Debug output"
        );
    }

    // POOL-04
    #[cfg(unix)]
    #[test]
    fn load_tolerates_surrounding_ascii_whitespace_but_nothing_else() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test scratch directory must exist: {error}"));
        let padded = format!("\t{PUBLIC_HEX}  {SECRET_HEX}\r\n").into_bytes();
        let path = write_key_file(directory.path(), "padded.key", &padded, 0o600);
        assert!(
            load(&path).is_ok(),
            "ascii-whitespace separation must be accepted"
        );
        for (name, contents) in [
            ("empty.key", Vec::new()),
            ("one-field.key", PUBLIC_HEX.as_bytes().to_vec()),
            (
                "three-fields.key",
                format!("{PUBLIC_HEX} {SECRET_HEX} {PUBLIC_HEX}").into_bytes(),
            ),
            (
                "short-field.key",
                format!("{} {SECRET_HEX}", &PUBLIC_HEX[..62]).into_bytes(),
            ),
            (
                "non-hex.key",
                format!("{PUBLIC_HEX} {}", "zz".repeat(KEY_BYTES).as_str()).into_bytes(),
            ),
            ("non-utf8.key", [0xff; KEY_BYTES * 2].to_vec()),
        ] {
            let path = write_key_file(directory.path(), name, &contents, 0o600);
            assert!(
                matches!(load(&path), Err(AuthorityKeyError::InvalidFormat)),
                "malformed key file {name} must fail closed as InvalidFormat"
            );
        }
    }

    // POOL-04
    #[cfg(unix)]
    #[test]
    fn load_rejects_inputs_larger_than_256_bytes() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test scratch directory must exist: {error}"));
        let oversized = vec![b'2'; MAX_KEY_FILE_BYTES + 1];
        assert_eq!(oversized.len(), 257);
        let path = write_key_file(directory.path(), "oversized.key", &oversized, 0o600);
        assert!(
            matches!(load(&path), Err(AuthorityKeyError::InvalidFormat)),
            "input above 256 bytes must fail closed as InvalidFormat"
        );
    }

    // POOL-04
    #[cfg(unix)]
    #[test]
    fn parse_errors_carry_no_key_input() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test scratch directory must exist: {error}"));
        let evil = format!("{PUBLIC_HEX} {}", "zz".repeat(KEY_BYTES)).into_bytes();
        let path = write_key_file(directory.path(), "evil.key", &evil, 0o644);
        let Err(error) = load(&path) else {
            panic!("a 0644 key file must be refused");
        };
        assert!(
            !matches!(error, AuthorityKeyError::InvalidFormat),
            "permission refusal must precede parsing: {error:?}"
        );
        let path = write_key_file(directory.path(), "badhex.key", &evil, 0o600);
        let Err(error) = load(&path) else {
            panic!("non-hex secret must be refused");
        };
        assert!(
            matches!(error, AuthorityKeyError::InvalidFormat),
            "malformed key must fail as InvalidFormat: {error:?}"
        );
        for rendered in [format!("{error}"), format!("{error:?}")] {
            assert!(
                !rendered.contains(&"zz".repeat(8)),
                "key input must not reach error text: {rendered}"
            );
            assert!(
                !rendered.contains(PUBLIC_HEX) && !rendered.contains(SECRET_HEX),
                "key input must not reach error text: {rendered}"
            );
        }
    }

    // POOL-04
    #[cfg(unix)]
    #[test]
    fn load_enforces_regular_file_and_0600_descriptor_checks() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test scratch directory must exist: {error}"));
        for mode in [0o644, 0o640, 0o600 | 0o111, 0o400] {
            let name = format!("mode-{mode:o}.key");
            let path = write_key_file(directory.path(), &name, &valid_contents(), mode);
            assert_eq!(
                std::fs::metadata(&path)
                    .unwrap_or_else(|error| panic!("mode probe must be statable: {error}"))
                    .permissions()
                    .mode()
                    & 0o7777,
                mode,
                "fixture must carry the probed mode"
            );
            assert!(
                matches!(load(&path), Err(AuthorityKeyError::InsecureFile)),
                "mode {mode:o} must be refused as insecure"
            );
        }
        let subdirectory = directory.path().join("not-a-file");
        std::fs::create_dir(&subdirectory)
            .unwrap_or_else(|error| panic!("fixture directory must exist: {error}"));
        assert!(
            matches!(load(&subdirectory), Err(AuthorityKeyError::InsecureFile)),
            "a directory must be refused as insecure"
        );
    }

    // POOL-04
    #[cfg(unix)]
    #[test]
    fn load_refuses_a_final_component_symlink() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test scratch directory must exist: {error}"));
        let target = write_key_file(directory.path(), "target.key", &valid_contents(), 0o600);
        let link = directory.path().join("link.key");
        std::os::unix::fs::symlink(&target, &link)
            .unwrap_or_else(|error| panic!("fixture symlink must exist: {error}"));
        assert!(
            load(&link).is_err(),
            "a final-component symlink must not bypass the descriptor check"
        );
    }

    #[cfg(windows)]
    enum Grant {
        Owner(u32),
        Everyone(u32),
    }

    #[cfg(windows)]
    fn set_fixture_acl(path: &Path, grants: &[Grant]) {
        use std::mem::size_of_val;
        use std::os::windows::fs::OpenOptionsExt as _;
        use std::os::windows::io::AsRawHandle as _;
        use std::ptr::null_mut;

        use windows_sys::Win32::Foundation::{ERROR_SUCCESS, GENERIC_ALL};
        use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetSecurityInfo};
        use windows_sys::Win32::Security::{
            ACL, ACL_REVISION, AddAccessAllowedAce, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
            InitializeAcl, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
            WinWorldSid,
        };

        let file = std::fs::File::options()
            .access_mode(GENERIC_ALL)
            .open(path)
            .unwrap_or_else(|error| panic!("cannot set fixture permissions: {error}"));
        let mut token = [0; 32];
        let owner = windows::process_user(&mut token)
            .unwrap_or_else(|error| panic!("cannot obtain fixture owner: {error}"))
            .User
            .Sid;
        let mut storage = [0_u32; 64];
        let acl = storage.as_mut_ptr().cast::<ACL>();
        let size = u32::try_from(size_of_val(&storage)).unwrap_or_else(|_| unreachable!());
        // SAFETY: storage is DWORD-aligned, writable and exactly size bytes long.
        let initialized = unsafe { InitializeAcl(acl, size, ACL_REVISION) };
        assert_ne!(initialized, 0);
        let mut world = [0_u32; 17];
        let mut length = u32::try_from(size_of_val(&world)).unwrap_or_else(|_| unreachable!());
        let sid = world.as_mut_ptr().cast();
        // SAFETY: world has length bytes and a well-known world SID needs no domain.
        let created = unsafe { CreateWellKnownSid(WinWorldSid, null_mut(), sid, &mut length) };
        assert_ne!(created, 0);
        for grant in grants {
            let (trustee, access) = match *grant {
                Grant::Owner(access) => (owner, access),
                Grant::Everyone(access) => (sid, access),
            };
            // SAFETY: acl is initialized and each live SID is copied into the ACL.
            let added = unsafe { AddAccessAllowedAce(acl, ACL_REVISION, access, trustee) };
            assert_ne!(added, 0);
        }
        // SAFETY: file, owner and acl are live for the call; group and SACL are not set.
        let status = unsafe {
            SetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                owner,
                null_mut(),
                acl,
                null_mut(),
            )
        };
        assert_eq!(status, ERROR_SUCCESS);
    }

    // POOL-04
    #[cfg(windows)]
    #[test]
    fn load_requires_a_private_read_write_dacl_before_parsing() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_GENERIC_WRITE};

        use Grant::{Everyone, Owner};

        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test scratch directory must exist: {error}"));
        let private = write_key_file(directory.path(), "private.key", &valid_contents(), 0o600);
        let read_write = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
        set_fixture_acl(&private, &[Owner(read_write)]);
        let key = load(&private)
            .unwrap_or_else(|error| panic!("owner-only read/write access must load: {error}"));
        assert_eq!(key.public(), &[0x11; KEY_BYTES]);

        for (name, grants) in [
            ("read-only.key", &[Owner(FILE_GENERIC_READ)][..]),
            ("everyone.key", &[Everyone(read_write)]),
            (
                "shared.key",
                &[Owner(read_write), Everyone(FILE_GENERIC_READ)],
            ),
            (
                "writable.key",
                &[Owner(read_write), Everyone(FILE_GENERIC_WRITE)],
            ),
        ] {
            let path = write_key_file(directory.path(), name, b"not a key", 0o600);
            set_fixture_acl(&path, grants);
            assert!(
                matches!(load(&path), Err(AuthorityKeyError::InsecureFile)),
                "unsafe DACL on {name} must be refused before parsing"
            );
        }
        assert!(load(directory.path()).is_err());
    }

    // POOL-04
    #[cfg(windows)]
    #[test]
    fn load_refuses_a_windows_symlink_even_if_the_target_is_private() {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ, FILE_GENERIC_WRITE};

        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test scratch directory must exist: {error}"));
        let target = write_key_file(directory.path(), "target.key", &valid_contents(), 0o600);
        set_fixture_acl(
            &target,
            &[Grant::Owner(FILE_GENERIC_READ | FILE_GENERIC_WRITE)],
        );
        assert!(load(&target).is_ok());
        let link = directory.path().join("link.key");
        std::os::windows::fs::symlink_file(&target, &link)
            .unwrap_or_else(|error| panic!("fixture symlink must exist: {error}"));
        assert!(load(&link).is_err());
    }

    // POOL-04
    #[cfg(not(any(unix, windows)))]
    #[test]
    fn load_fails_closed_without_platform_support() {
        let directory = tempfile::tempdir()
            .unwrap_or_else(|error| panic!("test scratch directory must exist: {error}"));
        let path = write_key_file(directory.path(), "authority.key", &valid_contents(), 0o600);
        assert!(
            load(&path).is_err(),
            "key loading without platform support must fail closed"
        );
    }
}
