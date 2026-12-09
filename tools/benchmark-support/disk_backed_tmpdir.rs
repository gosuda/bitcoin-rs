use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub(crate) enum TempDirMountError {
    #[error("resolve the temporary directory: {0}")]
    Resolve(std::io::Error),
    #[error("read /proc/self/mounts: {0}")]
    Mounts(std::io::Error),
    #[error("no mount holds {0}")]
    NoMount(String),
    #[error("{path} is on {fstype}: set TMPDIR to a disk-backed directory")]
    Volatile { path: String, fstype: String },
}

#[derive(Debug)]
pub(crate) struct TempDirMount {
    pub(crate) temp_dir: PathBuf,
    pub(crate) device: String,
    pub(crate) mount_point: String,
    pub(crate) fstype: String,
    pub(crate) options: String,
}

impl TempDirMount {
    pub(crate) fn require_disk_backed(self) -> Result<Self, TempDirMountError> {
        if matches!(self.fstype.as_str(), "tmpfs" | "ramfs") {
            Err(TempDirMountError::Volatile {
                path: self.temp_dir.display().to_string(),
                fstype: self.fstype,
            })
        } else {
            Ok(self)
        }
    }
}

fn decode_proc_mount_escapes(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..=i + 3]
                .iter()
                .all(|b| matches!(b, b'0'..=b'7'))
        {
            let octal =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(octal);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn classify_mount_for_path(
    temp_dir: &Path,
    mounts: &str,
) -> Result<TempDirMount, TempDirMountError> {
    let (device, mount_point, fstype, options) = mounts
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let device = fields.next()?;
            let mount_point = decode_proc_mount_escapes(fields.next()?);
            let fstype = fields.next()?;
            let options = fields.next()?;
            temp_dir.starts_with(Path::new(&mount_point)).then_some((
                device,
                mount_point,
                fstype,
                options,
            ))
        })
        .max_by_key(|(_, mount_point, _, _)| mount_point.len())
        .ok_or_else(|| TempDirMountError::NoMount(temp_dir.display().to_string()))?;
    Ok(TempDirMount {
        temp_dir: temp_dir.to_path_buf(),
        device: device.to_owned(),
        mount_point,
        fstype: fstype.to_owned(),
        options: options.to_owned(),
    })
}

pub(crate) fn temp_dir_mount() -> Result<TempDirMount, TempDirMountError> {
    let temp_dir = std::env::temp_dir()
        .canonicalize()
        .map_err(TempDirMountError::Resolve)?;
    let mounts = std::fs::read_to_string("/proc/self/mounts").map_err(TempDirMountError::Mounts)?;
    classify_mount_for_path(&temp_dir, &mounts)
}

#[cfg(test)]
mod tests {
    #[test]
    fn decodes_octal_escaped_mount_points_before_prefix_match()
    -> Result<(), super::TempDirMountError> {
        let mounts = "\
            /dev/nvme0n1p1 / ext4 rw 0 0\n\
            tmpfs /mnt/Ram\\040Disk tmpfs rw,nosuid 0 0\n";
        let mount =
            super::classify_mount_for_path(std::path::Path::new("/mnt/Ram Disk/bench"), mounts)?;
        assert_eq!(mount.device, "tmpfs");
        assert_eq!(mount.fstype, "tmpfs");
        assert_eq!(mount.mount_point, "/mnt/Ram Disk");
        assert_eq!(mount.options, "rw,nosuid");
        assert!(matches!(
            mount.require_disk_backed(),
            Err(super::TempDirMountError::Volatile { fstype, .. }) if fstype == "tmpfs"
        ));
        Ok(())
    }
}
