use std::{io, path::Path};

use cap_std::ambient_authority;
use cap_std::fs::Dir;

pub(crate) fn sync_directory(path: &Path) -> io::Result<()> {
    let dir = Dir::open_ambient_dir(path, ambient_authority())?;
    #[cfg(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "illumos",
        target_os = "redox",
        windows
    ))]
    {
        use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt, OpenOptionsMaybeDirExt};
        use cap_std::fs::OpenOptions;

        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(cfg!(windows))
            .maybe_dir(true)
            .follow(FollowSymlinks::No);
        dir.open_with(".", &options)?.sync_all()
    }
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "illumos",
        target_os = "redox",
        windows
    )))]
    {
        drop(dir);
        Ok(())
    }
}
