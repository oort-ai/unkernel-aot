use std::io::{self, ErrorKind};

/// An error number of Linux.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Errno(pub u32);

impl Errno {
    pub const PERM: Self = Self(1);
    pub const NOENT: Self = Self(2);
    pub const IO: Self = Self(5);
    pub const BADF: Self = Self(9);
    pub const ACCES: Self = Self(13);
    pub const BUSY: Self = Self(16);
    pub const EXIST: Self = Self(17);
    pub const INVAL: Self = Self(22);
    pub const NFILE: Self = Self(23);
    pub const ROFS: Self = Self(30);
    pub const NAMETOOLONG: Self = Self(36);
    pub const PROTO: Self = Self(71);
    pub const OPNOTSUPP: Self = Self(95);
    /// An open file that is gone.
    pub const STALE: Self = Self(116);
}

impl From<&io::Error> for Errno {
    fn from(e: &io::Error) -> Self {
        if cfg!(target_os = "linux")
            && let Some(number) = e.raw_os_error()
        {
            return Self(number as u32);
        }
        match e.kind() {
            ErrorKind::NotFound => Self::NOENT,
            ErrorKind::PermissionDenied => Self::ACCES,
            ErrorKind::ResourceBusy => Self::BUSY,
            ErrorKind::AlreadyExists => Self::EXIST,
            ErrorKind::CrossesDevices => Self(18),
            ErrorKind::NotADirectory => Self(20),
            ErrorKind::IsADirectory => Self(21),
            ErrorKind::InvalidInput => Self::INVAL,
            ErrorKind::ExecutableFileBusy => Self(26),
            ErrorKind::FileTooLarge => Self(27),
            ErrorKind::StorageFull => Self(28),
            ErrorKind::ReadOnlyFilesystem => Self::ROFS,
            ErrorKind::TooManyLinks => Self(31),
            ErrorKind::InvalidFilename => Self::NAMETOOLONG,
            ErrorKind::DirectoryNotEmpty => Self(39),
            ErrorKind::Unsupported => Self::OPNOTSUPP,
            ErrorKind::StaleNetworkFileHandle => Self::STALE,
            ErrorKind::QuotaExceeded => Self(122),
            _ => Self::IO,
        }
    }
}

impl From<io::Error> for Errno {
    fn from(e: io::Error) -> Self {
        Self::from(&e)
    }
}
