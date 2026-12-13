//! Compile-time target checks shared by specialized and runtime AES entry points.
use super::{Error, Kernel};

impl Kernel {
    pub(super) fn check_architecture(self) -> Result<(), Error> {
        match self {
            Self::X86AesNi if cfg!(target_arch = "x86_64") => Ok(()),
            Self::ArmAes if cfg!(all(target_arch = "aarch64", target_endian = "little")) => Ok(()),
            Self::RiscVScalarAes
                if cfg!(all(target_arch = "riscv64", target_endian = "little")) =>
            {
                if cfg!(brynja_cpu_evidence) {
                    Ok(())
                } else {
                    Err(Error::Unadmitted)
                }
            }
            _ => Err(Error::WrongArchitecture),
        }
    }
    /// Checks compiled architecture and features, not the current host CPU.
    pub const fn check_compiled_target(self) -> Result<(), Error> {
        let (architecture, bundle) = match self {
            Self::X86AesNi => (
                cfg!(target_arch = "x86_64"),
                cfg!(all(target_feature = "aes", target_feature = "sse2")),
            ),
            Self::ArmAes => (
                cfg!(all(target_arch = "aarch64", target_endian = "little")),
                cfg!(all(target_feature = "aes", target_feature = "neon")),
            ),
            Self::RiscVScalarAes => (
                cfg!(all(target_arch = "riscv64", target_endian = "little")),
                cfg!(all(target_feature = "zkne", target_feature = "zknd")),
            ),
        };
        if !architecture {
            return Err(Error::WrongArchitecture);
        }
        if matches!(self, Self::RiscVScalarAes) && !cfg!(brynja_cpu_evidence) {
            return Err(Error::Unadmitted);
        }
        if !bundle {
            return Err(Error::MissingTargetFeatures);
        }
        Ok(())
    }
}
