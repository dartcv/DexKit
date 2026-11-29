// DexKit - An high-performance runtime parsing library for dex
// implemented in Rust.
// Copyright (C) 2022-2023 LuckyPray
// https://github.com/LuckyPray/DexKit
//
// This program is free software: you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation, either
// version 3 of the License, or (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see
// <https://www.gnu.org/licenses/>.
// <https://github.com/LuckyPray/DexKit/blob/master/LICENSE>.

use thiserror::Error as ThisError;

/// Core error codes. Numeric values equal the order of `DEXKIT_ERROR_LIST`
/// in `dexkit_error_list.h` (SUCCESS = 0 is represented by `Ok`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ThisError)]
#[repr(i32)]
pub enum Error {
    #[error("Export dex file pointer is null")]
    ExportDexFpNull = 1,
    #[error("File not found")]
    FileNotFound,
    #[error("Open zip file failed")]
    OpenZipFileFailed,
    #[error("Open file failed")]
    OpenFileFailed,
    #[error("Add dex after cross build")]
    AddDexAfterCrossBuild,
    #[error("Incomplete file written")]
    WriteFileIncomplete,
    #[error("Invalid DEX file")]
    InvalidDexFile,
}

impl Error {
    /// The exact message string used by the C++ core.
    pub fn message(&self) -> &'static str {
        match self {
            Error::ExportDexFpNull => "Export dex file pointer is null",
            Error::FileNotFound => "File not found",
            Error::OpenZipFileFailed => "Open zip file failed",
            Error::OpenFileFailed => "Open file failed",
            Error::AddDexAfterCrossBuild => "Add dex after cross build",
            Error::WriteFileIncomplete => "Incomplete file written",
            Error::InvalidDexFile => "Invalid DEX file",
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_and_codes_match_cpp_error_list() {
        let expected = [
            (Error::ExportDexFpNull, 1, "Export dex file pointer is null"),
            (Error::FileNotFound, 2, "File not found"),
            (Error::OpenZipFileFailed, 3, "Open zip file failed"),
            (Error::OpenFileFailed, 4, "Open file failed"),
            (Error::AddDexAfterCrossBuild, 5, "Add dex after cross build"),
            (Error::WriteFileIncomplete, 6, "Incomplete file written"),
            (Error::InvalidDexFile, 7, "Invalid DEX file"),
        ];
        for (err, code, msg) in expected {
            assert_eq!(err as i32, code);
            assert_eq!(err.message(), msg);
            assert_eq!(err.to_string(), msg);
        }
    }
}
