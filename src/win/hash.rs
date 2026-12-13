//! SHA-256 by Windows' own implementation (CNG). HuntFacts carries no cryptography of its own.

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Security::Cryptography::{
    BCryptCloseAlgorithmProvider, BCryptCreateHash, BCryptDestroyHash, BCryptFinishHash, BCryptHashData, BCryptOpenAlgorithmProvider, BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE,
    BCRYPT_SHA256_ALGORITHM,
};

pub struct Sha256 {
    alg: BCRYPT_ALG_HANDLE,
    hash: BCRYPT_HASH_HANDLE,
}

impl Sha256 {
    pub fn new() -> Result<Sha256, String> {
        let (mut alg, mut hash) = (null_mut(), null_mut());
        // SAFETY: valid out pointers; Windows allocates the hash object itself (null, 0).
        unsafe {
            let st = BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, null(), 0);
            if st < 0 {
                return Err(format!("SHA-256 provider: NTSTATUS {st:#010x}"));
            }
            let st = BCryptCreateHash(alg, &mut hash, null_mut(), 0, null(), 0, 0);
            if st < 0 {
                BCryptCloseAlgorithmProvider(alg, 0);
                return Err(format!("SHA-256 hash object: NTSTATUS {st:#010x}"));
            }
        }
        Ok(Sha256 { alg, hash })
    }

    pub fn update(&mut self, data: &[u8]) -> Result<(), String> {
        // The length is a u32: feed large inputs in pieces.
        for chunk in data.chunks(1 << 30) {
            // SAFETY: `chunk` is valid for its length.
            let st = unsafe { BCryptHashData(self.hash, chunk.as_ptr(), chunk.len() as u32, 0) };
            if st < 0 {
                return Err(format!("SHA-256 update: NTSTATUS {st:#010x}"));
            }
        }
        Ok(())
    }

    /// The digest as 64 lower-case hex characters.
    pub fn finish(self) -> Result<String, String> {
        let mut out = [0u8; 32];
        // SAFETY: SHA-256 writes exactly 32 bytes.
        let st = unsafe { BCryptFinishHash(self.hash, out.as_mut_ptr(), 32, 0) };
        if st < 0 {
            return Err(format!("SHA-256 finish: NTSTATUS {st:#010x}"));
        }
        Ok(out.iter().map(|b| format!("{b:02x}")).collect())
    }
}

impl Drop for Sha256 {
    fn drop(&mut self) {
        // SAFETY: both handles were created in `new` and are released once.
        unsafe {
            BCryptDestroyHash(self.hash);
            BCryptCloseAlgorithmProvider(self.alg, 0);
        }
    }
}

pub fn sha256(data: &[u8]) -> Result<String, String> {
    let mut h = Sha256::new()?;
    h.update(data)?;
    h.finish()
}

/// SHA-256 of a file's main data stream. A caller must not pass a cloud-only file (see `walk`).
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new()?;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match f.read(&mut buf).map_err(|e| format!("read {}: {e}", path.display()))? {
            0 => return h.finish(),
            n => h.update(&buf[..n])?,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_answers() {
        // FIPS 180-4 examples.
        assert_eq!(sha256(b"").unwrap(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256(b"abc").unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let mut h = Sha256::new().unwrap();
        h.update(b"abcdbcdecdefdefgefghfghighijhijk").unwrap();
        h.update(b"ijkljklmklmnlmnomnopnopq").unwrap();
        assert_eq!(h.finish().unwrap(), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    }

    #[test]
    fn file_matches_memory() {
        let exe = std::env::current_exe().unwrap();
        assert_eq!(sha256_file(&exe).unwrap(), sha256(&std::fs::read(&exe).unwrap()).unwrap());
        assert!(sha256_file(Path::new(r"C:\HuntFacts\no such file")).is_err());
    }
}
