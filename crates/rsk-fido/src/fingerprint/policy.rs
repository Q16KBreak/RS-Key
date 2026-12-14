// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! Reader-specific PIN, UV and token rules. The dispatcher still owns the
//! order of checks, PIN verification, consent and token issuance.

use rsk_fs::Storage;

use super::{store_error, verify};
use crate::clientpin::{UvOutcome, encode};
use crate::state::{PERM_BE, PERM_GA, PERM_LBW, PERM_MC};
use crate::{CtapError, CtapResult, Ctx, FidoState, Rng, uvm::Method};

impl FidoState {
    pub(crate) fn check_enrollment_permission(
        &self,
        permissions: u64,
        rp_id: Option<&str>,
    ) -> Result<(), CtapError> {
        if !self.has_reader() || permissions != u64::from(PERM_BE) || rp_id.is_some() {
            return Err(CtapError::UnauthorizedPermission);
        }
        Ok(())
    }

    pub(crate) fn check_reader_permissions(
        &self,
        permissions: u64,
        rp_id: Option<&str>,
    ) -> Result<(), CtapError> {
        if !self.has_reader() {
            return Ok(());
        }
        // Windows requests mc | ga | lbw together. Check the full wire value,
        // not the low byte that the PIN pad historically accepts.
        let passkey = u64::from(PERM_MC | PERM_GA);
        let allowed = if crate::consts::LARGE_BLOB_EXT {
            passkey
        } else {
            passkey | u64::from(PERM_LBW)
        };
        if permissions & passkey == 0
            || permissions & !allowed != 0
            || rp_id.is_none_or(str::is_empty)
        {
            return Err(CtapError::UnauthorizedPermission);
        }
        Ok(())
    }

    pub(crate) fn abort_enrollment(&mut self) {
        if let Some(reader) = &mut self.fingerprint {
            reader.abort();
        }
    }

    pub(crate) fn bind_reader_channel(&mut self) {
        if let Some(reader) = &mut self.fingerprint {
            reader.token_channel = self.channel;
        }
    }

    // The shipped-image audit reads the gate on the owner, not its parent module.
    #[cfg(any(test, feature = "biometrics"))]
    pub(crate) fn reader_channel_mismatch(&self) -> bool {
        (self.paut.permissions & PERM_BE != 0 || self.paut.uv_method.is_fingerprint())
            && self
                .fingerprint
                .as_ref()
                .is_none_or(|reader| reader.token_channel != self.channel)
    }
}

impl<S: Storage, R: Rng> Ctx<'_, S, R> {
    pub(crate) fn restore_reader_retries(&mut self) -> Result<(), CtapError> {
        if self.state.has_reader() {
            rsk_bio::restore_after_pin(self.fs).map_err(store_error)?;
        }
        Ok(())
    }

    pub(crate) fn reader_retries(&mut self, out: &mut [u8]) -> CtapResult {
        let n = rsk_bio::retries(self.fs).map_err(store_error)?.unwrap_or(0);
        encode(out, |e| {
            e.map(1)?.u8(5)?.u8(n)?;
            Ok(())
        })
    }

    /// None means no reader, not a reader with an empty directory.
    pub(crate) fn reader_enrolled(&mut self) -> Result<Option<bool>, CtapError> {
        if !self.state.has_reader() {
            return Ok(None);
        }
        rsk_bio::configured(self.fs).map(Some).map_err(store_error)
    }

    /// Only a missing or unconfigured reader may leave UV to the PIN pad.
    pub(crate) fn reader_uv(&mut self) -> Result<Option<UvOutcome>, CtapError> {
        match self.reader_enrolled()? {
            Some(true) => Ok(Some(UvOutcome {
                method: Method::Fingerprint(verify(self)?),
                ..UvOutcome::BUILTIN
            })),
            Some(false) if !self.presence.uv_available() => Err(CtapError::NotAllowed),
            _ => Ok(None),
        }
    }
}
