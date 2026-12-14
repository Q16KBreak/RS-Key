// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 RS-Key contributors

//! CTAP 2.1 §6.7. Authenticate the original CBOR subcommand parameters, not
//! a re-encoding that drops a field the platform included in its MAC.

#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation
)]

use super::{channel, live_pin, sensor_error, store_error};
use crate::cbordec::{cbor, def_map, skip_value};
use crate::clientpin::{checked_proto, encode};
use crate::consts::MAX_RAW_SUBPARA;
use crate::state::PERM_BE;
use crate::{CtapError, CtapResult, Ctx, Rng};
use minicbor::{Decoder, Encoder, encode::write::Cursor};
use rsk_bio::{Event, SESSION_MS};
use rsk_fs::Storage;

const FINGERPRINT: u8 = 1;
const BEGIN: u8 = 1;
const CAPTURE: u8 = 2;
const CANCEL: u8 = 3;
const ENUMERATE: u8 = 4;
const RENAME: u8 = 5;
const REMOVE: u8 = 6;
const SENSOR_INFO: u8 = 7;

#[derive(Default)]
struct Request<'a> {
    modality: Option<u8>,
    command: Option<u8>,
    params: &'a [u8],
    id: Option<&'a [u8]>,
    name: Option<&'a str>,
    timeout: Option<u32>,
    protocol: Option<u64>,
    auth: Option<&'a [u8]>,
    query: bool,
}

fn parse(data: &[u8]) -> Result<Request<'_>, CtapError> {
    let mut req = Request::default();
    let mut d = Decoder::new(data);
    for _ in 0..def_map(&mut d)? {
        match cbor(d.u32())? {
            1 => req.modality = Some(cbor(d.u8())?),
            2 => req.command = Some(cbor(d.u8())?),
            3 => {
                let start = d.position();
                for _ in 0..def_map(&mut d)? {
                    match cbor(d.u32())? {
                        1 => req.id = Some(cbor(d.bytes())?),
                        2 => req.name = Some(cbor(d.str())?),
                        3 => req.timeout = Some(cbor(d.u32())?),
                        _ => skip_value(&mut d)?,
                    }
                }
                req.params = data
                    .get(start..d.position())
                    .ok_or(CtapError::InvalidCbor)?;
            }
            4 => req.protocol = Some(cbor(d.u64())?),
            5 => req.auth = Some(cbor(d.bytes())?),
            6 => {
                req.query = cbor(d.bool())?;
                if !req.query {
                    return Err(CtapError::InvalidParameter);
                }
            }
            _ => skip_value(&mut d)?,
        }
    }
    Ok(req)
}

// The shipped-image audit derives each token owner's absence from its own
// feature gate, not the parent module's gate.
#[cfg(any(test, feature = "biometrics"))]
fn authorized<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>) -> Result<(), CtapError> {
    ctx.state.expire_stale_token(ctx.now_ms);
    if !ctx.state.user_verified()
        || ctx.state.paut.permissions & PERM_BE == 0
        || ctx.state.paut.uv_method != crate::uvm::Method::PasscodeExternal
    {
        return Err(CtapError::PinAuthInvalid);
    }
    live_pin(ctx)
}

#[cfg(any(test, feature = "biometrics"))]
fn authenticate<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Request<'_>,
    command: u8,
) -> Result<(), CtapError> {
    let auth = req.auth.ok_or(CtapError::PuatRequired)?;
    let proto = checked_proto(req.protocol)?.ok_or(CtapError::MissingParameter)?;
    let mut message = [0; 2 + MAX_RAW_SUBPARA];
    let [modality, sub, params @ ..] = &mut message;
    *modality = FINGERPRINT;
    *sub = command;
    params
        .get_mut(..req.params.len())
        .ok_or(CtapError::LimitExceeded)?
        .copy_from_slice(req.params);
    let signed = message
        .get(..2 + req.params.len())
        .ok_or(CtapError::LimitExceeded)?;
    if !ctx.state.verify_token(proto, signed, auth) {
        return Err(CtapError::PinAuthInvalid);
    }
    authorized(ctx)?;
    ctx.state.mark_token_used(ctx.now_ms);
    Ok(())
}

pub(crate) fn enroll<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    data: &[u8],
    out: &mut [u8],
) -> CtapResult {
    let req = parse(data)?;
    if req.query {
        return encode(out, |e| {
            e.map(1)?.u8(1)?.u8(FINGERPRINT)?;
            Ok(())
        });
    }
    if req.modality.ok_or(CtapError::MissingParameter)? != FINGERPRINT {
        return Err(CtapError::InvalidParameter);
    }
    let command = req.command.ok_or(CtapError::MissingParameter)?;
    let owner = channel(ctx.state.channel);
    let reader = ctx
        .state
        .fingerprint
        .as_mut()
        .ok_or(CtapError::InvalidCommand)?;
    match command {
        SENSOR_INFO => encode(out, |e| {
            e.map(3)?
                .u8(2)?
                .u8(1)?
                .u8(3)?
                .u8(reader.samples)?
                .u8(8)?
                .u8(rsk_bio::NAME_MAX)?;
            Ok(())
        }),
        CANCEL => {
            if reader
                .pending
                .as_ref()
                .is_some_and(|(cid, _)| *cid != owner)
            {
                return Err(CtapError::NotAllowed);
            }
            reader.abort();
            Ok(0)
        }
        BEGIN | CAPTURE | ENUMERATE | RENAME | REMOVE => {
            authenticate(ctx, &req, command)?;
            match command {
                ENUMERATE => enumerate(ctx.fs, out),
                RENAME | REMOVE => edit(ctx, &req, command),
                _ => {
                    let result = sample(ctx, &req, command == BEGIN, out);
                    if let Some(reader) = &mut ctx.state.fingerprint {
                        reader.feedback(result.is_ok());
                    }
                    result
                }
            }
        }
        _ => Err(CtapError::InvalidSubcommand),
    }
}

fn enumerate<S: Storage>(fs: &mut rsk_fs::Fs<S>, out: &mut [u8]) -> CtapResult {
    let entries = rsk_bio::Templates::load(fs).map_err(store_error)?;
    let mut e = Encoder::new(Cursor::new(out));
    e.map(1)
        .and_then(|e| e.u8(7)?.array(u64::from(entries.count())))
        .map_err(|_| CtapError::Other)?;
    let mut result = Ok(());
    entries
        .visit(fs, |id, name| {
            let write = e.map(if name.is_empty() { 1 } else { 2 }).and_then(|e| {
                e.u8(1)?.bytes(id)?;
                if !name.is_empty() {
                    e.u8(2)?.str(name)?;
                }
                Ok(())
            });
            if write.is_err() {
                result = Err(CtapError::Other);
            }
        })
        .map_err(store_error)?;
    result?;
    Ok(e.writer().position())
}

fn edit<S: Storage, R: Rng>(ctx: &mut Ctx<S, R>, req: &Request<'_>, command: u8) -> CtapResult {
    let id = req.id.ok_or(CtapError::MissingParameter)?;
    if command == RENAME {
        let name = req.name.ok_or(CtapError::MissingParameter)?;
        if name.len() > usize::from(rsk_bio::NAME_MAX) {
            return Err(CtapError::InvalidLength);
        }
        rsk_bio::rename(ctx.fs, id, name).map_err(store_error)?;
    } else {
        let reader = ctx
            .state
            .fingerprint
            .as_mut()
            .ok_or(CtapError::NotAllowed)?;
        reader.service.remove(ctx.fs, id).map_err(sensor_error)?;
    }
    Ok(0)
}

fn sample<S: Storage, R: Rng>(
    ctx: &mut Ctx<S, R>,
    req: &Request<'_>,
    begin: bool,
    out: &mut [u8],
) -> CtapResult {
    let owner = channel(ctx.state.channel);
    let reader = ctx
        .state
        .fingerprint
        .as_mut()
        .ok_or(CtapError::NotAllowed)?;
    let timeout = req.timeout.map_or(SESSION_MS, u64::from).min(SESSION_MS);
    let deadline = ctx.now_ms.saturating_add(timeout);
    reader.check(&mut ctx.now_ms, deadline)?;
    let pending = if begin {
        let mut nonce = [0; 12];
        ctx.rng.fill(&mut nonce);
        reader
            .service
            .begin_enrollment(ctx.fs, owner, nonce, ctx.now_ms, deadline)
            .map_err(sensor_error)?
    } else {
        let id = req.id.ok_or(CtapError::MissingParameter)?;
        let (_, pending) = reader
            .pending
            .take_if(|(cid, pending)| *cid == owner && pending.id() == id)
            .ok_or(CtapError::NotAllowed)?;
        reader
            .service
            .next_sample(owner, pending.reservation(), ctx.now_ms, deadline)
            .map_err(sensor_error)?;
        pending
    };
    let id = *pending.id();
    let event = reader.finish(ctx.fs, owner, &mut ctx.now_ms, deadline)?;
    reader.pending = Some((owner, pending));
    if let Err(e) = authorized(ctx) {
        if let Some(reader) = &mut ctx.state.fingerprint {
            reader.abort();
        }
        return Err(e);
    }
    let remaining = match event {
        Event::Sample { remaining } => remaining,
        Event::Stored(receipt) => {
            let (_, pending) = ctx
                .state
                .fingerprint
                .as_mut()
                .and_then(|r| r.pending.take())
                .ok_or(CtapError::NotAllowed)?;
            pending.publish(ctx.fs, receipt).map_err(store_error)?;
            0
        }
        _ => return Err(CtapError::IntegrityFailure),
    };
    encode(out, |e| {
        e.map(if begin { 3 } else { 2 })?;
        if begin {
            e.u8(4)?.bytes(&id)?;
        }
        e.u8(5)?.u8(0)?.u8(6)?.u8(remaining)?;
        Ok(())
    })
}
