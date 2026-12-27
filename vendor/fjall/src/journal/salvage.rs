// Copyright (c) 2024-present, fjall-rs
// This source code is licensed under both the Apache 2.0 and MIT License
// (found in the LICENSE-* files in the repository)

//! Gives up what is in the journals from the first damage on.
//!
//! This takes several steps, and between them the journals can look as if nothing
//! that was synced is missing. So a file says that they are not done, and only another
//! salvage opens the database while it is there.

use super::{
    kept::{self, DroppedTail, DroppedTailKind},
    recovery::list_journals,
    tail,
};
use crate::{file::fsync_directory, JournalRecoveryError};
use std::{fs::File, path::Path};

const UNFINISHED: &str = "salvage.unfinished";

/// Fails if a salvage was interrupted.
pub fn check_finished(folder: &Path) -> crate::Result<()> {
    if folder.join(UNFINISHED).try_exists()? {
        log::error!("An earlier salvage of the journals was interrupted, and has to be repeated");
        return Err(crate::Error::JournalRecovery(
            JournalRecoveryError::SalvageInterrupted,
        ));
    }
    Ok(())
}

/// Sets aside what is in the journals from the first damage on, so that they pass
/// [`tail::check`].
///
/// If this fails or is interrupted, either nothing was changed, or
/// [`check_finished`] fails until it is repeated.
pub fn salvage(folder: &Path) -> crate::Result<Vec<DroppedTail>> {
    let journals = list_journals(folder)?;
    let unfinished = folder.join(UNFINISHED);
    let is_repeated = unfinished.try_exists()?;

    let (mut checked, damage) = tail::check_until_damage(&journals)?;
    let (damaged, next) = match damage {
        Some(damage) => {
            log::warn!(
                "Journal {} is damaged at {}, and everything after that is given up: {}",
                damage.path.display(),
                damage.position,
                damage.error,
            );
            (damage.journal, damage.next)
        }
        None if is_repeated => {
            // The later journals, which proved the damage, are set aside already.
            let mut last = checked.pop();
            if let Some(journal) = &mut last {
                journal.give_up_tail();
            }
            (last, journals.len())
        }
        None => return Ok(vec![]),
    };

    // All that can run out of space comes before anything is changed.
    let mut dropped = vec![];
    if let Some(journal) = &damaged {
        dropped.extend(journal.keep_dropped()?);
    }
    File::create(&unfinished)?.sync_all()?;
    fsync_directory(folder)?;

    for (_, path) in &journals[next..] {
        let len = tail::written_len(path)?;
        let kept = kept::salvaged_path(path, 0)?;
        std::fs::rename(path, &kept)?;
        dropped.push(DroppedTail {
            journal: path.clone(),
            position: 0,
            len,
            kind: DroppedTailKind::Salvaged,
            is_earlier: false,
            kept: Some(kept),
        });
    }
    // Before the damage is gone, which is what sets the later journals aside if this is
    // repeated.
    fsync_directory(folder)?;
    if let Some(journal) = &damaged {
        journal.truncate()?;
    }

    std::fs::remove_file(&unfinished)?;
    fsync_directory(folder)?;

    Ok(dropped)
}
