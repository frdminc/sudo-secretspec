//! Ordered schema hops a single binary can apply by itself.
//!
//! A later release ships every hop since the epoch. Opening a store therefore
//! jumps across intermediate releases: the newest binary contains the steps
//! those releases would have applied. A missing hop is a hard error. Stamping
//! the current version without its step would hide a layout the code does not
//! understand.

/// One registered schema advance. `to` is always `from + 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hop {
    pub from: i64,
    pub to: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlanError {
    /// The file was written by a newer build than this one.
    NewerThanSelf { found: i64, understands: i64 },
    /// `found` is older than `target`, and no hop starts at `found`.
    MissingHop { from: i64, to: i64 },
}

impl std::fmt::Display for PlanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NewerThanSelf { found, understands } => write!(
                f,
                "schema {found} was written by a newer version; this build understands {understands}"
            ),
            Self::MissingHop { from, to } => write!(
                f,
                "no schema step from {from} to {to}; the file was not modified"
            ),
        }
    }
}

/// Hops from `found` to `target`, in order.
///
/// Equal versions plan nothing. A newer file is refused. A gap refuses before
/// any later hop is returned, so a caller cannot apply the tail of a jump.
pub fn plan_hops(found: i64, target: i64, hops: &[Hop]) -> Result<Vec<Hop>, PlanError> {
    if found == target {
        return Ok(Vec::new());
    }
    if found > target {
        return Err(PlanError::NewerThanSelf {
            found,
            understands: target,
        });
    }
    let mut planned = Vec::new();
    let mut at = found;
    while at < target {
        let next = at + 1;
        let Some(hop) = hops
            .iter()
            .copied()
            .find(|hop| hop.from == at && hop.to == next)
        else {
            return Err(PlanError::MissingHop { from: at, to: next });
        };
        planned.push(hop);
        at = next;
    }
    Ok(planned)
}

/// True when every integer from `epoch` to `target` has a hop.
///
/// `epoch == target` is complete with no hops: that build is the baseline.
/// Called from the history store's tests on every build; a release that
/// forgets to register its hop fails there, not in the field.
#[allow(dead_code)]
pub fn registry_is_complete(epoch: i64, target: i64, hops: &[Hop]) -> Result<(), PlanError> {
    if epoch > target {
        return Err(PlanError::NewerThanSelf {
            found: epoch,
            understands: target,
        });
    }
    plan_hops(epoch, target, hops).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(from: i64) -> Hop {
        Hop { from, to: from + 1 }
    }

    #[test]
    fn a_jump_plans_every_intermediate_hop() {
        let hops = [hop(2), hop(3), hop(4)];
        assert_eq!(plan_hops(2, 5, &hops).unwrap(), hops);
    }

    #[test]
    fn a_jump_equals_the_stepwise_plans() {
        let hops = [hop(2), hop(3), hop(4)];
        let jumped = plan_hops(2, 5, &hops).unwrap();
        let stepwise = plan_hops(2, 3, &hops)
            .unwrap()
            .into_iter()
            .chain(plan_hops(3, 4, &hops).unwrap())
            .chain(plan_hops(4, 5, &hops).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(jumped, stepwise);
    }

    #[test]
    fn a_missing_middle_hop_returns_no_later_step() {
        let hops = [hop(2), hop(4)];
        assert_eq!(
            plan_hops(2, 5, &hops),
            Err(PlanError::MissingHop { from: 3, to: 4 })
        );
    }

    #[test]
    fn the_current_version_and_a_newer_file_do_not_migrate() {
        assert_eq!(plan_hops(2, 2, &[]).unwrap(), Vec::<Hop>::new());
        assert_eq!(
            plan_hops(3, 2, &[hop(2)]),
            Err(PlanError::NewerThanSelf {
                found: 3,
                understands: 2
            })
        );
    }

    #[test]
    fn the_epoch_baseline_needs_no_hops() {
        assert!(registry_is_complete(2, 2, &[]).is_ok());
        assert!(registry_is_complete(2, 4, &[hop(2), hop(3)]).is_ok());
        assert_eq!(
            registry_is_complete(2, 4, &[hop(2)]),
            Err(PlanError::MissingHop { from: 3, to: 4 })
        );
    }
}
