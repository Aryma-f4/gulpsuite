//! Scan tiers: one named profile per depth of scan, mapped onto the scanner's knobs.
//!
//! Pure data, no I/O. The launcher picks a [`Tier`] and the engine reads the resulting
//! [`ScanProfile`] to decide how hard to crawl, what to inject into, and which checks to run.

use std::collections::BTreeSet;

/// Named scan depth. `Custom` means the user is tuning the knobs by hand.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tier {
    Lightweight,
    Fast,
    Balanced,
    Deep,
    Custom,
}

impl Tier {
    /// Depth rank for `min_tier` comparison: a deeper tier runs every shallower tier's rules.
    /// `Custom` is ranked with `Balanced`, the tier it starts from, so a Custom scan does not pull
    /// in the Deep-only rules on its own.
    pub fn rank(self) -> u8 {
        match self {
            Tier::Lightweight => 0,
            Tier::Fast => 1,
            Tier::Balanced | Tier::Custom => 2,
            Tier::Deep => 3,
        }
    }

    /// True when a scan at this tier runs a rule whose minimum tier is `min_tier`.
    pub fn includes(self, min_tier: Tier) -> bool {
        self.rank() >= min_tier.rank()
    }
}

/// Payload strength used by active checks.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Strength {
    Low,
    Medium,
    High,
    Insane,
}

/// Minimum confidence required before a finding is reported.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Threshold {
    Low,
    Medium,
    High,
}

/// Where an active check may place its payloads.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum InsertionKind {
    Query,
    Form,
    Json,
    Cookie,
    Path,
    Header,
}

/// Resolved settings for one scan tier.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScanProfile {
    pub tier: Tier,
    pub strength: Strength,
    pub threshold: Threshold,
    pub insertion_points: BTreeSet<InsertionKind>,
    /// `None` means no per-page cap.
    pub max_points_per_page: Option<usize>,
    pub max_audit_pages: usize,
    pub crawl_depth: usize,
    pub crawl_pages: usize,
    pub time_based: bool,
    pub boolean_pairs: bool,
}

impl ScanProfile {
    /// The profile for a tier. `Tier::Custom` starts from the Balanced values.
    pub fn for_tier(tier: Tier) -> ScanProfile {
        match tier {
            Tier::Lightweight => ScanProfile {
                tier,
                strength: Strength::Low,
                threshold: Threshold::High,
                insertion_points: [InsertionKind::Query, InsertionKind::Form]
                    .into_iter()
                    .collect(),
                max_points_per_page: Some(6),
                max_audit_pages: 25,
                crawl_depth: 1,
                crawl_pages: 25,
                time_based: false,
                boolean_pairs: false,
            },
            Tier::Fast => ScanProfile {
                tier,
                strength: Strength::Medium,
                threshold: Threshold::Medium,
                insertion_points: [
                    InsertionKind::Query,
                    InsertionKind::Form,
                    InsertionKind::Json,
                ]
                .into_iter()
                .collect(),
                max_points_per_page: Some(10),
                max_audit_pages: 60,
                crawl_depth: 2,
                crawl_pages: 60,
                time_based: false,
                boolean_pairs: true,
            },
            Tier::Deep => ScanProfile {
                tier,
                strength: Strength::Insane,
                threshold: Threshold::Low,
                insertion_points: [
                    InsertionKind::Query,
                    InsertionKind::Form,
                    InsertionKind::Json,
                    InsertionKind::Cookie,
                    InsertionKind::Path,
                    InsertionKind::Header,
                ]
                .into_iter()
                .collect(),
                max_points_per_page: None,
                max_audit_pages: 500,
                crawl_depth: 5,
                crawl_pages: 500,
                time_based: true,
                boolean_pairs: true,
            },
            Tier::Balanced | Tier::Custom => ScanProfile {
                tier,
                strength: Strength::High,
                threshold: Threshold::Medium,
                insertion_points: [
                    InsertionKind::Query,
                    InsertionKind::Form,
                    InsertionKind::Json,
                    InsertionKind::Cookie,
                    InsertionKind::Path,
                ]
                .into_iter()
                .collect(),
                max_points_per_page: Some(20),
                max_audit_pages: 150,
                crawl_depth: 3,
                crawl_pages: 150,
                time_based: true,
                boolean_pairs: true,
            },
        }
    }
}

/// Map a numeric preset from the launcher to a tier. Unknown values become `Custom`.
pub fn tier_from_preset(preset: usize) -> Tier {
    match preset {
        0 => Tier::Lightweight,
        1 => Tier::Fast,
        2 => Tier::Balanced,
        3 => Tier::Deep,
        _ => Tier::Custom,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_tier_has_the_values_from_the_spec_table() {
        let light = ScanProfile::for_tier(Tier::Lightweight);
        assert_eq!(light.strength, Strength::Low);
        assert_eq!(light.threshold, Threshold::High);
        assert_eq!(light.max_audit_pages, 25);
        assert_eq!(light.max_points_per_page, Some(6));
        assert!(!light.time_based && !light.boolean_pairs);
        assert_eq!(
            light.insertion_points,
            [InsertionKind::Query, InsertionKind::Form]
                .into_iter()
                .collect()
        );

        let deep = ScanProfile::for_tier(Tier::Deep);
        assert_eq!(deep.strength, Strength::Insane);
        assert_eq!(deep.threshold, Threshold::Low);
        assert_eq!(deep.max_audit_pages, 500);
        assert_eq!(deep.max_points_per_page, None);
        assert!(deep.time_based && deep.boolean_pairs);
        assert!(deep.insertion_points.contains(&InsertionKind::Header));
        assert!(deep.insertion_points.contains(&InsertionKind::Cookie));
        assert!(deep.insertion_points.contains(&InsertionKind::Path));
    }

    #[test]
    fn balanced_turns_on_timing_fast_turns_on_boolean() {
        assert!(!ScanProfile::for_tier(Tier::Fast).time_based);
        assert!(ScanProfile::for_tier(Tier::Fast).boolean_pairs);
        assert!(ScanProfile::for_tier(Tier::Balanced).time_based);
    }

    #[test]
    fn presets_map_to_tiers() {
        assert_eq!(tier_from_preset(0), Tier::Lightweight);
        assert_eq!(tier_from_preset(3), Tier::Deep);
        assert_eq!(tier_from_preset(9), Tier::Custom);
    }
}
