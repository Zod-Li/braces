use std::collections::BTreeSet;

use braces_ir::{
    BracesManifest, ProfileKind, is_known_external_stdlib_type, peel_receiver_base_type,
    unwrap_smart_pointer_or_ref,
};
use proptest::prelude::*;
use proptest::test_runner::{Config as ProptestConfig, RngAlgorithm, RngSeed};

fn det_cfg(cases: u32, seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases,
        max_shrink_iters: 256,
        failure_persistence: None,
        rng_algorithm: RngAlgorithm::ChaCha,
        rng_seed: RngSeed::Fixed(seed),
        ..ProptestConfig::default()
    }
}

#[derive(Debug, Clone, Copy)]
enum WrapperLayer {
    Ref,
    RefMut,
    RawPtr,
    Arc,
    Box,
    Rc,
    MutexGuard,
    RwLockReadGuard,
    RwLockWriteGuard,
    RefGuard,
    RefMutGuard,
    Cow,
    Pin,
}

impl WrapperLayer {
    fn wrap(self, inner: &str) -> String {
        match self {
            Self::Ref => format!("&{inner}"),
            Self::RefMut => format!("&mut {inner}"),
            Self::RawPtr => format!("*{inner}"),
            Self::Arc => format!("Arc<{inner}>"),
            Self::Box => format!("Box<{inner}>"),
            Self::Rc => format!("Rc<{inner}>"),
            Self::MutexGuard => format!("MutexGuard<{inner}>"),
            Self::RwLockReadGuard => format!("RwLockReadGuard<{inner}>"),
            Self::RwLockWriteGuard => format!("RwLockWriteGuard<{inner}>"),
            Self::RefGuard => format!("Ref<{inner}>"),
            Self::RefMutGuard => format!("RefMut<{inner}>"),
            Self::Cow => format!("Cow<'_, {inner}>"),
            Self::Pin => format!("Pin<{inner}>"),
        }
    }
}

fn wrapper_layer_strategy() -> impl Strategy<Value = WrapperLayer> {
    prop_oneof![
        Just(WrapperLayer::Ref),
        Just(WrapperLayer::RefMut),
        Just(WrapperLayer::RawPtr),
        Just(WrapperLayer::Arc),
        Just(WrapperLayer::Box),
        Just(WrapperLayer::Rc),
        Just(WrapperLayer::MutexGuard),
        Just(WrapperLayer::RwLockReadGuard),
        Just(WrapperLayer::RwLockWriteGuard),
        Just(WrapperLayer::RefGuard),
        Just(WrapperLayer::RefMutGuard),
        Just(WrapperLayer::Cow),
        Just(WrapperLayer::Pin),
    ]
}

fn apply_wrappers(base_expr: &str, layers: &[WrapperLayer]) -> String {
    layers
        .iter()
        .fold(base_expr.to_string(), |acc, layer| layer.wrap(&acc))
}

fn module_prefix_strategy() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just(""),
        Just("pkg::"),
        Just("pkg::sub::"),
        Just("crate::domain::store::"),
    ]
}

fn generic_suffix_strategy() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just(""),
        Just("<A>"),
        Just("<A, B>"),
        Just("<K, Vec<V>>"),
    ]
}

fn stdlib_container_strategy() -> impl Strategy<Value = (&'static str, &'static str)> {
    prop_oneof![
        Just(("HashMap", "<String, u64>")),
        Just(("BTreeMap", "<u64, String>")),
        Just(("Vec", "<u8>")),
        Just(("Option", "<i64>")),
        Just(("Result", "<String, Error>")),
        Just(("String", "")),
    ]
}

fn profile_kind_strategy() -> impl Strategy<Value = ProfileKind> {
    prop_oneof![
        Just(ProfileKind::Starter),
        Just(ProfileKind::StrictArchitecture),
        Just(ProfileKind::BlindTdd),
        Just(ProfileKind::MissionCritical),
    ]
}

fn seam_token_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just("   ".to_string()),
        Just("contracts".to_string()),
        Just("ports".to_string()),
        Just("api".to_string()),
        Just("lib".to_string()),
        Just("mod".to_string()),
        Just("index".to_string()),
        Just("  facade  ".to_string()),
        "[a-z][a-z0-9_]{1,8}",
    ]
}

proptest! {
    #![proptest_config(det_cfg(96, 0xB001_0001_0001_0001))]

    #[test]
    fn pbt_01_peel_domain_type_through_smart_pointer_layers(
        base_type in "PropType[A-Z][a-z]{2,8}",
        prefix in module_prefix_strategy(),
        generics in generic_suffix_strategy(),
        layers in prop::collection::vec(wrapper_layer_strategy(), 1..=6),
    ) {
        let qualified = format!("{prefix}{base_type}{generics}");
        let wrapped = apply_wrappers(&qualified, &layers);

        prop_assert!(unwrap_smart_pointer_or_ref(&wrapped).is_some());
        prop_assert_eq!(peel_receiver_base_type(&wrapped), base_type.as_str());
        prop_assert!(!is_known_external_stdlib_type(&base_type));
    }
}

proptest! {
    #![proptest_config(det_cfg(96, 0xB001_0001_0001_0002))]

    #[test]
    fn pbt_01_peel_stdlib_containers_preserves_whitelist_membership(
        (container, generic_args) in stdlib_container_strategy(),
        include_prefix in any::<bool>(),
        include_generics in any::<bool>(),
        layers in prop::collection::vec(wrapper_layer_strategy(), 1..=5),
    ) {
        let prefix = if include_prefix { "std::collections::" } else { "" };
        let generics = if include_generics { generic_args } else { "" };
        let qualified = format!("{prefix}{container}{generics}");
        let wrapped = apply_wrappers(&qualified, &layers);

        let peeled = peel_receiver_base_type(&wrapped);
        prop_assert!(unwrap_smart_pointer_or_ref(&wrapped).is_some());
        prop_assert_eq!(peeled.as_str(), container);
        prop_assert!(is_known_external_stdlib_type(&peeled));
    }
}

proptest! {
    #![proptest_config(det_cfg(96, 0xB001_0002_0002_0001))]

    #[test]
    fn pbt_02_manifest_seam_union_and_dual_speed_toolchain_profiles(
        dag_seams in prop::collection::vec(seam_token_strategy(), 0..=8),
        entropy_seams in prop::collection::vec(seam_token_strategy(), 0..=8),
        profiles in prop::collection::vec(profile_kind_strategy(), 0..=6),
        enforce_in_check in any::<bool>(),
        enforce_in_gate in prop::option::of(any::<bool>()),
    ) {
        let mut manifest = BracesManifest::default();
        manifest.architecture.dag.public_seam_names.clone_from(&dag_seams);
        manifest.ratchet.entropy.public_seam_segments.clone_from(&entropy_seams);
        manifest.project.profiles.clone_from(&profiles);
        manifest.toolchain.enforce_in_check = enforce_in_check;
        manifest.toolchain.enforce_in_gate = enforce_in_gate;

        let resolved = manifest.resolved();
        let effective = resolved.effective_seam_names();
        let effective_again = manifest.resolved().effective_seam_names();

        // (a) Deduplicated, deterministic order, superset of both configured lists.
        prop_assert_eq!(&effective, &effective_again);
        let effective_set: BTreeSet<&str> = effective.iter().map(String::as_str).collect();
        prop_assert_eq!(effective_set.len(), effective.len());
        prop_assert!(effective.iter().all(|s| !s.is_empty() && s == s.trim()));

        let expected_union: BTreeSet<&str> = dag_seams
            .iter()
            .chain(entropy_seams.iter())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        for expected_item in &expected_union {
            prop_assert!(effective_set.contains(expected_item));
        }

        // Default manifest across any profile subset always retains lib, mod, index.
        let mut default_manifest = BracesManifest::default();
        default_manifest.project.profiles.clone_from(&profiles);
        let default_seams = default_manifest.resolved().effective_seam_names();
        for required in ["lib", "mod", "index"] {
            prop_assert!(default_seams.iter().any(|s| s == required));
        }

        // (b) should_enforce_in_check() strictly honors user's explicit enforce_in_check.
        prop_assert_eq!(
            resolved.toolchain.should_enforce_in_check(),
            enforce_in_check
        );

        // (c) should_enforce_in_gate() respects explicit Some(v) and profile fallback on None.
        let expected_gate = enforce_in_gate.unwrap_or_else(|| {
            let strict_profile = profiles.iter().any(|p| {
                matches!(
                    p,
                    ProfileKind::StrictArchitecture | ProfileKind::MissionCritical
                )
            });
            strict_profile || enforce_in_check
        });
        prop_assert_eq!(resolved.toolchain.should_enforce_in_gate(), expected_gate);
    }
}
