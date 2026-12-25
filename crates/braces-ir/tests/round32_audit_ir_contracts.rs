use braces_ir::ProjectConfig;

// ============================================================================
// P2-1: Default project ignores include dist, .venv, vendor, and minified JS
// ============================================================================

#[test]
fn p2_1_project_config_default_ignores_include_build_venv_vendor_and_minified_js() {
    let defaults = ProjectConfig::default();
    for expected in ["dist/**", ".venv/**", "vendor/**", "**/*.min.js"] {
        assert!(
            defaults.ignores.iter().any(|pat| pat == expected),
            "ProjectConfig::default().ignores must contain `{expected}`, got: {:?}",
            defaults.ignores
        );
    }
}
