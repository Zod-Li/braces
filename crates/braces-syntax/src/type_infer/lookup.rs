use std::collections::BTreeMap;

use braces_ir::NewtypeFacts;

use super::ScopedTypeEnv;

impl ScopedTypeEnv {
    /// Looks up the field-type map for `raw_type` (unwrapping generic/modifier wrappers).
    #[must_use]
    pub fn lookup_type_fields_map(&self, raw_type: &str) -> Option<&BTreeMap<String, String>> {
        let resolved = self.resolve_type_alias_chain(raw_type);
        let key = short_type_name(&resolved);
        self.local_type_fields
            .get(key)
            .or_else(|| self.type_fields.get(key))
            .or_else(|| {
                self.current_pkg
                    .as_deref()
                    .and_then(|pkg| self.pkg_type_fields.get(&(pkg.to_string(), key.to_string())))
            })
    }

    /// Looks up newtype facts for `raw_type` across local and workspace indexes.
    #[must_use]
    pub fn lookup_newtype(&self, raw_type: &str) -> Option<&NewtypeFacts> {
        let resolved = self.resolve_type_alias_chain(raw_type);
        let key = short_type_name(&resolved);
        self.local_newtypes
            .get(key)
            .or_else(|| self.newtypes.get(key))
            .or_else(|| {
                self.current_pkg
                    .as_deref()
                    .and_then(|pkg| self.pkg_newtypes.get(&(pkg.to_string(), key.to_string())))
            })
    }

    /// Resolves transparent type-alias chains up to 8 hops without cycling.
    #[must_use]
    pub fn resolve_type_alias_chain(&self, raw_type: &str) -> String {
        let mut cur = raw_type.trim().to_string();
        for _ in 0..8 {
            let key = short_type_name(&cur);
            let next = self
                .local_type_aliases
                .get(key)
                .or_else(|| self.type_aliases.get(key))
                .or_else(|| {
                    self.current_pkg
                        .as_deref()
                        .and_then(|pkg| self.pkg_type_aliases.get(&(pkg.to_string(), key.to_string())))
                });
            let Some(target) = next else {
                break;
            };
            if target == &cur {
                break;
            }
            cur = target.clone();
        }
        cur
    }
}

pub(super) fn short_type_name(raw: &str) -> &str {
    let stripped = braces_ir::peel_type_modifiers(raw.trim().trim_end_matches('?'));
    let base = braces_ir::split_outer_generic(stripped)
        .map_or(stripped, |(head, _)| head)
        .trim();
    base.rsplit("::")
        .next()
        .unwrap_or(base)
        .rsplit('.')
        .next()
        .unwrap_or(base)
        .trim()
}
